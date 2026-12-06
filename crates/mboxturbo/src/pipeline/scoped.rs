use std::any::Any;
use std::collections::VecDeque;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvError, SendError, TryRecvError, sync_channel};
use std::thread;

use arrow_array::RecordBatch;
use rayon::Scope;

use super::Pipeline;
use crate::error::MboxTurboError;
use crate::export::CancelToken;
use crate::mailbox::Mailbox;
use crate::mailbox::selection::Plan;

type JobOutcome = Result<Result<RecordBatch, MboxTurboError>, Box<dyn Any + Send>>;

struct StopOnDrop<'flag>(&'flag AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

struct Window<'frame, 'scope> {
    cancel: Option<&'scope CancelToken>,
    mailbox: &'scope Mailbox,
    pending: VecDeque<Receiver<JobOutcome>>,
    pipeline: &'scope Pipeline,
    plan: Plan,
    scope: &'frame Scope<'scope>,
    stop: &'scope AtomicBool,
}

impl Window<'_, '_> {
    fn cancelled(&self) -> bool {
        self.cancel.is_some_and(CancelToken::is_cancelled)
    }

    fn drive<Deliver>(&mut self, deliver: &mut Deliver) -> Result<(), MboxTurboError>
    where
        Deliver: FnMut(RecordBatch) -> Result<(), MboxTurboError>,
    {
        loop {
            self.fill();
            let Some(outcome) = self.next() else {
                return Ok(());
            };
            self.fill();
            match outcome {
                Ok(batch) => deliver(batch?)?,
                Err(payload) => resume_unwind(payload),
            }
        }
    }

    fn fill(&mut self) {
        let in_flight = in_flight_window();
        let batch_size = self.pipeline.batch_size;
        while self.pending.len() < in_flight {
            let runs = self.plan.take(batch_size);
            if runs.is_empty() {
                break;
            }
            for ahead in self.plan.peek(batch_size) {
                self.mailbox.prefetch(ahead);
            }
            self.submit(runs);
        }
    }

    #[expect(
        clippy::panic,
        reason = "a job that vanished without a result must not read as a shorter stream"
    )]
    fn next(&mut self) -> Option<JobOutcome> {
        let receiver = self.pending.pop_front()?;
        match wait_for(&receiver) {
            Ok(outcome) => Some(outcome),
            // A job skipped for the cancel ends the stream early; the export's final cancel
            // check turns that into `Cancelled` instead of a shorter successful export.
            Err(RecvError) if self.cancelled() => None,
            Err(RecvError) => panic!("a scoped extraction job ended without sending a result"),
        }
    }

    fn submit(&mut self, runs: Vec<Range<usize>>) {
        let (sender, receiver) = sync_channel(1);
        let (pipeline, mailbox, stop, cancel) =
            (self.pipeline, self.mailbox, self.stop, self.cancel);
        self.scope.spawn(move |_| {
            if stop.load(Ordering::Relaxed) || cancel.is_some_and(CancelToken::is_cancelled) {
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the scope would re-raise a panic only after every queued job ran; the \
                          payload travels to the driver, which re-raises it at once"
            )]
            let outcome = catch_unwind(AssertUnwindSafe(|| pipeline.run_job(mailbox, &runs)));
            match sender.send(outcome) {
                Ok(()) => {},
                // The channel holds one result, so the send never blocks; it fails only when
                // the driver has stopped, and then nobody wants the result.
                Err(SendError(_unwanted)) => {},
            }
        });
        self.pending.push_back(receiver);
    }
}

// At most twice the pool's thread count of batches are in flight. Once `deliver` fails, a job
// panics or `cancel` is set, jobs that have not started skip their work, so a stop costs at most
// the batches already running.
#[expect(
    clippy::too_many_arguments,
    reason = "the pipeline, mailbox, plan, cancel token and sink are each independent inputs of \
              the one caller"
)]
pub(crate) fn extract_batches_in_order<Deliver>(
    pipeline: &Pipeline,
    mailbox: &Mailbox,
    plan: Plan,
    cancel: Option<&CancelToken>,
    mut deliver: Deliver,
) -> Result<(), MboxTurboError>
where
    Deliver: FnMut(RecordBatch) -> Result<(), MboxTurboError>,
{
    let stop = AtomicBool::new(false);
    rayon::in_place_scope(|scope| {
        let _stopper = StopOnDrop(&stop);
        let mut window = Window {
            cancel,
            mailbox,
            pending: VecDeque::new(),
            pipeline,
            plan,
            scope,
            stop: &stop,
        };
        window.drive(&mut deliver)
    })
}

fn in_flight_window() -> usize {
    rayon::current_num_threads().saturating_mul(2)
}

fn wait_for(receiver: &Receiver<JobOutcome>) -> Result<JobOutcome, RecvError> {
    if rayon::current_thread_index().is_none() {
        return receiver.recv();
    }
    loop {
        match receiver.try_recv() {
            Ok(outcome) => return Ok(outcome),
            Err(TryRecvError::Disconnected) => return Err(RecvError),
            Err(TryRecvError::Empty) => {
                if rayon::yield_now().is_none() {
                    thread::yield_now();
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write as _};
    use std::panic::panic_any;
    use std::path::Path;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    use arrow_array::cast::AsArray as _;
    use arrow_array::types::UInt64Type;
    use arrow_schema::{Field, Schema};
    use tempfile::NamedTempFile;

    use super::*;
    use crate::columns::Column;
    use crate::pipeline::Probe;
    use crate::test_open;

    #[derive(Debug)]
    struct CancelOnFirst {
        after_cancel: AtomicUsize,
        started: AtomicUsize,
        token: CancelToken,
    }

    impl Probe for CancelOnFirst {
        fn started(&self, _runs: &[Range<usize>]) {
            if self.started.fetch_add(1, Ordering::SeqCst) == 0 {
                self.token.cancel();
                thread::sleep(Duration::from_millis(300));
                return;
            }
            if self.token.is_cancelled() {
                let _previous = self.after_cancel.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    #[derive(Debug)]
    struct CountStarted(AtomicUsize);

    impl Probe for CountStarted {
        fn started(&self, _runs: &[Range<usize>]) {
            let _previous = self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Debug)]
    struct PanicOnSecond(AtomicUsize);

    impl Probe for PanicOnSecond {
        fn started(&self, _runs: &[Range<usize>]) {
            if self.0.fetch_add(1, Ordering::SeqCst) == 1 {
                panic_any("second job failed");
            }
        }
    }

    fn numbered_mailbox(count: usize) -> (NamedTempFile, Mailbox) {
        let mut file = NamedTempFile::new().expect("temp file is created");
        for index in 0..count {
            write!(
                file,
                "From x Mon Jan  1 00:00:00 2024\nSubject: s{index}\n\nb\n"
            )
            .expect("fixture mbox is written");
        }
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        (file, mailbox)
    }

    fn pool(threads: usize) -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("test thread pool builds")
    }

    fn extract_all(
        pipeline: &Pipeline,
        mailbox: &Mailbox,
        count: usize,
    ) -> Result<(), MboxTurboError> {
        pool(1).install(|| {
            extract_batches_in_order(pipeline, mailbox, Plan::whole(count), None, |_batch| Ok(()))
        })
    }

    #[test]
    fn batches_are_delivered_in_plan_order() {
        let (_file, mailbox) = numbered_mailbox(30);
        let pipeline = Pipeline::new(vec![Column::Position], 4);
        let mut positions: Vec<u64> = Vec::new();
        extract_batches_in_order(&pipeline, &mailbox, Plan::whole(30), None, |batch| {
            positions.extend(batch.column(0).as_primitive::<UInt64Type>().values().iter());
            Ok(())
        })
        .expect("every batch is assembled");
        let expected: Vec<u64> = (0..30).collect();
        assert_eq!(
            positions, expected,
            "every message is delivered exactly once, in plan order"
        );
    }

    #[test]
    fn queued_jobs_skip_their_work_once_the_export_is_cancelled_mid_wait() {
        let (_file, mailbox) = numbered_mailbox(40);
        let probe = Arc::new(CancelOnFirst {
            after_cancel: AtomicUsize::new(0),
            started: AtomicUsize::new(0),
            token: CancelToken::new(),
        });
        let shared: Arc<dyn Probe> = Arc::<CancelOnFirst>::clone(&probe);
        let mut pipeline = Pipeline::new(vec![Column::Position], 1);
        pipeline.probe = Some(shared);
        let pool = pool(2);
        let result = pool.install(|| {
            extract_batches_in_order(
                &pipeline,
                &mailbox,
                Plan::whole(40),
                Some(&probe.token),
                |_batch| Ok(()),
            )
        });
        assert!(
            result.is_ok(),
            "a cancelled stream ends early; the export's own cancel check reports it"
        );
        assert!(
            probe.after_cancel.load(Ordering::SeqCst) <= pool.current_num_threads(),
            "at most one running batch per pool thread starts after the cancel"
        );
    }

    fn counted_jobs_until_the_stop(
        mut pipeline: Pipeline,
        deliver: impl FnMut(RecordBatch) -> Result<(), MboxTurboError> + Send,
    ) -> (Result<(), MboxTurboError>, usize, usize) {
        let probe = Arc::new(CountStarted(AtomicUsize::new(0)));
        let shared: Arc<dyn Probe> = Arc::<CountStarted>::clone(&probe);
        pipeline.probe = Some(shared);
        let (_file, mailbox) = numbered_mailbox(40);
        let pool = pool(1);
        let (result, in_flight) = pool.install(|| {
            let result =
                extract_batches_in_order(&pipeline, &mailbox, Plan::whole(40), None, deliver);
            (result, in_flight_window())
        });
        (result, probe.0.load(Ordering::SeqCst), in_flight)
    }

    #[test]
    fn queued_jobs_skip_their_work_once_the_exporter_fails() {
        let pipeline = Pipeline::new(vec![Column::Position], 1);
        let (result, worked, in_flight) = counted_jobs_until_the_stop(pipeline, |_batch| {
            Err(MboxTurboError::io(
                Path::new("sink"),
                io::Error::other("the sink refuses the first batch"),
            ))
        });
        assert!(
            matches!(result, Err(MboxTurboError::Io { .. })),
            "the exporter's error reaches the caller"
        );
        assert!(
            worked <= in_flight,
            "{worked} jobs worked; a failed exporter stops all but the {in_flight} in flight"
        );
    }

    #[test]
    fn queued_jobs_skip_their_work_once_a_batch_fails_to_extract() {
        let mut pipeline = Pipeline::new(vec![Column::Position], 1);
        pipeline.schema = Arc::new(Schema::new(Vec::<Field>::new()));
        let (result, worked, in_flight) = counted_jobs_until_the_stop(pipeline, |_batch| Ok(()));
        assert!(
            matches!(result, Err(MboxTurboError::Arrow { .. })),
            "the batch's error reaches the caller"
        );
        assert!(
            worked <= in_flight,
            "{worked} jobs worked; a failed batch stops all but the {in_flight} in flight"
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test observes the panic the driver re-raises"
    )]
    fn a_job_panic_is_re_raised_on_the_caller_after_the_scope_ends() {
        let (_file, mailbox) = numbered_mailbox(10);
        let mut pipeline = Pipeline::new(vec![Column::Position], 1);
        pipeline.probe = Some(Arc::new(PanicOnSecond(AtomicUsize::new(0))));
        let payload = catch_unwind(AssertUnwindSafe(|| extract_all(&pipeline, &mailbox, 10)))
            .expect_err("the panicking job re-raises on the caller");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"second job failed"),
            "the original payload is re-raised, not a wrapper"
        );
    }
}
