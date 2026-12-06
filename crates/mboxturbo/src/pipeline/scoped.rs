use std::any::Any;
use std::collections::VecDeque;
use std::ops::Range;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvError, TryRecvError, sync_channel};
use std::thread;

use arrow_array::RecordBatch;
use rayon::Scope;

use super::Pipeline;
use crate::error::MboxTurboError;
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
    mailbox: &'scope Mailbox,
    pending: VecDeque<Receiver<JobOutcome>>,
    pipeline: &'scope Pipeline,
    plan: Plan,
    scope: &'frame Scope<'scope>,
    stop: &'scope AtomicBool,
}

impl Window<'_, '_> {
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
        let in_flight = rayon::current_num_threads().saturating_mul(2);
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
            Err(RecvError) => panic!("a scoped extraction job ended without sending a result"),
        }
    }

    fn submit(&mut self, runs: Vec<Range<usize>>) {
        let (sender, receiver) = sync_channel(1);
        let (pipeline, mailbox, stop) = (self.pipeline, self.mailbox, self.stop);
        self.scope.spawn(move |_| {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the scope would re-raise a panic only after every queued job ran; the \
                          payload travels to the driver, which re-raises it at once"
            )]
            let outcome = catch_unwind(AssertUnwindSafe(|| pipeline.run_job(mailbox, &runs)));
            // The channel holds one result, so the send never blocks; it fails only when the
            // driver has stopped, and then nobody wants the result.
            drop(sender.send(outcome));
        });
        self.pending.push_back(receiver);
    }
}

/// Extracts the batches `plan` yields on the rayon pool and hands each to `deliver` in plan
/// order, on the calling thread.
///
/// At most twice the pool's thread count of batches are in flight. When `deliver` fails, or a
/// job panics, jobs that have not started skip their work, so a stop costs at most the batches
/// already running. A job's panic is re-raised on the caller once the scope has ended.
pub(crate) fn extract_batches_in_order<Deliver>(
    pipeline: &Pipeline,
    mailbox: &Mailbox,
    plan: Plan,
    mut deliver: Deliver,
) -> Result<(), MboxTurboError>
where
    Deliver: FnMut(RecordBatch) -> Result<(), MboxTurboError>,
{
    let stop = AtomicBool::new(false);
    rayon::in_place_scope(|scope| {
        let _stopper = StopOnDrop(&stop);
        let mut window = Window {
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
    use std::io::Write as _;
    use std::panic::panic_any;
    use std::sync::Arc;
    use std::sync::atomic::AtomicUsize;

    use tempfile::NamedTempFile;

    use super::*;
    use crate::columns::Column;
    use crate::pipeline::Probe;

    #[derive(Debug, Default)]
    struct Started(AtomicUsize);

    impl Probe for Started {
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
        let mailbox = Mailbox::open(file.path()).expect("fixture mbox opens");
        (file, mailbox)
    }

    fn one_thread() -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("test thread pool builds")
    }

    #[test]
    fn batches_are_delivered_in_plan_order() {
        let (_file, mailbox) = numbered_mailbox(30);
        let pipeline = Pipeline::new(vec![Column::Position], 4);
        let mut rows = 0;
        extract_batches_in_order(&pipeline, &mailbox, Plan::whole(30), |batch| {
            rows += batch.num_rows();
            Ok(())
        })
        .expect("every batch is assembled");
        assert_eq!(rows, 30, "every message is delivered exactly once");
    }

    #[test]
    fn queued_jobs_skip_their_work_once_the_consumer_stops() {
        let (_file, mailbox) = numbered_mailbox(40);
        let started = Arc::new(Started::default());
        let probe: Arc<dyn Probe> = Arc::<Started>::clone(&started);
        let mut pipeline = Pipeline::new(vec![Column::Position], 1);
        pipeline.probe = Some(probe);
        let result = one_thread().install(|| {
            extract_batches_in_order(&pipeline, &mailbox, Plan::whole(40), |_batch| {
                Err(MboxTurboError::Cancelled {
                    target: None,
                    written: 0,
                })
            })
        });
        assert!(
            matches!(result, Err(MboxTurboError::Cancelled { .. })),
            "the consumer's error is returned"
        );
        assert!(
            started.0.load(Ordering::SeqCst) <= 2,
            "only the jobs in the first window ran, not the 40 queued batches"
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
        let payload = catch_unwind(AssertUnwindSafe(|| {
            one_thread().install(|| {
                extract_batches_in_order(&pipeline, &mailbox, Plan::whole(10), |_batch| Ok(()))
            })
        }))
        .expect_err("the panicking job re-raises on the caller");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"second job failed"),
            "the original payload is re-raised, not a wrapper"
        );
    }
}
