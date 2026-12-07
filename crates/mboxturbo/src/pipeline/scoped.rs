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
use crate::mailbox::selection::Plan;
use crate::mailbox::{Mailbox, Selection};
use crate::width::widen;

type JobOutcome<Out> = Result<Result<Out, MboxTurboError>, Box<dyn Any + Send>>;

struct StopOnDrop<'flag>(&'flag AtomicBool);

impl Drop for StopOnDrop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// The mailbox a scan or an extraction reads and the token that can stop it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Run<'run> {
    cancel: Option<&'run CancelToken>,
    mailbox: &'run Mailbox,
}

impl<'run> Run<'run> {
    pub(crate) const fn cancel(self) -> Option<&'run CancelToken> {
        self.cancel
    }

    pub(crate) const fn mailbox(self) -> &'run Mailbox {
        self.mailbox
    }

    pub(crate) const fn new(cancel: Option<&'run CancelToken>, mailbox: &'run Mailbox) -> Self {
        Self { cancel, mailbox }
    }
}

#[derive(Clone, Copy, Debug)]
struct Settings<'run> {
    pipeline: &'run Pipeline,
    run: Run<'run>,
}

/// A plan to run: how it is cut into chunks and the run whose mailbox it reads and whose token
/// stops it.
#[derive(Debug)]
pub(crate) struct Schedule<'run> {
    chunk: usize,
    plan: Plan,
    run: Run<'run>,
}

impl<'run> Schedule<'run> {
    pub(crate) const fn new(plan: Plan, run: Run<'run>, chunk: usize) -> Self {
        Self { chunk, plan, run }
    }
}

#[derive(Debug)]
enum Chosen {
    Plan(Plan),
    Selection(Selection),
}

/// An ordered, borrowing extraction of a selection of a mailbox into record batches.
///
/// Batches reach the `deliver` callback of [`Extraction::execute`] on the calling thread, in
/// selection order, while the pipeline builds up to twice the pool's thread count of later
/// batches in parallel. No sink and no owned Arrow stream is involved, so the mailbox and the
/// pipeline are only borrowed for the call. The defaults are every message and no cancel token.
#[derive(Debug)]
pub struct Extraction<'run> {
    chosen: Chosen,
    settings: Settings<'run>,
}

impl<'run> Extraction<'run> {
    /// Stops the extraction once `token` is cancelled, after the batches already running finish.
    #[must_use]
    pub const fn cancel_token(mut self, token: &'run CancelToken) -> Self {
        self.settings.run.cancel = Some(token);
        self
    }

    /// Delivers each batch to `deliver` in selection order and returns once the last is delivered.
    ///
    /// A failing `deliver`, a failing batch or a cancelled token stops the extraction: jobs that
    /// have not started skip their work, so a stop costs at most the batches already running. A
    /// panic in a job is re-raised on the calling thread.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::PositionOutOfRange`] for a bad selection, before any batch is
    /// delivered; [`MboxTurboError::Cancelled`] (with no target) when the token is cancelled
    /// before every batch is delivered (checked before each delivery); and whatever assembling a
    /// batch or `deliver` fails with.
    pub fn execute<Deliver>(self, mut deliver: Deliver) -> Result<(), MboxTurboError>
    where
        Deliver: FnMut(RecordBatch) -> Result<(), MboxTurboError>,
    {
        let Settings { pipeline, run } = self.settings;
        let mailbox = run.mailbox;
        let plan = match self.chosen {
            Chosen::Plan(plan) => plan,
            Chosen::Selection(selection) => selection.plan(mailbox.len())?,
        };
        let schedule = Schedule::new(plan, run, pipeline.batch_size);
        run_ordered(
            schedule,
            &|runs| pipeline.run_job(mailbox, runs),
            &mut |batch: RecordBatch| {
                let rows = widen(batch.num_rows());
                deliver(batch)?;
                Ok(rows)
            },
        )
    }

    /// An extraction of every message of `mailbox` through `pipeline`.
    #[must_use]
    pub const fn new(mailbox: &'run Mailbox, pipeline: &'run Pipeline) -> Self {
        Self {
            chosen: Chosen::Selection(Selection::All),
            settings: Settings {
                pipeline,
                run: Run::new(None, mailbox),
            },
        }
    }

    pub(crate) fn planned(mut self, plan: Plan) -> Self {
        self.chosen = Chosen::Plan(plan);
        self
    }

    /// Extracts only the messages `selection` names, in its order.
    #[must_use]
    pub fn selection(mut self, selection: Selection) -> Self {
        self.chosen = Chosen::Selection(selection);
        self
    }
}

struct Window<'frame, 'scope, Out, Job> {
    job: &'scope Job,
    pending: VecDeque<Receiver<JobOutcome<Out>>>,
    schedule: Schedule<'scope>,
    scope: &'frame Scope<'scope>,
    stop: &'scope AtomicBool,
    written: u64,
}

impl<'scope, Out, Job> Window<'_, 'scope, Out, Job>
where
    Out: Send + 'scope,
    Job: Fn(&[Range<usize>]) -> Result<Out, MboxTurboError> + Sync,
{
    fn cancelled(&self) -> Option<MboxTurboError> {
        let token = self.schedule.run.cancel?;
        token.is_cancelled().then(|| MboxTurboError::Cancelled {
            target: None,
            written: self.written,
        })
    }

    fn deliver_one<Deliver>(
        &mut self,
        outcome: JobOutcome<Out>,
        deliver: &mut Deliver,
    ) -> Result<(), MboxTurboError>
    where
        Deliver: FnMut(Out) -> Result<u64, MboxTurboError>,
    {
        let assembled = outcome.unwrap_or_else(|payload| resume_unwind(payload));
        let output = assembled?;
        if let Some(error) = self.cancelled() {
            return Err(error);
        }
        let rows = deliver(output)?;
        self.written = self.written.saturating_add(rows);
        Ok(())
    }

    fn drive<Deliver>(&mut self, deliver: &mut Deliver) -> Result<(), MboxTurboError>
    where
        Deliver: FnMut(Out) -> Result<u64, MboxTurboError>,
    {
        loop {
            self.fill();
            let Some(outcome) = self.next()? else {
                return Ok(());
            };
            self.fill();
            self.deliver_one(outcome, deliver)?;
        }
    }

    fn fill(&mut self) {
        let in_flight = in_flight_window();
        let chunk = self.schedule.chunk;
        while self.pending.len() < in_flight {
            let runs = self.schedule.plan.take(chunk);
            if runs.is_empty() {
                break;
            }
            for ahead in self.schedule.plan.peek(chunk) {
                self.schedule.run.mailbox.prefetch(ahead);
            }
            self.submit(runs);
        }
    }

    #[expect(
        clippy::panic,
        reason = "a job that vanished without a result must not read as a shorter stream"
    )]
    fn lost_job(&self) -> MboxTurboError {
        self.cancelled()
            .unwrap_or_else(|| panic!("a scheduled job ended without sending a result"))
    }

    fn next(&mut self) -> Result<Option<JobOutcome<Out>>, MboxTurboError> {
        let Some(receiver) = self.pending.pop_front() else {
            return Ok(None);
        };
        match wait_for(&receiver) {
            Ok(outcome) => Ok(Some(outcome)),
            Err(RecvError) => Err(self.lost_job()),
        }
    }

    fn submit(&mut self, runs: Vec<Range<usize>>) {
        let (sender, receiver) = sync_channel(1);
        let cancel = self.schedule.run.cancel;
        let job = self.job;
        let stop = self.stop;
        self.scope.spawn(move |_| {
            if stop.load(Ordering::Relaxed) || cancel.is_some_and(CancelToken::is_cancelled) {
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the scope would re-raise a panic only after every queued job ran; the \
                          payload travels to the driver, which re-raises it at once"
            )]
            let outcome = catch_unwind(AssertUnwindSafe(|| job(&runs)));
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

fn in_flight_window() -> usize {
    rayon::current_num_threads().saturating_mul(2)
}

/// Runs `job` over `schedule.plan` cut into `schedule.chunk`-sized pieces on the rayon pool, with
/// at most twice the pool's thread count of pieces planned or running, and hands each result to
/// `deliver` on the calling thread in plan order. `deliver` returns how many rows it consumed,
/// which a [`MboxTurboError::Cancelled`] reports as `written`.
pub(crate) fn run_ordered<Out, Job, Deliver>(
    schedule: Schedule<'_>,
    job: &Job,
    deliver: &mut Deliver,
) -> Result<(), MboxTurboError>
where
    Out: Send,
    Job: Fn(&[Range<usize>]) -> Result<Out, MboxTurboError> + Sync,
    Deliver: FnMut(Out) -> Result<u64, MboxTurboError>,
{
    let stop = AtomicBool::new(false);
    rayon::in_place_scope(|scope| {
        let _stopper = StopOnDrop(&stop);
        let mut window = Window {
            job,
            pending: VecDeque::new(),
            schedule,
            scope,
            stop: &stop,
            written: 0,
        };
        window.drive(deliver)
    })
}

fn wait_for<Out>(receiver: &Receiver<JobOutcome<Out>>) -> Result<JobOutcome<Out>, RecvError> {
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
#[expect(
    clippy::disallowed_types,
    reason = "tests: fixtures build Arrow handles and share probes through Arc"
)]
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
            Extraction::new(mailbox, pipeline)
                .planned(Plan::whole(count))
                .execute(|_batch| Ok(()))
        })
    }

    #[test]
    fn batches_are_delivered_in_plan_order() {
        let (_file, mailbox) = numbered_mailbox(30);
        let pipeline = Pipeline::new(vec![Column::Position], 4);
        let mut positions: Vec<u64> = Vec::new();
        Extraction::new(&mailbox, &pipeline)
            .execute(|batch| {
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
            Extraction::new(&mailbox, &pipeline)
                .cancel_token(&probe.token)
                .execute(|_batch| Ok(()))
        });
        assert!(
            matches!(result, Err(MboxTurboError::Cancelled { target: None, .. })),
            "a cancelled extraction reports Cancelled instead of a shorter successful stream"
        );
        assert!(
            probe.after_cancel.load(Ordering::SeqCst) <= pool.current_num_threads(),
            "at most one running batch per pool thread starts after the cancel"
        );
    }

    #[test]
    fn a_token_cancelled_by_the_first_job_stops_the_scan_within_the_in_flight_window() {
        let (_file, mailbox) = numbered_mailbox(40);
        let token = CancelToken::new();
        let ran = AtomicUsize::new(0);
        let job = |_runs: &[Range<usize>]| {
            if ran.fetch_add(1, Ordering::SeqCst) == 0 {
                token.cancel();
            }
            Ok(())
        };
        let schedule = Schedule::new(Plan::whole(40), Run::new(Some(&token), &mailbox), 1);
        let (result, in_flight) = pool(2).install(|| {
            let result = run_ordered(schedule, &job, &mut |()| Ok(1));
            (result, in_flight_window())
        });
        assert!(
            matches!(result, Err(MboxTurboError::Cancelled { target: None, .. })),
            "a token cancelled while the first chunk is handled ends the run with Cancelled"
        );
        let worked = ran.load(Ordering::SeqCst);
        assert!(
            worked <= in_flight.saturating_add(1),
            "{worked} chunks ran; the cancel leaves at most the {in_flight} in flight plus one"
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
            let result = Extraction::new(&mailbox, &pipeline).execute(deliver);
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
