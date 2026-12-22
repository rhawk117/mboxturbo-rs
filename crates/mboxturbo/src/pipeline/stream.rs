use std::any::Any;
use std::collections::VecDeque;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
#[expect(
    clippy::disallowed_types,
    reason = "shared cancellation: detached rayon jobs read the flag the queue sets"
)]
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvError, SyncSender, TryRecvError, sync_channel};
use std::thread;

#[derive(Debug)]
pub(crate) struct BatchExtractionQueue<T> {
    #[expect(
        clippy::disallowed_types,
        reason = "shared cancellation: detached rayon jobs read the flag the queue sets"
    )]
    cancelled: Arc<AtomicBool>,
    pending: VecDeque<NumberedBatchReceiver<T>>,
    submitted: usize,
}

type NumberedBatchReceiver<T> = (usize, Receiver<BatchOrPanic<T>>);

pub(crate) type BatchOrPanic<T> = Result<T, Box<dyn Any + Send>>;

impl<T: Send + 'static> BatchExtractionQueue<T> {
    pub(crate) fn in_flight(&self) -> usize {
        self.pending.len()
    }

    #[expect(
        clippy::disallowed_types,
        reason = "shared cancellation: detached rayon jobs read the flag the queue sets"
    )]
    pub(crate) fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            pending: VecDeque::new(),
            submitted: 0,
        }
    }

    #[expect(
        clippy::panic,
        reason = "a job that vanished without a result must not read as a shorter stream"
    )]
    pub(crate) fn next(&mut self) -> Option<T> {
        let (job, receiver) = self.pending.pop_front()?;
        match wait_for(&receiver) {
            Ok(Ok(result)) => Some(result),
            Ok(Err(payload)) => resume_unwind(payload),
            Err(RecvError) => panic!("extraction job {job} ended without sending a result"),
        }
    }

    #[expect(
        clippy::disallowed_types,
        reason = "shared cancellation: detached rayon jobs read the flag the queue sets"
    )]
    pub(crate) fn submit<F>(&mut self, job: F)
    where
        F: FnOnce() -> T + Send + 'static,
    {
        let (sender, receiver) = sync_channel(1);
        let cancelled = Arc::clone(&self.cancelled);
        rayon::spawn(move || {
            if cancelled.load(Ordering::Relaxed) {
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "rayon::spawn aborts on a panic; BatchExtractionQueue::next re-raises it"
            )]
            let batch_or_panic = catch_unwind(AssertUnwindSafe(job));
            send_ignoring_dropped_stream(&sender, batch_or_panic);
        });
        self.pending.push_back((self.submitted, receiver));
        self.submitted = self.submitted.saturating_add(1);
    }
}

impl<T> Drop for BatchExtractionQueue<T> {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

fn send_ignoring_dropped_stream<T>(sender: &SyncSender<BatchOrPanic<T>>, batch: BatchOrPanic<T>) {
    drop(sender.send(batch));
}

pub(crate) fn in_flight_window() -> usize {
    rayon::current_num_threads().saturating_mul(2)
}

pub(crate) fn wait_for<T>(
    receiver: &Receiver<BatchOrPanic<T>>,
) -> Result<BatchOrPanic<T>, RecvError> {
    if rayon::current_thread_index().is_none() {
        return receiver.recv();
    }
    loop {
        match receiver.try_recv() {
            Ok(batch_or_panic) => return Ok(batch_or_panic),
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
    use std::panic::panic_any;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::{Sender, channel};
    use std::time::Duration;

    use super::*;

    const STUCK: Duration = Duration::from_secs(60);

    fn pool(threads: usize) -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .expect("test thread pool builds")
    }

    #[test]
    fn the_first_result_is_returned_while_a_later_job_is_still_running() {
        let pool = pool(2);
        let (release, released) = channel::<()>();
        let mut stream = BatchExtractionQueue::new();
        pool.install(|| {
            stream.submit(|| 0_u32);
            stream.submit(move || {
                released
                    .recv_timeout(STUCK)
                    .expect("the test releases the second job after reading the first result");
                1
            });
        });
        assert_eq!(
            stream.next(),
            Some(0),
            "the first result must not wait for the second job"
        );
        release.send(()).expect("the second job is still waiting");
        assert_eq!(stream.next(), Some(1), "results keep submission order");
        assert_eq!(stream.next(), None, "nothing is left in flight");
    }

    #[test]
    fn results_keep_submission_order_when_later_jobs_finish_first() {
        let pool = pool(2);
        let (release, released) = channel::<()>();
        let mut stream = BatchExtractionQueue::new();
        pool.install(|| {
            stream.submit(move || {
                released
                    .recv_timeout(STUCK)
                    .expect("the test releases the first job after the second finished");
                0_u32
            });
            stream.submit(|| 1);
        });
        release.send(()).expect("the first job is still waiting");
        assert_eq!(stream.next(), Some(0), "the older job is returned first");
        assert_eq!(stream.next(), Some(1), "the younger job follows");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test observes the panic BatchExtractionQueue::next re-raises"
    )]
    fn a_job_panic_is_re_raised_by_next_and_the_stream_still_drops_cleanly() {
        let pool = pool(2);
        let mut stream = BatchExtractionQueue::new();
        pool.install(|| {
            stream.submit(|| 0_u32);
            stream.submit(|| -> u32 { panic_any("job two failed") });
            stream.submit(|| 2);
        });
        assert_eq!(
            stream.next(),
            Some(0),
            "the job before the panic is unaffected"
        );
        let payload = catch_unwind(AssertUnwindSafe(|| stream.next()))
            .expect_err("the panicking job's result re-raises on the reader");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"job two failed"),
            "the original payload is re-raised, not a wrapper"
        );
        assert_eq!(
            stream.next(),
            Some(2),
            "the job after the panic is still delivered"
        );
        drop(stream);
        pool.install(|| ());
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test observes the panic BatchExtractionQueue::next raises for a silent job"
    )]
    fn a_job_that_ends_without_a_result_panics_next_instead_of_ending_the_stream() {
        let pool = pool(1);
        let mut stream = BatchExtractionQueue::new();
        pool.install(|| stream.submit(|| 0_u32));
        assert_eq!(
            stream.next(),
            Some(0),
            "the job before cancellation is delivered"
        );
        // the state a drop leaves behind, reached here without dropping so next can still run
        stream.cancelled.store(true, Ordering::Relaxed);
        pool.install(|| stream.submit(|| 1));
        let payload = catch_unwind(AssertUnwindSafe(|| stream.next()))
            .expect_err("a job that vanished must not read as a shorter stream");
        assert_eq!(
            payload.downcast_ref::<String>().map(String::as_str),
            Some("extraction job 1 ended without sending a result"),
            "the panic names the job that sent nothing"
        );
    }

    fn gated_job(
        ran: &Arc<AtomicUsize>,
        started: &Sender<()>,
        gate: &Arc<Mutex<Receiver<()>>>,
    ) -> impl FnOnce() + Send + 'static {
        let count = Arc::clone(ran);
        let signal = started.clone();
        let held = Arc::clone(gate);
        move || {
            let _previous = count.fetch_add(1, Ordering::SeqCst);
            signal.send(()).expect("the test waits for the start");
            held.lock()
                .expect("no job panics while holding the gate")
                .recv_timeout(STUCK)
                .expect("the test releases the running job after the drop");
        }
    }

    #[test]
    fn dropping_the_stream_skips_jobs_that_have_not_started() {
        let pool = pool(1);
        let ran = Arc::new(AtomicUsize::new(0));
        let (release, held) = channel::<()>();
        let (started_sender, started) = channel::<()>();
        let mut stream = BatchExtractionQueue::new();
        let gate = Arc::new(Mutex::new(held));
        pool.install(|| {
            for _ in 0..9_u8 {
                stream.submit(gated_job(&ran, &started_sender, &gate));
            }
        });
        started.recv_timeout(STUCK).expect("the first job starts");
        drop(stream);
        release.send(()).expect("the running job is still waiting");
        pool.install(|| ());
        assert_eq!(
            ran.load(Ordering::SeqCst),
            1,
            "only the job already running when the stream was dropped did any work"
        );
    }
}
