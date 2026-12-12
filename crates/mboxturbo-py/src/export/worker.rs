use std::panic::resume_unwind;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use mboxturbo::{Export, ExportSummary, Exporter, Progress};
use pyo3::prelude::*;

use crate::errors::into_py_err;
use crate::policy::MailboxExporterOptions;

const SIGNAL_INTERVAL: Duration = Duration::from_millis(50);

struct WorkerDone<'flag> {
    caller: thread::Thread,
    flag: &'flag AtomicBool,
}

impl Drop for WorkerDone<'_> {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Release);
        self.caller.unpark();
    }
}

pub(super) fn run_export(
    export: Export<'_>,
    sink: &mut dyn Exporter,
    options: &Bound<'_, MailboxExporterOptions>,
) -> PyResult<ExportSummary> {
    let py = options.py();
    let settings = options.get();
    let token = settings
        .cancel_token()
        .map_or_else(mboxturbo::CancelToken::new, |wrapped| {
            wrapped.get().inner.clone()
        });
    let (raised_sender, raised) = mpsc::channel::<PyErr>();
    let watched = export.cancel_token(token.clone());
    let armed = match settings.progress_callback(py) {
        Some(callback) => watched.on_progress(forwarding(callback, token.clone(), raised_sender)),
        None => watched,
    };
    let (result, interrupt) =
        wait_for_worker(py, &token, move || armed.commit(sink).map_err(Box::new));
    match (result, raised.try_iter().next().or(interrupt)) {
        (Ok(summary), None) => Ok(summary),
        (Ok(_finished_first), Some(cause)) => Err(cause),
        (Err(error), cause) => {
            let stopped = into_py_err(py, *error);
            stopped.set_cause(py, cause);
            Err(stopped)
        },
    }
}

fn wait_for_worker<T>(
    py: Python<'_>,
    token: &mboxturbo::CancelToken,
    work: impl FnOnce() -> T + Send,
) -> (T, Option<PyErr>)
where
    T: Send,
{
    let done = AtomicBool::new(false);
    let guard = WorkerDone {
        flag: &done,
        caller: thread::current(),
    };
    thread::scope(|scope| {
        let worker = scope.spawn(move || {
            let _guard = guard;
            work()
        });
        let mut interrupt = None;
        while !done.load(Ordering::Acquire) && !worker.is_finished() {
            py.detach(|| thread::park_timeout(SIGNAL_INTERVAL));
            if interrupt.is_none()
                && let Err(signal) = py.check_signals()
            {
                token.cancel();
                interrupt = Some(signal);
            }
        }
        let result = py
            .detach(move || worker.join())
            .unwrap_or_else(|payload| resume_unwind(payload));
        (result, interrupt)
    })
}

fn forwarding(
    callback: Py<PyAny>,
    token: mboxturbo::CancelToken,
    raised: Sender<PyErr>,
) -> impl FnMut(Progress) + Send {
    move |report| {
        if token.is_cancelled() {
            return;
        }
        Python::attach(|py| {
            let Err(error) = callback.call1(py, (report.messages, report.total)) else {
                return;
            };
            token.cancel();
            if let Err(lost) = raised.send(error) {
                lost.0.write_unraisable(py, None);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::any::Any;
    use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
    use std::time::Instant;

    use super::*;

    fn panicking_worker() -> u8 {
        panic_any("worker blew up")
    }

    fn resumed_panic_of_worker() -> Result<(), Box<dyn Any + Send>> {
        let token = mboxturbo::CancelToken::new();
        #[expect(
            clippy::disallowed_methods,
            reason = "the test contains the resumed worker panic to inspect its payload"
        )]
        let outcome = Python::attach(|py| {
            catch_unwind(AssertUnwindSafe(|| {
                wait_for_worker(py, &token, panicking_worker)
            }))
        });
        outcome.map(|_| ())
    }

    #[test]
    fn a_panicking_worker_resumes_its_panic_on_the_caller_without_hanging() {
        Python::initialize();
        let started = Instant::now();
        let (sender, receiver) = mpsc::channel();
        // A send fails only once the receiver has timed out, and the test has already failed then.
        let _runner = thread::spawn(move || drop(sender.send(resumed_panic_of_worker())));
        let outcome = receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("the caller stops waiting for the panicking worker within the timeout");
        let payload = outcome.expect_err("the worker panic is resumed on the caller");
        assert_eq!(
            payload.downcast_ref::<&str>(),
            Some(&"worker blew up"),
            "the original panic payload reaches the caller (OWN-01: the wait used to hang)"
        );
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the caller stops waiting promptly after the panic"
        );
    }

    #[test]
    fn a_returning_worker_hands_back_its_value_and_no_interrupt() {
        Python::initialize();
        let (value, interrupt) =
            Python::attach(|py| wait_for_worker(py, &mboxturbo::CancelToken::new(), || 7_u8));
        assert_eq!(value, 7, "the worker's value is returned");
        assert!(interrupt.is_none(), "no signal was raised");
    }
}
