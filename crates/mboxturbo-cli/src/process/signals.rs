use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use std::{io, thread};

use mboxturbo::CancelToken;
#[cfg(windows)]
use signal_hook::consts::signal::SIGBREAK;
#[cfg(unix)]
use signal_hook::consts::signal::SIGHUP;
use signal_hook::consts::signal::{SIGINT, SIGTERM};
use signal_hook::flag;

const POLL: Duration = Duration::from_millis(20);

#[cfg(unix)]
const HANDLED: [(i32, u8); 3] = [(SIGHUP, 129), (SIGINT, 130), (SIGTERM, 143)];

#[cfg(windows)]
const HANDLED: [(i32, u8); 3] = [(SIGINT, 130), (SIGBREAK, 130), (SIGTERM, 143)];

type Arrival = (u8, Arc<AtomicBool>);

#[derive(Debug)]
pub(crate) struct Interrupts {
    arrivals: Vec<Arrival>,
}

impl Interrupts {
    pub(crate) fn code(&self) -> Option<u8> {
        self.arrivals
            .iter()
            .find(|(_, arrived)| arrived.load(Ordering::Acquire))
            .map(|&(code, _)| code)
    }

    pub(crate) fn watch(cancel: CancelToken) -> io::Result<Self> {
        let armed = Arc::new(AtomicBool::new(false));
        let arrivals = HANDLED
            .iter()
            .map(|&(signal, code)| register(signal, code, &armed))
            .collect::<io::Result<Vec<_>>>()?;
        let watched = arrivals.clone();
        drop(thread::spawn(move || cancel_on_arrival(&watched, &cancel)));
        Ok(Self { arrivals })
    }
}

fn register(signal: i32, code: u8, armed: &Arc<AtomicBool>) -> io::Result<Arrival> {
    let own = Arc::new(AtomicBool::new(false));
    let _shutdown =
        flag::register_conditional_shutdown(signal, i32::from(code), Arc::clone(armed))?;
    let _arm = flag::register(signal, Arc::clone(armed))?;
    let _own = flag::register(signal, Arc::clone(&own))?;
    Ok((code, own))
}

fn cancel_on_arrival(arrivals: &[Arrival], cancel: &CancelToken) {
    while !arrivals
        .iter()
        .any(|(_, arrived)| arrived.load(Ordering::Acquire))
    {
        thread::sleep(POLL);
    }
    cancel.cancel();
}
