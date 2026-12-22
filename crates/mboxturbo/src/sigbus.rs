use std::ffi::{c_int, c_void};
use std::fs::File;
use std::io::{Error, ErrorKind};
use std::os::fd::AsRawFd as _;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, AtomicPtr, AtomicUsize, Ordering};
use std::{hint, mem, ptr};

use libc::{SA_ONSTACK, SA_SIGINFO, SIG_DFL, SIG_IGN, SIGBUS, siginfo_t};

// A full registry still maps the file: the mapping only goes unnamed, and a fault in it is
// handed to the previous action as if this module were absent.
const CAPACITY: usize = 256;

// A slot is FREE, CLAIMED while its owner fills or clears it, or LIVE plus the number of signal
// handlers reading it, so the owner can wait for readers before it frees the message.
const CLAIMED: usize = 1;
const FREE: usize = 0;
const LIVE: usize = 2;

static INSTALLED: OnceLock<bool> = OnceLock::new();
static PREVIOUS: OnceLock<libc::sigaction> = OnceLock::new();
static SLOTS: [Slot; CAPACITY] = [const { Slot::new() }; CAPACITY];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    // A fault the kernel raised on a load, carrying the faulting address.
    Fault(usize),
    // kill, raise or tgkill, without an address. Python's faulthandler re-raises a fault this
    // way after restoring this handler, so a sent signal is ours when one of our files is short.
    Sent,
}

#[derive(Debug)]
pub(crate) struct Registration {
    _message: Box<[u8]>,
    slot: Option<&'static Slot>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            slot.release();
        }
    }
}

#[derive(Debug)]
struct Slot {
    fd: AtomicI32,
    len: AtomicUsize,
    message: AtomicPtr<u8>,
    message_len: AtomicUsize,
    start: AtomicUsize,
    state: AtomicUsize,
}

impl Slot {
    fn claim(&self) -> bool {
        self.state
            .compare_exchange(FREE, CLAIMED, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    fn contains(&self, address: usize) -> bool {
        let start = self.start.load(Ordering::Relaxed);
        address
            .checked_sub(start)
            .is_some_and(|offset| offset < self.len.load(Ordering::Relaxed))
    }

    #[expect(
        unsafe_code,
        reason = "fstat on the descriptor the registered mapping keeps open; async-signal-safe"
    )]
    fn is_truncated(&self) -> bool {
        let mut status = mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: the owner releases the slot before it closes the descriptor, and `release`
        // waits for this reader, so the descriptor is still the mapped file's. fstat only writes
        // `status`.
        if unsafe { libc::fstat(self.fd.load(Ordering::Relaxed), status.as_mut_ptr()) } != 0_i32 {
            return false;
        }
        // SAFETY: fstat succeeded, so it initialised `status`.
        let size = unsafe { status.assume_init() }.st_size;
        usize::try_from(size).is_ok_and(|size_bytes| size_bytes < self.len.load(Ordering::Relaxed))
    }

    const fn new() -> Self {
        Self {
            fd: AtomicI32::new(-1),
            len: AtomicUsize::new(0),
            message: AtomicPtr::new(ptr::null_mut()),
            message_len: AtomicUsize::new(0),
            start: AtomicUsize::new(0),
            state: AtomicUsize::new(FREE),
        }
    }

    fn publish(&self, message: &mut [u8]) {
        self.message.store(message.as_mut_ptr(), Ordering::Relaxed);
        self.message_len.store(message.len(), Ordering::Relaxed);
        self.state.store(LIVE, Ordering::Release);
    }

    fn read(&self, reads: impl FnOnce(&Self) -> bool) -> bool {
        let mut state = self.state.load(Ordering::Relaxed);
        loop {
            if state < LIVE {
                return false;
            }
            match self.state.compare_exchange_weak(
                state,
                state.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(current) => state = current,
            }
        }
        let result = reads(self);
        #[expect(
            unused_results,
            reason = "the reader count before the decrement is not needed"
        )]
        self.state.fetch_sub(1, Ordering::Release);
        result
    }

    fn release(&self) {
        // A reader is a signal handler that only writes and returns, so the wait is short, and a
        // handler never waits on a slot, so one interrupting this loop cannot deadlock it.
        while self
            .state
            .compare_exchange_weak(LIVE, CLAIMED, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            hint::spin_loop();
        }
        self.state.store(FREE, Ordering::Release);
    }

    fn report(&self) {
        let bytes = self.message.load(Ordering::Relaxed).cast_const();
        let len = self.message_len.load(Ordering::Relaxed);
        write_all(bytes, len, write_stderr);
    }

    fn watch(&self, file: &File, mapping: &[u8]) {
        self.start.store(mapping.as_ptr().addr(), Ordering::Relaxed);
        self.len.store(mapping.len(), Ordering::Relaxed);
        self.fd.store(file.as_raw_fd(), Ordering::Relaxed);
    }
}

// A write interrupted by a signal before it wrote anything is retried, and a short write is
// continued from where it stopped; any other failure, or a write of nothing, gives up on the rest
// of the line, since there is nowhere left to report to. `write` is a parameter so tests can feed
// it interruptions and short counts; the handler passes `write_stderr`, which allocates nothing.
fn write_all(
    mut next: *const u8,
    mut remaining: usize,
    mut write: impl FnMut(*const u8, usize) -> Result<usize, Error>,
) {
    while remaining > 0 {
        match write(next, remaining) {
            Ok(0) => return,
            Ok(written) => {
                remaining = remaining.saturating_sub(written);
                next = next.wrapping_add(written);
            },
            Err(error) if error.kind() == ErrorKind::Interrupted => {},
            Err(_) => return,
        }
    }
}

#[expect(
    unsafe_code,
    reason = "write(2) of the registered message bytes from a signal handler"
)]
fn write_stderr(bytes: *const u8, len: usize) -> Result<usize, Error> {
    // SAFETY: the message is a live allocation holding at least `len` bytes from `bytes`: its
    // owner frees it only after `release`, which waits until this reader has left the slot.
    let result = unsafe { libc::write(libc::STDERR_FILENO, bytes.cast(), len) };
    usize::try_from(result).map_err(|_ignored| Error::last_os_error())
}

pub(crate) fn register(file: &File, mapping: &[u8]) -> Registration {
    let _: &bool = INSTALLED.get_or_init(install);
    let mut message = message(file);
    let slot = if mapping.is_empty() {
        None
    } else {
        SLOTS.iter().find(|slot| slot.claim())
    };
    if let Some(claimed) = slot {
        claimed.watch(file, mapping);
        claimed.publish(&mut message);
    }
    Registration {
        _message: message,
        slot,
    }
}

#[expect(
    unsafe_code,
    reason = "the SA_SIGINFO handler reads the kernel's siginfo; it allocates, locks and panics \
              nowhere"
)]
extern "C" fn on_sigbus(signal: c_int, info: *mut siginfo_t, context: *mut c_void) {
    let origin = origin(info);
    if SLOTS.iter().any(|slot| reports(slot, origin)) {
        die(origin);
    } else {
        // SAFETY: these are the arguments the kernel passed to this handler.
        unsafe {
            chain(signal, info, context);
        }
    }
}

#[expect(
    unsafe_code,
    reason = "reads the siginfo the kernel passed to the signal handler"
)]
fn origin(info: *const siginfo_t) -> Origin {
    // SAFETY: with SA_SIGINFO the kernel passes a valid siginfo; a library chaining to this
    // handler without one passes null, which reads as a sent signal.
    let Some(details) = (unsafe { info.as_ref() }) else {
        return Origin::Sent;
    };
    if details.si_code <= 0_i32 {
        return Origin::Sent;
    }
    // SAFETY: a positive si_code is a kernel-generated fault, for which si_addr is set.
    Origin::Fault(unsafe { details.si_addr() }.addr())
}

fn reports(slot: &Slot, origin: Origin) -> bool {
    slot.read(|live| {
        let ours = match origin {
            Origin::Fault(address) => live.contains(address),
            Origin::Sent => live.is_truncated(),
        };
        if ours {
            live.report();
        }
        ours
    })
}

fn die(origin: Origin) {
    match origin {
        // Returning re-executes the faulting load under the previous action, so faulthandler
        // still prints its traceback and, with no other handler, the default kills the process.
        Origin::Fault(_) => ensure_action_restored(&previous()),
        Origin::Sent => {
            ensure_action_restored(&default_action());
            raise_pending();
        },
    }
}

#[expect(
    unsafe_code,
    reason = "calls the previous handler with the arguments the kernel gave this one"
)]
unsafe fn chain(signal: c_int, info: *mut siginfo_t, context: *mut c_void) {
    let previous = previous();
    let sent = origin(info) == Origin::Sent;
    match previous.sa_sigaction {
        SIG_DFL => {
            ensure_action_restored(&previous);
            if sent {
                raise_pending();
            }
        },
        // A sent signal stays ignored; a fault re-executes under SIG_IGN and the kernel kills.
        SIG_IGN => {
            if !sent {
                ensure_action_restored(&previous);
            }
        },
        address if previous.sa_flags & SA_SIGINFO != 0_i32 => {
            // SAFETY: the previous action declared SA_SIGINFO, so its handler takes these three
            // arguments, and they are the ones the kernel passed for this signal.
            let handler: extern "C" fn(c_int, *mut siginfo_t, *mut c_void) =
                unsafe { mem::transmute(handler_pointer(address)) };
            handler(signal, info, context);
        },
        address => {
            // SAFETY: without SA_SIGINFO the previous handler takes the signal number alone.
            let handler: extern "C" fn(c_int) = unsafe { mem::transmute(handler_pointer(address)) };
            handler(signal);
        },
    }
}

#[expect(
    clippy::as_conversions,
    reason = "sigaction stores a handler as an integer; only `as` turns it back into a pointer"
)]
const fn handler_pointer(address: libc::sighandler_t) -> *const () {
    address as *const ()
}

// `install` stores the previous action before it installs the handler, so the default is only
// reached when a foreign library chains to this handler before `install` ran.
fn previous() -> libc::sigaction {
    PREVIOUS.get().copied().unwrap_or_else(default_action)
}

#[expect(
    unsafe_code,
    reason = "an all-zero sigaction is plain data, the default action once SIG_DFL is set"
)]
const fn default_action() -> libc::sigaction {
    // SAFETY: every field of sigaction is an integer, a signal mask or a nullable function
    // pointer, all of which are valid when zero.
    let mut action: libc::sigaction = unsafe { mem::zeroed() };
    action.sa_sigaction = SIG_DFL;
    action
}

#[expect(
    unsafe_code,
    reason = "sigaction is async-signal-safe and copies the action it is given"
)]
fn restore(action: &libc::sigaction) -> bool {
    // SAFETY: `action` is a sigaction read from the kernel or built by `default_action`.
    unsafe { libc::sigaction(SIGBUS, action, ptr::null_mut()) == 0_i32 }
}

// sigaction fails here only with EINVAL for a bad signal number, and SIGBUS is valid, so a
// failure means the process state is broken. The handler then falls back to SIG_DFL so the
// fault still ends in SIGBUS, and when even that fails it aborts: returning would re-execute
// the fault under this handler forever.
#[expect(
    unsafe_code,
    reason = "abort is async-signal-safe and ends a process whose signal action cannot be set"
)]
fn ensure_action_restored(action: &libc::sigaction) {
    if restore(action) || restore(&default_action()) {
        return;
    }
    // Reached only when sigaction cannot set SIGBUS at all: the process ends by SIGABRT.
    // SAFETY: abort takes no arguments and never returns.
    unsafe { libc::abort() }
}

#[expect(
    unsafe_code,
    reason = "raise is async-signal-safe; the signal it sends stays pending until the handler \
              returns"
)]
fn raise_pending() {
    // SAFETY: SIGBUS is blocked while this handler runs (no SA_NODEFER), so the raised signal
    // stays pending and reaches the action just restored as soon as the handler returns. raise
    // fails only for an invalid signal number, and SIGBUS is valid; if it fails anyway, returning
    // would resume the interrupted code, so the process aborts.
    if unsafe { libc::raise(SIGBUS) } != 0_i32 {
        // SAFETY: abort takes no arguments and never returns.
        unsafe { libc::abort() }
    }
}

#[expect(
    unsafe_code,
    reason = "sigaction installs a process-wide handler and reads the action it replaces"
)]
fn install() -> bool {
    let mut previous = default_action();
    // SAFETY: a null new action only reads the current one into `previous`.
    if unsafe { libc::sigaction(SIGBUS, ptr::null(), &raw mut previous) } != 0_i32 {
        return false;
    }
    // Stored before the handler is installed, so the handler always finds it.
    let _: &libc::sigaction = PREVIOUS.get_or_init(|| previous);
    let mut action = default_action();
    action.sa_sigaction = handler_address(on_sigbus);
    // SA_ONSTACK keeps a chained stack-overflow handler (Rust's, on macOS) on the alternate stack.
    action.sa_flags = SA_SIGINFO | SA_ONSTACK;
    // A failure of either call below leaves the handler uninstalled: SIGBUS then keeps the action
    // it had, and a truncated mapping dies without the message.
    // SAFETY: sigemptyset initialises the mask it is given.
    if unsafe { libc::sigemptyset(&raw mut action.sa_mask) } != 0_i32 {
        return false;
    }
    // SAFETY: sigaction copies `action`, whose handler has the SA_SIGINFO signature and lives for
    // the whole process.
    let installed = unsafe { libc::sigaction(SIGBUS, &raw const action, ptr::null_mut()) } == 0_i32;
    // A failure leaves the handler uninstalled, as with the two failures above; it can only be
    // EINVAL for a bad signal number, so a debug build stops on it. A release build records the
    // failure for `installed`.
    debug_assert!(installed, "sigaction rejected SIGBUS");
    installed
}

pub(crate) fn installed() -> bool {
    matches!(INSTALLED.get(), Some(true))
}

#[expect(
    clippy::as_conversions,
    clippy::fn_to_numeric_cast_any,
    reason = "sigaction stores a handler as an integer; only `as` turns a function into one"
)]
fn handler_address(
    handler: extern "C" fn(c_int, *mut siginfo_t, *mut c_void),
) -> libc::sighandler_t {
    handler as libc::sighandler_t
}

fn message(file: &File) -> Box<[u8]> {
    format!(
        "mboxturbo: {} was truncated or could not be read while it was being read; \
         the process cannot continue\n",
        file_name(file)
    )
    .into_bytes()
    .into_boxed_slice()
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn file_name(file: &File) -> String {
    use std::fs;

    fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .map_or_else(|_| unnamed(file), |path| path.display().to_string())
}

#[cfg(target_vendor = "apple")]
#[expect(
    unsafe_code,
    reason = "fcntl(F_GETPATH) into a MAXPATHLEN buffer, as the macOS manual requires"
)]
fn file_name(file: &File) -> String {
    let mut buffer = [0_u8; 1024];
    // SAFETY: F_GETPATH writes at most MAXPATHLEN (1024) bytes, NUL included, into the buffer.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETPATH, buffer.as_mut_ptr()) } == -1_i32 {
        return unnamed(file);
    }
    std::ffi::CStr::from_bytes_until_nul(&buffer).map_or_else(
        |_| unnamed(file),
        |path| path.to_string_lossy().into_owned(),
    )
}

#[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
fn file_name(file: &File) -> String {
    unnamed(file)
}

fn unnamed(file: &File) -> String {
    format!("the file mapped from descriptor {}", file.as_raw_fd())
}

#[cfg(test)]
mod tests {
    use std::io::{Error, ErrorKind};
    use std::slice;

    use super::{installed, register, write_all};

    #[expect(
        unsafe_code,
        reason = "the fake writer reads back the bytes write_all hands it from a live slice"
    )]
    fn collect(bytes: &[u8], mut script: Vec<Result<usize, ErrorKind>>) -> (Vec<u8>, usize) {
        script.reverse();
        let mut out = Vec::new();
        let mut calls = 0_usize;
        write_all(bytes.as_ptr(), bytes.len(), |next, remaining| {
            calls = calls.saturating_add(1);
            let step = script
                .pop()
                .expect("the script has a step for every write call");
            let count = step.map_err(Error::from)?.min(remaining);
            // SAFETY: `next` points into `bytes` with at least `remaining >= count` bytes left.
            out.extend_from_slice(unsafe { slice::from_raw_parts(next, count) });
            Ok(count)
        });
        (out, calls)
    }

    #[test]
    fn a_write_interrupted_before_any_byte_is_retried() {
        let (out, calls) = collect(
            b"line\n",
            vec![
                Err(ErrorKind::Interrupted),
                Err(ErrorKind::Interrupted),
                Ok(5),
            ],
        );
        assert_eq!(
            out, b"line\n",
            "the line is written after the interruptions"
        );
        assert_eq!(calls, 3, "each interrupted call is retried");
    }

    #[test]
    fn registering_a_mapping_records_an_installed_handler() {
        let file = tempfile::tempfile().expect("a temporary file opens");
        let _registration = register(&file, b"mapped");
        assert!(
            installed(),
            "a normal Unix host accepts sigaction for SIGBUS"
        );
    }

    #[test]
    fn a_short_write_continues_with_the_remaining_bytes() {
        let (out, calls) = collect(b"line\n", vec![Ok(2), Ok(1), Ok(2)]);
        assert_eq!(
            out, b"line\n",
            "every byte is written exactly once, in order"
        );
        assert_eq!(calls, 3, "the write continues until the line is complete");
    }

    #[test]
    fn a_write_of_nothing_gives_up_on_the_rest_of_the_line() {
        let (out, calls) = collect(b"line\n", vec![Ok(2), Ok(0)]);
        assert_eq!(
            out, b"li",
            "a zero write stops after the bytes already written"
        );
        assert_eq!(calls, 2, "no write is attempted after a zero write");
    }

    #[test]
    fn a_failed_write_gives_up_on_the_rest_of_the_line() {
        let (out, calls) = collect(b"line\n", vec![Err(ErrorKind::BrokenPipe)]);
        assert!(out.is_empty(), "nothing is written after a hard failure");
        assert_eq!(calls, 1, "a hard failure is not retried");
    }
}
