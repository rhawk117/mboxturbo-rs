#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal helpers \
              cannot join it"
)]
mod methods;

use std::convert::identity;
use std::ffi::{CStr, CString};
use std::iter::successors;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use mboxturbo::{IndexPolicy, MailboxBuilder};
use pyo3::IntoPyObjectExt as _;
use pyo3::exceptions::{
    PyIndexError, PyOverflowError, PyResourceWarning, PyRuntimeWarning, PyValueError,
};
use pyo3::prelude::*;
use pyo3::types::{PySlice, PyTuple};
use rayon::prelude::*;

pub(crate) use self::methods::{disable_memory_leak_warnings, index_mbox_file};
use crate::entries::{EntryIterator, MboxEntries, read_positions};
use crate::entry::{AttachmentLoad, PyMboxEntry, ReadEntry};
use crate::errors::{MailboxLockWarning, MboxTurboError, closed, into_py_err};
use crate::export::{MboxSelection, select_columns};
use crate::message::PyMboxMessage;
use crate::policy::SelectionOptions;
use crate::selectors::selected_columns;

static LEAK_WARNINGS: AtomicBool = AtomicBool::new(true);

const LEAK_ADVICE: &str = concat!(
    "open it with `with Mailbox(...)` or call close(); ",
    "mboxturbo.disable_memory_leak_warnings() silences this",
);

const LEAK_WARNING: &CStr = c"unclosed Mailbox: open it with `with Mailbox(...)` or call close(); \
    mboxturbo.disable_memory_leak_warnings() silences this";

pub(crate) type Shared = Arc<mboxturbo::Mailbox>;

#[derive(Debug)]
struct Slot(RwLock<Option<Shared>>);

impl Slot {
    fn clear(&self) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn get(&self) -> PyResult<Shared> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(closed)
    }

    fn is_open(&self) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
}

#[derive(Debug)]
pub(crate) struct Cursor(AtomicUsize);

impl Cursor {
    #[expect(
        clippy::disallowed_methods,
        reason = "the update closure always returns Some, so try_update never returns Err and \
                  both arms of the Result carry the previous position"
    )]
    pub(crate) fn advance(&self, step: usize) -> usize {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |at| {
                Some(at.saturating_add(step))
            })
            .unwrap_or_else(identity)
    }

    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    pub(crate) fn position(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// An mbox file mapped read-only and indexed in parallel.
///
/// Without ``index``, the index is saved beside the mailbox as ``<path>.mbxidx`` and reused
/// while it matches; a directory that cannot be written leaves nothing behind and the index stays
/// in memory. ``index`` names a cache file instead: it is reused while it matches the mailbox
/// and rebuilt and rewritten when it is missing or stale. Neither the mbox file nor its index
/// file (the ``<path>.mbxidx`` sidecar, or ``index``) may be written or truncated while the
/// mailbox, an iterator, an ``entries()`` object, a selection or an Arrow stream taken from it is
/// alive; an ``MboxEntry`` does not keep the file mapped. Python cannot enforce this: a violation
/// is undefined behaviour, typically a crash of the process, not an exception. Looping over a
/// mailbox, or over ``reversed(mailbox)``, gives ``MboxEntry`` objects; each one holds a full copy
/// of its mail, and a slice holds full copies of every mail in it, so loop or use ``select()`` on
/// large files. Parallel work uses a thread pool that does not survive ``os.fork()``; use the
/// ``forkserver`` or ``spawn`` start method for multiprocessing. An open mailbox that is
/// garbage-collected, including by the final collection when the interpreter exits, raises
/// ``ResourceWarning`` naming its path (as an unclosed file does) unless
/// ``disable_memory_leak_warnings()`` was called.
#[pyclass(frozen, sequence, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct Mailbox {
    path: PathBuf,
    slot: Slot,
}

impl Drop for Mailbox {
    fn drop(&mut self) {
        if !LEAK_WARNINGS.load(Ordering::Relaxed) || !self.slot.is_open() {
            return;
        }
        let text = format!("unclosed Mailbox {}: {LEAK_ADVICE}", self.path.display());
        let message = CString::new(text).unwrap_or_else(|_| LEAK_WARNING.to_owned());
        Python::attach(|py| {
            let category = py.get_type::<PyResourceWarning>();
            if let Err(error) = PyErr::warn(py, &category, &message, 1) {
                error.write_unraisable(py, None);
            }
        });
    }
}

impl Mailbox {
    fn find(&self, item: &Bound<'_, PyAny>, range: Range<usize>) -> PyResult<Option<usize>> {
        let mailbox = self.slot.get()?;
        let Some(raw) = raw_of(item) else {
            return Ok(None);
        };
        Ok(range
            .into_iter()
            .find(|&position| mailbox.raw(position) == Some(raw)))
    }
}

/// Iterates lists of parsed messages; safe to share between threads, each ``next`` claiming a
/// distinct batch.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct BatchIterator {
    cursor: Cursor,
    mailbox: Shared,
    size: usize,
}

/// Iterates entries from last to first; safe to share between threads, each ``next`` claiming a
/// distinct message.
#[pyclass(frozen, module = "mboxturbo")]
pub(crate) struct ReversedIterator {
    cursor: Cursor,
    mailbox: Shared,
    remaining: usize,
}

#[expect(
    clippy::disallowed_methods,
    reason = "PySlice::indices clamps to 0..len and take(slicelength) stops at the last selected \
              index, so every index is non-negative and below len and none is dropped"
)]
fn slice_positions(mailbox: &Shared, slice: &Bound<'_, PySlice>) -> PyResult<Vec<usize>> {
    let selection = slice.indices(isize::try_from(mailbox.len())?)?;
    Ok(
        successors(Some(selection.start), |at| at.checked_add(selection.step))
            .take(selection.slicelength)
            .filter_map(|at| usize::try_from(at).ok())
            .collect(),
    )
}

fn parsed(mailbox: &Shared, position: usize) -> PyResult<PyMboxMessage> {
    PyMboxMessage::parsed_at(Arc::clone(mailbox), position)
        .ok_or_else(|| lookup_failed(mailbox, position))
}

fn raw_of<'item>(item: &'item Bound<'_, PyAny>) -> Option<&'item [u8]> {
    if let Ok(entry) = item.cast::<PyMboxEntry>() {
        return Some(entry.get().raw());
    }
    let Ok(message) = item.cast::<PyMboxMessage>() else {
        return None;
    };
    Some(message.get().raw_bytes())
}

/// A position inside the mailbox whose message cannot be read, so not an ``IndexError``.
pub(crate) fn lookup_failed(mailbox: &Shared, position: usize) -> PyErr {
    MboxTurboError::new_err(format!(
        "message {position} of {} could not be read from the mailbox",
        mailbox.len()
    ))
}

fn unlocked_warning(path: &Path, state: mboxturbo::LockState) -> Option<String> {
    if !matches!(state, mboxturbo::LockState::Unsupported) {
        return None;
    }
    Some(format!(
        "mailbox {} could not be locked: the filesystem does not support the lock, so a writer \
         is not kept out",
        path.display()
    ))
}

fn warn_if_unlocked(py: Python<'_>, path: &Path, mailbox: &mboxturbo::Mailbox) -> PyResult<()> {
    let Some(text) = unlocked_warning(path, mailbox.lock_state()) else {
        return Ok(());
    };
    // Warned through Python so a path that cannot become a C string is still named.
    let category = py.get_type::<MailboxLockWarning>();
    py.import("warnings")?
        .call_method1("warn", (text, category, 1_i32))
        .map(drop)
}

fn crash_message_warning(path: &Path, state: mboxturbo::CrashMessage) -> Option<String> {
    if !matches!(state, mboxturbo::CrashMessage::Failed) {
        return None;
    }
    Some(format!(
        "the SIGBUS handler could not be installed: if mailbox {} is truncated while it is read, \
         the process dies without a message",
        path.display()
    ))
}

fn warn_if_no_crash_message(
    py: Python<'_>,
    path: &Path,
    mailbox: &mboxturbo::Mailbox,
) -> PyResult<()> {
    let Some(text) = crash_message_warning(path, mailbox.crash_message()) else {
        return Ok(());
    };
    let category = py.get_type::<PyRuntimeWarning>();
    py.import("warnings")?
        .call_method1("warn", (text, category, 1_i32))
        .map(drop)
}

fn out_of_range() -> PyErr {
    PyIndexError::new_err("mailbox index out of range")
}

fn overflow_as_out_of_range(py: Python<'_>, error: PyErr) -> PyErr {
    if error.is_instance_of::<PyOverflowError>(py) {
        return out_of_range();
    }
    error
}

#[expect(
    clippy::disallowed_methods,
    reason = "None here means out of range, which the caller raises as IndexError: a len beyond \
              isize::MAX or a negative absolute position is exactly such a position"
)]
fn resolve(position: isize, len: usize) -> Option<usize> {
    let from_end = isize::try_from(len)
        .ok()
        .and_then(|signed| signed.checked_add(position));
    let absolute = if position < 0 { from_end? } else { position };
    usize::try_from(absolute)
        .ok()
        .filter(|&resolved| resolved < len)
}

fn clamp(at: isize, len: usize) -> usize {
    if at >= 0 {
        return at.unsigned_abs().min(len);
    }
    len.saturating_sub(at.unsigned_abs())
}

#[expect(
    unsafe_code,
    reason = "the Python caller accepts the documented no-write contract for the mapped file"
)]
fn open_mapped(
    path: &Path,
    index: Option<&Path>,
) -> Result<mboxturbo::Mailbox, Box<mboxturbo::MboxTurboError>> {
    index.map_or_else(
        // SAFETY: `Mailbox` documents that the mbox must not be written or truncated while the
        // mailbox is open; the Python caller accepts that contract, which Python cannot
        // enforce, so it stays the caller's responsibility.
        || unsafe { mboxturbo::Mailbox::open(path) }.map_err(Box::new),
        // SAFETY: as above, and the same holds for the index file.
        |cache| unsafe { mboxturbo::Mailbox::open_cached(path, cache) }.map_err(Box::new),
    )
}

#[expect(
    unsafe_code,
    reason = "the Python caller accepts the documented no-write contract for the mapped file"
)]
fn open_builder(
    builder: &MailboxBuilder,
    path: &Path,
) -> Result<mboxturbo::Mailbox, Box<mboxturbo::MboxTurboError>> {
    // SAFETY: the mailbox lives only inside `index_mbox_file`, which reads the mbox once, and the
    // Python caller accepts that the file must not be written or truncated meanwhile.
    unsafe { builder.open(path) }.map_err(Box::new)
}

fn sidecar(mbox: &Path) -> PathBuf {
    let mut name = mbox.as_os_str().to_owned();
    name.push(".mbxidx");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use std::env::temp_dir;
    use std::fs::{remove_file, write};
    use std::process::id;

    use super::*;

    #[test]
    fn an_installed_or_unsupported_handler_produces_no_warning() {
        for state in [
            mboxturbo::CrashMessage::Installed,
            mboxturbo::CrashMessage::Unsupported,
        ] {
            assert_eq!(
                crash_message_warning(Path::new("/mail/inbox.mbox"), state),
                None,
                "{state:?} leaves nothing to warn about"
            );
        }
    }

    #[test]
    fn a_failed_handler_warns_and_names_the_mailbox_path() {
        let text = crash_message_warning(
            Path::new("/mail/inbox.mbox"),
            mboxturbo::CrashMessage::Failed,
        )
        .expect("a failed handler must warn");
        assert!(
            text.contains("/mail/inbox.mbox"),
            "the warning names the mailbox path, got {text:?}"
        );
    }

    #[test]
    fn a_held_lock_produces_no_warning() {
        assert_eq!(
            unlocked_warning(Path::new("/mail/inbox.mbox"), mboxturbo::LockState::Held),
            None,
            "a held lock keeps writers out, so there is nothing to warn about"
        );
    }

    #[test]
    fn an_unsupported_lock_warns_and_names_the_mailbox_path() {
        let text = unlocked_warning(
            Path::new("/mail/inbox.mbox"),
            mboxturbo::LockState::Unsupported,
        )
        .expect("an unsupported lock must warn");
        assert!(
            text.contains("/mail/inbox.mbox"),
            "the warning names the mailbox path, got {text:?}"
        );
    }

    #[test]
    fn a_failed_lookup_raises_mboxturbo_error_naming_the_position_and_length() {
        let path = temp_dir().join(format!("mboxturbo-py-lookup-{}.mbox", id()));
        write(
            &path,
            "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\n\n\
             From b@example.com Mon Jan  1 00:00:00 2024\nSubject: two\n\nbody\n",
        )
        .expect("the fixture mbox is written to the temp dir");
        let mailbox: Shared =
            Arc::new(open_mapped(&path, None).expect("the two-message fixture mbox opens"));
        assert_eq!(mailbox.len(), 2, "the fixture holds exactly two messages");

        Python::initialize();
        Python::attach(|py| {
            let error = lookup_failed(&mailbox, 1);
            assert!(
                error.is_instance_of::<MboxTurboError>(py),
                "a readable position that fails is MboxTurboError, not IndexError"
            );
            let text = error.value(py).to_string();
            assert!(
                text.contains("message 1 of 2"),
                "the message names the position and the mailbox length, got {text:?}"
            );
        });
        drop(mailbox);
        remove_file(&path).expect("the fixture mbox is removed once the mailbox is closed");
    }
}
