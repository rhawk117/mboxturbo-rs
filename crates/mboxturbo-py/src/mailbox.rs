#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal helpers \
              cannot join it"
)]
#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope; no \
              signature in this module has that many"
)]
use std::convert::identity;
use std::ffi::{CStr, CString};
use std::iter::successors;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use mboxturbo::{IndexPolicy, MailboxBuilder};
use pyo3::IntoPyObjectExt as _;
use pyo3::exceptions::{PyIndexError, PyOverflowError, PyResourceWarning, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PySlice, PyTuple};
use rayon::prelude::*;

use crate::columns::requested_name;
use crate::errors::{MailboxLockWarning, closed, into_py_err};
use crate::export::{MailboxColumnSelection, select_columns};
use crate::message::PyMboxMessage;
use crate::policy::SelectionOptions;

static LEAK_WARNINGS: AtomicBool = AtomicBool::new(true);

const LEAK_ADVICE: &str = concat!(
    "open it with `with Mailbox(...)` or call close(); ",
    "mboxturbo.disable_memory_leak_warnings() silences this",
);

const UNLOCKED_WARNING: &CStr = c"mailbox could not be locked: a writer is not kept out";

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
struct Cursor(AtomicUsize);

impl Cursor {
    #[expect(
        clippy::disallowed_methods,
        reason = "the update closure always returns Some, so try_update never returns Err and \
                  both arms of the Result carry the previous position"
    )]
    fn advance(&self, step: usize) -> usize {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |at| {
                Some(at.saturating_add(step))
            })
            .unwrap_or_else(identity)
    }

    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    fn position(&self) -> usize {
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
/// mailbox, or any message taken from it, is alive. Python cannot enforce this: a violation is
/// undefined behaviour, typically a crash of the process, not an exception. Parallel work uses a
/// thread pool that does not survive ``os.fork()``; use the ``forkserver`` or ``spawn`` start
/// method for multiprocessing. An open mailbox that is garbage-collected, including by the final
/// collection when the interpreter exits, raises ``ResourceWarning`` naming its path (as an
/// unclosed file does) unless ``disable_memory_leak_warnings()`` was called.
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
        let Ok(message) = item.cast::<PyMboxMessage>() else {
            return Ok(None);
        };
        let raw = message.get().raw_bytes();
        Ok(range
            .into_iter()
            .find(|&position| mailbox.raw(position) == Some(raw)))
    }
}

#[pymethods]
impl Mailbox {
    /// Whether a message with ``item``'s raw bytes is in the mailbox; ``False`` for anything
    /// that is not a ``MboxMessage``, ``ValueError`` once closed.
    fn __contains__(&self, item: &Bound<'_, PyAny>) -> PyResult<bool> {
        let len = self.__len__()?;
        Ok(self.find(item, 0..len)?.is_some())
    }

    /// Returns the mailbox itself so ``with`` closes it on exit.
    const fn __enter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// Closes the mailbox; never suppresses the exception in flight.
    #[pyo3(signature = (*_exc_info))]
    fn __exit__(&self, _exc_info: &Bound<'_, PyTuple>) {
        self.slot.clear();
    }

    /// The message at an integer position (negative counts from the end) or a list for a slice;
    /// ``IndexError`` when the position is out of range, ``ValueError`` once closed.
    fn __getitem__(&self, py: Python<'_>, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let mailbox = self.slot.get()?;
        if let Ok(slice) = key.cast::<PySlice>() {
            return select(py, &mailbox, slice)?.into_py_any(py);
        }
        let position = key
            .extract::<isize>()
            .map_err(|error| overflow_as_out_of_range(py, error))?;
        resolve(position, mailbox.len())
            .and_then(|resolved| PyMboxMessage::at(mailbox, resolved))
            .ok_or_else(out_of_range)?
            .into_py_any(py)
    }

    /// A fresh iterator over every message; ``ValueError`` once closed.
    fn __iter__(&self) -> PyResult<MessageIterator> {
        Ok(MessageIterator {
            mailbox: self.slot.get()?,
            cursor: Cursor::new(),
        })
    }

    /// The number of messages; ``ValueError`` once closed.
    fn __len__(&self) -> PyResult<usize> {
        Ok(self.slot.get()?.len())
    }

    /// ``Mailbox(messages=N)``, or ``Mailbox(closed)`` once closed.
    fn __repr__(&self) -> String {
        self.slot.get().map_or_else(
            |_| "Mailbox(closed)".to_owned(),
            |mailbox| format!("Mailbox(messages={})", mailbox.len()),
        )
    }

    /// A fresh iterator over every message, last first; ``ValueError`` once closed.
    fn __reversed__(&self) -> PyResult<ReversedIterator> {
        let mailbox = self.slot.get()?;
        Ok(ReversedIterator {
            cursor: Cursor::new(),
            remaining: mailbox.len(),
            mailbox,
        })
    }

    /// Yields lists of up to ``size`` messages whose bodies and attachments are already decoded,
    /// in parallel in Rust, while the next batch is read ahead. For passes that read only
    /// header fields, plain iteration is faster: it never decodes bodies.
    fn batches(&self, size: usize) -> PyResult<BatchIterator> {
        if size == 0 {
            return Err(PyValueError::new_err("batch size must be positive"));
        }
        Ok(BatchIterator {
            mailbox: self.slot.get()?,
            size,
            cursor: Cursor::new(),
        })
    }

    /// Releases this handle's mapping. Messages and iterators already taken keep it alive.
    fn close(&self) {
        self.slot.clear();
    }

    /// The number of messages whose raw bytes are ``item``'s; ``ValueError`` once closed.
    fn count(&self, item: &Bound<'_, PyAny>) -> PyResult<usize> {
        let mailbox = self.slot.get()?;
        let Ok(message) = item.cast::<PyMboxMessage>() else {
            return Ok(0);
        };
        let raw = message.get().raw_bytes();
        Ok((0..mailbox.len())
            .filter(|&position| mailbox.raw(position) == Some(raw))
            .count())
    }

    /// The first position in ``start:stop`` (slice rules, negative counting from the end) of a
    /// message whose raw bytes are ``item``'s; ``ValueError`` when there is none or once closed.
    #[pyo3(signature = (item, start = 0, stop = None))]
    fn index(&self, item: &Bound<'_, PyAny>, start: isize, stop: Option<isize>) -> PyResult<usize> {
        let len = self.__len__()?;
        let from = clamp(start, len);
        let to = stop.map_or(len, |end| clamp(end, len));
        self.find(item, from..to.max(from))?
            .ok_or_else(|| PyValueError::new_err("message is not in the mailbox"))
    }

    /// Opens ``path`` with its index, kept where the class documentation says.
    ///
    /// Neither ``path`` nor the index file may be written or truncated while the mailbox, or
    /// any message taken from it, is alive; a violation is undefined behaviour (a crash), not
    /// an exception.
    #[new]
    #[pyo3(signature = (path, *, index = None))]
    fn new(py: Python<'_>, path: PathBuf, index: Option<PathBuf>) -> PyResult<Self> {
        let given = &path;
        let opened = py.detach(move || open_mapped(given, index.as_deref()));
        let mailbox = opened.map_err(|error| into_py_err(py, *error))?;
        warn_if_unlocked(py, &path, &mailbox)?;
        Ok(Self {
            path,
            slot: Slot(RwLock::new(Some(Arc::new(mailbox)))),
        })
    }

    /// Writes the message index to ``path`` atomically.
    fn save_index(&self, py: Python<'_>, path: PathBuf) -> PyResult<()> {
        let mailbox = self.slot.get()?;
        py.detach(move || mailbox.message_index().save(&path).map_err(Box::new))
            .map_err(|error| into_py_err(py, *error))
    }

    /// Selects columns over every message, read as ``options`` (a ``ColumnSelectionOptions``
    /// mapping) says; ``None`` columns selects every column that needs only headers. Name columns
    /// with ``Column`` members, catalogue names (``subject``, ``received``…) or ``header:<Name>``
    /// for any header's raw values; ``ValueError`` for an unknown column or option key,
    /// ``TypeError`` for a column that is neither a member nor a string. Narrow the rows with
    /// ``filter_messages``.
    #[pyo3(signature = (columns = None, *, options = None))]
    fn select(
        &self,
        columns: Option<Vec<Bound<'_, PyAny>>>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<MailboxColumnSelection> {
        let chosen = SelectionOptions::from_python(options)?;
        let names = columns
            .map(|requested| {
                requested
                    .iter()
                    .map(requested_name)
                    .collect::<PyResult<Vec<_>>>()
            })
            .transpose()?;
        select_columns(self.slot.get()?, names, chosen)
    }
}

/// Iterates messages in file order; safe to share between threads, each ``next`` claiming a
/// distinct message.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct MessageIterator {
    cursor: Cursor,
    mailbox: Shared,
}

#[pymethods]
impl MessageIterator {
    /// Returns the iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The messages not yet claimed; a hint only, since other threads may claim concurrently.
    fn __length_hint__(&self) -> usize {
        self.mailbox.len().saturating_sub(self.cursor.position())
    }

    /// The next unclaimed message, or ``None`` (ending iteration) after the last.
    fn __next__(&self) -> Option<PyMboxMessage> {
        PyMboxMessage::at(Arc::clone(&self.mailbox), self.cursor.advance(1))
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

#[pymethods]
impl BatchIterator {
    /// Returns the iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The next unclaimed batch, shorter at the end of the file, or ``None`` (ending iteration)
    /// once all are claimed. The interpreter is released while the batch is parsed.
    fn __next__(&self, py: Python<'_>) -> PyResult<Option<Vec<PyMboxMessage>>> {
        let start = self.cursor.advance(self.size);
        if start >= self.mailbox.len() {
            return Ok(None);
        }
        let end = start.saturating_add(self.size);
        let batch = py.detach(|| {
            checked(&self.mailbox, || {
                self.mailbox.prefetch(end..end.saturating_add(self.size));
                (start..end.min(self.mailbox.len()))
                    .into_par_iter()
                    .map(|position| parsed(&self.mailbox, position))
                    .collect()
            })
        });
        batch.map(Some).map_err(|error| into_py_err(py, *error))
    }
}

/// Iterates messages from last to first; safe to share between threads, each ``next`` claiming a
/// distinct message.
#[pyclass(frozen, module = "mboxturbo")]
pub(crate) struct ReversedIterator {
    cursor: Cursor,
    mailbox: Shared,
    remaining: usize,
}

#[pymethods]
impl ReversedIterator {
    /// The iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The previous message, or ``StopIteration`` past the first.
    fn __next__(&self) -> Option<PyMboxMessage> {
        let claimed = self.cursor.advance(1);
        let position = self.remaining.checked_sub(claimed)?.checked_sub(1)?;
        PyMboxMessage::at(Arc::clone(&self.mailbox), position)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "PySlice::indices clamps to 0..len and take(slicelength) stops at the last selected \
              index, so every index is non-negative and below len and none is dropped"
)]
fn select(
    py: Python<'_>,
    mailbox: &Shared,
    slice: &Bound<'_, PySlice>,
) -> PyResult<Vec<PyMboxMessage>> {
    let selection = slice.indices(isize::try_from(mailbox.len())?)?;
    checked(mailbox, || {
        successors(Some(selection.start), |at| at.checked_add(selection.step))
            .take(selection.slicelength)
            .filter_map(|at| usize::try_from(at).ok())
            .map(|at| {
                PyMboxMessage::at(Arc::clone(mailbox), at)
                    .ok_or_else(|| Box::new(lookup_failed(mailbox, at)))
            })
            .collect()
    })
    .map_err(|error| into_py_err(py, *error))
}

/// Runs `gather` between two checks that the mailbox file is unchanged; a change outranks a
/// failed lookup because it is the likely cause of one.
fn checked<T>(
    mailbox: &Shared,
    gather: impl FnOnce() -> Result<Vec<T>, Box<mboxturbo::MboxTurboError>>,
) -> Result<Vec<T>, Box<mboxturbo::MboxTurboError>> {
    mailbox.verify_unchanged().map_err(Box::new)?;
    let batch = gather();
    mailbox.verify_unchanged().map_err(Box::new)?;
    batch
}

fn parsed(
    mailbox: &Shared,
    position: usize,
) -> Result<PyMboxMessage, Box<mboxturbo::MboxTurboError>> {
    PyMboxMessage::parsed_at(Arc::clone(mailbox), position)
        .ok_or_else(|| Box::new(lookup_failed(mailbox, position)))
}

fn lookup_failed(mailbox: &Shared, position: usize) -> mboxturbo::MboxTurboError {
    mboxturbo::MboxTurboError::PositionOutOfRange {
        position,
        len: mailbox.len(),
    }
}

fn warn_if_unlocked(py: Python<'_>, path: &Path, mailbox: &mboxturbo::Mailbox) -> PyResult<()> {
    if !matches!(mailbox.lock_state(), mboxturbo::LockState::Unsupported) {
        return Ok(());
    }
    let text = format!(
        "mailbox {} could not be locked: the filesystem does not support the lock, so a writer \
         is not kept out",
        path.display()
    );
    let message = CString::new(text).unwrap_or_else(|_| UNLOCKED_WARNING.to_owned());
    let category = py.get_type::<MailboxLockWarning>();
    PyErr::warn(py, &category, &message, 1)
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

/// Indexes the mbox at ``path`` afresh and writes the index to ``dest`` (``<path>.mbxidx`` when
/// ``None``) atomically; both arguments are positional-only; returns the index path. ``OSError``
/// when the mbox cannot be read or the index cannot be written. The interpreter is released while
/// it works. Neither the mbox nor the index file may be written or truncated by anyone while the
/// call runs; Python cannot enforce this, and a violation is undefined behaviour (a crash), not
/// an exception.
#[pyfunction]
#[pyo3(signature = (path, dest = None, /))]
pub(crate) fn index_mbox_file(
    py: Python<'_>,
    path: PathBuf,
    dest: Option<PathBuf>,
) -> PyResult<PathBuf> {
    let target = dest.unwrap_or_else(|| sidecar(&path));
    py.detach(move || {
        let builder = MailboxBuilder::new().index(IndexPolicy::Memory);
        let mailbox = open_builder(&builder, &path)?;
        mailbox.message_index().save(&target).map_err(Box::new)?;
        Ok(target)
    })
    .map_err(|error: Box<mboxturbo::MboxTurboError>| into_py_err(py, *error))
}

/// Stops every ``Mailbox`` from warning when it is garbage-collected while open, for the rest of
/// the process.
#[pyfunction]
pub(crate) fn disable_memory_leak_warnings() {
    LEAK_WARNINGS.store(false, Ordering::Relaxed);
}

fn sidecar(mbox: &Path) -> PathBuf {
    let mut name = mbox.as_os_str().to_owned();
    name.push(".mbxidx");
    PathBuf::from(name)
}
