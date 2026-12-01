//! `Mailbox` and its iterators: wrappers that release the interpreter while Rust works.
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

use crate::columns::requested_name;
use crate::errors::{closed, into_py_err};
use crate::export::{MailboxColumnSelection, select_columns};
use crate::message::PyMboxMessage;
use crate::policy::SelectionOptions;

/// Whether dropping an open `Mailbox` warns; cleared for good by `disable_memory_leak_warnings`.
static LEAK_WARNINGS: AtomicBool = AtomicBool::new(true);

/// The advice every unclosed-mailbox warning ends with.
const LEAK_ADVICE: &str = concat!(
    "open it with `with Mailbox(...)` or call close(); ",
    "mboxturbo.disable_memory_leak_warnings() silences this",
);

/// The warning text used when the path cannot be put in a C string (it holds a NUL byte).
const LEAK_WARNING: &CStr = c"unclosed Mailbox: open it with `with Mailbox(...)` or call close(); \
    mboxturbo.disable_memory_leak_warnings() silences this";

/// A mailbox mapping shared between a handle and the iterators and messages taken from it.
type Shared = Arc<mboxturbo::Mailbox>;

/// The mapping a handle owns, emptied by `close`; later readers get `ValueError`.
#[derive(Debug)]
struct Slot(RwLock<Option<Shared>>);

impl Slot {
    /// Drops this handle's reference; clearing twice is harmless.
    fn clear(&self) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// A new reference to the mapping, or `ValueError` once the handle is closed.
    fn get(&self) -> PyResult<Shared> {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(Arc::clone)
            .ok_or_else(closed)
    }

    /// Whether the handle still holds its mapping.
    fn is_open(&self) -> bool {
        self.0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
}

/// A position that threads advance atomically, so each claims a distinct range of messages.
#[derive(Debug)]
struct Cursor(AtomicUsize);

impl Cursor {
    /// Claims `step` positions and returns the first; the position saturates at `usize::MAX`.
    #[expect(
        clippy::disallowed_methods,
        reason = "the update closure always returns Some, so fetch_update never returns Err and \
                  both arms of the Result carry the previous position"
    )]
    fn advance(&self, step: usize) -> usize {
        self.0
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |at| {
                Some(at.saturating_add(step))
            })
            .unwrap_or_else(identity)
    }

    /// A cursor at the first message.
    const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// The position the next claim starts at.
    fn position(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// An mbox file mapped read-only and indexed in parallel.
///
/// Without ``index``, the index is saved beside the mailbox as ``<path>.mbxidx`` and reused
/// while it matches; a directory that cannot be written leaves nothing behind and the index stays
/// in memory. ``index`` names a cache file instead: it is reused while it matches the mailbox
/// and rebuilt and rewritten when it is missing or stale. The file must not be modified while the
/// mailbox, or any message taken from it, is alive. Parallel work uses a thread pool that does not
/// survive ``os.fork()``; use the ``forkserver`` or ``spawn`` start method for multiprocessing.
/// An open mailbox that is garbage-collected, including by the final collection when the
/// interpreter exits, raises ``ResourceWarning`` naming its path (as an unclosed file does)
/// unless ``disable_memory_leak_warnings()`` was called.
#[pyclass(frozen, sequence, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct Mailbox {
    /// The mbox path as the caller gave it, named by the unclosed warning.
    path: PathBuf,
    /// The mapping, or nothing once closed.
    slot: Slot,
}

impl Drop for Mailbox {
    /// Warns with `ResourceWarning` naming the path when the handle is dropped still open and
    /// warnings are on; a warning filter that turns it into an error reports it as unraisable,
    /// since a destructor cannot raise.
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
    /// The first position in `range` whose raw bytes are `item`'s, or `None` when `item` is no
    /// message or none matches.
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
            return select(&mailbox, slice)?.into_py_any(py);
        }
        let position = key
            .extract::<isize>()
            .map_err(|error| overflow_as_out_of_range(py, error))?;
        let message = resolve(position, mailbox.len())
            .and_then(|resolved| mailbox.message(resolved))
            .ok_or_else(out_of_range)?;
        PyMboxMessage::from(message).into_py_any(py)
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
    #[new]
    #[pyo3(signature = (path, *, index = None))]
    fn new(py: Python<'_>, path: PathBuf, index: Option<PathBuf>) -> PyResult<Self> {
        let given = &path;
        let opened = py.detach(move || {
            index.as_deref().map_or_else(
                || mboxturbo::Mailbox::open(given).map_err(Box::new),
                |cache| mboxturbo::Mailbox::open_cached(given, cache).map_err(Box::new),
            )
        });
        let mailbox = opened.map_err(|error| into_py_err(py, *error))?;
        Ok(Self {
            path,
            slot: Slot(RwLock::new(Some(Arc::new(mailbox)))),
        })
    }

    /// Writes the message index to ``path`` atomically.
    fn save_index(&self, py: Python<'_>, path: PathBuf) -> PyResult<()> {
        let mailbox = self.slot.get()?;
        py.detach(move || mailbox.index().save(&path).map_err(Box::new))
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
    /// The next message to hand out.
    cursor: Cursor,
    /// The mapping the messages are read from.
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
        self.mailbox
            .message(self.cursor.advance(1))
            .map(PyMboxMessage::from)
    }
}

/// Iterates lists of parsed messages; safe to share between threads, each ``next`` claiming a
/// distinct batch.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct BatchIterator {
    /// The first message of the next batch.
    cursor: Cursor,
    /// The mapping the batches are parsed from.
    mailbox: Shared,
    /// Messages per batch; always positive.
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
    fn __next__(&self, py: Python<'_>) -> Option<Vec<PyMboxMessage>> {
        let start = self.cursor.advance(self.size);
        if start >= self.mailbox.len() {
            return None;
        }
        let end = start.saturating_add(self.size);
        let parsed = py.detach(|| {
            self.mailbox.prefetch(end..end.saturating_add(self.size));
            self.mailbox.parse_batch(start..end).messages
        });
        Some(parsed.into_iter().map(PyMboxMessage::from).collect())
    }
}

/// Iterates messages from last to first; safe to share between threads, each ``next`` claiming a
/// distinct message.
#[pyclass(frozen, module = "mboxturbo")]
pub(crate) struct ReversedIterator {
    /// How many messages have been claimed from the end.
    cursor: Cursor,
    /// The mapping iterated.
    mailbox: Shared,
    /// The message count when the iterator was made.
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
        self.mailbox.message(position).map(PyMboxMessage::from)
    }
}

/// The messages a slice selects, in slice order.
#[expect(
    clippy::disallowed_methods,
    reason = "PySlice::indices clamps to 0..len and take(slicelength) stops at the last selected \
              index, so every index is non-negative and below len and none is dropped"
)]
fn select(
    mailbox: &mboxturbo::Mailbox,
    slice: &Bound<'_, PySlice>,
) -> PyResult<Vec<PyMboxMessage>> {
    let selection = slice.indices(isize::try_from(mailbox.len())?)?;
    Ok(
        successors(Some(selection.start), |at| at.checked_add(selection.step))
            .take(selection.slicelength)
            .filter_map(|at| usize::try_from(at).ok())
            .filter_map(|at| mailbox.message(at))
            .map(PyMboxMessage::from)
            .collect(),
    )
}

/// The `IndexError` for a position outside the mailbox.
fn out_of_range() -> PyErr {
    PyIndexError::new_err("mailbox index out of range")
}

/// Maps a position too large for `isize` to `IndexError`, since no mailbox is that long;
/// any other conversion error passes through.
fn overflow_as_out_of_range(py: Python<'_>, error: PyErr) -> PyErr {
    if error.is_instance_of::<PyOverflowError>(py) {
        return out_of_range();
    }
    error
}

/// The absolute position `position` names in a mailbox of `len` messages, counting negative
/// positions from the end, or `None` when it falls outside `0..len`.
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

/// A Python slice bound `at` (negative counts from the end) clamped to `0..=len`.
fn clamp(at: isize, len: usize) -> usize {
    if at >= 0 {
        return at.unsigned_abs().min(len);
    }
    len.saturating_sub(at.unsigned_abs())
}

/// Indexes the mbox at ``path`` afresh and writes the index to ``dest`` (``<path>.mbxidx`` when
/// ``None``) atomically; both arguments are positional-only; returns the index path. ``OSError``
/// when the mbox cannot be read or the index cannot be written. The interpreter is released while
/// it works.
#[pyfunction]
#[pyo3(signature = (path, dest = None, /))]
pub(crate) fn index_mbox_file(
    py: Python<'_>,
    path: PathBuf,
    dest: Option<PathBuf>,
) -> PyResult<PathBuf> {
    let target = dest.unwrap_or_else(|| sidecar(&path));
    py.detach(move || {
        let mailbox = MailboxBuilder::new()
            .index(IndexPolicy::Memory)
            .open(&path)
            .map_err(Box::new)?;
        mailbox.index().save(&target).map_err(Box::new)?;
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

/// The sidecar index beside `mbox`: its path with `.mbxidx` appended.
fn sidecar(mbox: &Path) -> PathBuf {
    let mut name = mbox.as_os_str().to_owned();
    name.push(".mbxidx");
    PathBuf::from(name)
}
