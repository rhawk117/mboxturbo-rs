#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use std::sync::Arc;

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};

use super::{
    AttachmentLoad, Cursor, EntryBatchIterator, EntryIterator, MboxEntries, ReadEntry,
    lookup_failed,
};
use crate::entry::PyMboxEntry;

#[pymethods]
impl MboxEntries {
    /// A fresh iterator over every entry, so the same object can be looped over again.
    fn __iter__(&self) -> EntryIterator {
        EntryIterator {
            cursor: Cursor::new(),
            load: self.load,
            mailbox: Arc::clone(&self.mailbox),
        }
    }

    /// ``MboxEntries(messages=N)``.
    fn __repr__(&self) -> String {
        format!("MboxEntries(messages={})", self.mailbox.len())
    }

    /// Lists of ``size`` entries, the last one shorter, claimed by whichever thread asks first.
    /// ``ValueError`` when ``size`` is zero. The interpreter is released while a batch is read.
    fn batches(&self, size: usize) -> PyResult<EntryBatchIterator> {
        if size == 0 {
            return Err(PyValueError::new_err("batch size must be positive"));
        }
        Ok(EntryBatchIterator {
            cursor: Cursor::new(),
            load: self.load,
            mailbox: Arc::clone(&self.mailbox),
            size,
        })
    }

    /// The same entries, each decoding every attachment and inline part as it is read, so the
    /// decoded bytes stay in memory beside the raw mail. This object is unchanged.
    fn eager_load_attachments(&self) -> Self {
        Self {
            load: AttachmentLoad::Eager,
            mailbox: Arc::clone(&self.mailbox),
        }
    }
}

#[pymethods]
impl EntryIterator {
    /// Returns the iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The entries not yet claimed; a hint only, since other threads may claim concurrently.
    fn __length_hint__(&self) -> usize {
        self.mailbox.len().saturating_sub(self.cursor.position())
    }

    /// The next unclaimed entry, or ``None`` (ending iteration) after the last. The interpreter
    /// is released while the entry is made.
    fn __next__(&self, py: Python<'_>) -> PyResult<Option<PyMboxEntry>> {
        let position = self.cursor.advance(1);
        if position >= self.mailbox.len() {
            return Ok(None);
        }
        py.detach(|| ReadEntry::at(&self.mailbox, position, self.load))
            .map(|read| Some(read.into_python(py)))
            .ok_or_else(|| lookup_failed(&self.mailbox, position))
    }
}

#[pymethods]
impl EntryBatchIterator {
    /// Returns the iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The next unclaimed batch, shorter at the end of the file, or ``None`` (ending iteration)
    /// once all are claimed. The interpreter is released while the batch is read and, for an
    /// eager object, decoded.
    fn __next__(&self, py: Python<'_>) -> PyResult<Option<Vec<PyMboxEntry>>> {
        let start = self.cursor.advance(self.size);
        if start >= self.mailbox.len() {
            return Ok(None);
        }
        let end = start.saturating_add(self.size);
        let read: PyResult<Vec<ReadEntry>> = py.detach(|| {
            self.mailbox.prefetch(end..end.saturating_add(self.size));
            (start..end.min(self.mailbox.len()))
                .into_par_iter()
                .map(|position| {
                    ReadEntry::at(&self.mailbox, position, self.load)
                        .ok_or_else(|| lookup_failed(&self.mailbox, position))
                })
                .collect()
        });
        Ok(Some(
            read?
                .into_iter()
                .map(|entry| entry.into_python(py))
                .collect(),
        ))
    }
}
