#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

use super::{AttachmentLoad, Cursor, EntryBatchIterator, EntryIterator, MboxEntries};
use crate::entry::PyMboxEntry;

#[pymethods]
impl MboxEntries {
    /// A fresh iterator over every entry, so the same object can be looped over again.
    fn __iter__(&self) -> EntryIterator {
        EntryIterator {
            cursor: Cursor::new(),
            load: self.load,
            kept: self.kept.clone(),
        }
    }

    /// ``MboxEntries(messages=N)``.
    fn __repr__(&self) -> String {
        format!("MboxEntries(messages={})", self.kept.len())
    }

    /// Lists of ``size`` entries, the last one shorter, claimed by whichever thread asks first.
    /// ``ValueError`` when ``size`` is zero, ``OverflowError`` when it is negative. The interpreter
    /// is released while a batch is read.
    fn batches(&self, size: usize) -> PyResult<EntryBatchIterator> {
        if size == 0 {
            return Err(PyValueError::new_err("batch size must be positive"));
        }
        Ok(EntryBatchIterator {
            cursor: Cursor::new(),
            load: self.load,
            kept: self.kept.clone(),
            size,
        })
    }

    /// The same entries, each decoding every attachment and inline part as it is read, so the
    /// decoded bytes stay in memory beside the raw mail. This object is unchanged.
    fn eager_load_attachments(&self) -> Self {
        Self {
            load: AttachmentLoad::Eager,
            kept: self.kept.clone(),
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
        self.kept.len().saturating_sub(self.cursor.position())
    }

    /// The next unclaimed entry, or ``None`` (ending iteration) after the last. The interpreter
    /// is released while the entry is made.
    fn __next__(&self, py: Python<'_>) -> PyResult<Option<PyMboxEntry>> {
        let row = self.cursor.advance(1);
        if row >= self.kept.len() {
            return Ok(None);
        }
        let read = py.detach(|| self.kept.read(row, self.load))?;
        Ok(Some(read.into_python(py)))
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
        if start >= self.kept.len() {
            return Ok(None);
        }
        let end = start.saturating_add(self.size);
        let read = py.detach(|| {
            self.kept.prefetch(end..end.saturating_add(self.size));
            self.kept
                .read_rows(start..end.min(self.kept.len()), self.load)
        });
        Ok(Some(
            read?
                .into_iter()
                .map(|entry| entry.into_python(py))
                .collect(),
        ))
    }
}
