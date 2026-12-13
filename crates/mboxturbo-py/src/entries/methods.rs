use std::sync::Arc;

use pyo3::prelude::*;

use super::{Cursor, EntryIterator, MboxEntries, PyMboxEntry, lookup_failed};

#[pymethods]
impl MboxEntries {
    /// A fresh iterator over every entry, so the same object can be looped over again.
    fn __iter__(&self) -> EntryIterator {
        EntryIterator {
            cursor: Cursor::new(),
            mailbox: Arc::clone(&self.mailbox),
        }
    }

    /// ``MboxEntries(messages=N)``.
    fn __repr__(&self) -> String {
        format!("MboxEntries(messages={})", self.mailbox.len())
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
        py.detach(|| PyMboxEntry::at(&self.mailbox, position))
            .map(Some)
            .ok_or_else(|| lookup_failed(&self.mailbox, position))
    }
}
