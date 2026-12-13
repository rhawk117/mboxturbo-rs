#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal constructor \
              cannot join it"
)]

mod methods;

use std::ops::Range;
use std::sync::Arc;

use pyo3::prelude::*;
use rayon::iter::{IntoParallelIterator as _, ParallelIterator as _};

use crate::entry::{AttachmentLoad, ReadEntry};
use crate::mailbox::{Cursor, Shared, lookup_failed};

// Waking the rayon pool costs more than reading a short batch on the calling thread.
const PARALLEL_ROWS: usize = 256;

#[derive(Clone, Debug)]
struct Kept {
    mailbox: Shared,
    rows: Option<Arc<[usize]>>,
}

impl Kept {
    fn len(&self) -> usize {
        self.rows
            .as_deref()
            .map_or_else(|| self.mailbox.len(), <[usize]>::len)
    }

    fn position(&self, row: usize) -> Option<usize> {
        self.rows
            .as_deref()
            .map_or(Some(row), |rows| rows.get(row).copied())
    }

    fn prefetch(&self, wanted: Range<usize>) {
        let Some(rows) = self.rows.as_deref() else {
            self.mailbox.prefetch(wanted);
            return;
        };
        let end = wanted.end.min(rows.len());
        let Some(next) = rows.get(wanted.start.min(end)..end) else {
            return;
        };
        for run in next.chunk_by(|before, after| before.checked_add(1) == Some(*after)) {
            if let (Some(first), Some(last)) = (run.first(), run.last()) {
                self.mailbox.prefetch(*first..last.saturating_add(1));
            }
        }
    }

    fn read(&self, row: usize, load: AttachmentLoad) -> PyResult<ReadEntry> {
        let Some(position) = self.position(row) else {
            return Err(lookup_failed(&self.mailbox, row));
        };
        ReadEntry::at(&self.mailbox, position, load)
            .ok_or_else(|| lookup_failed(&self.mailbox, position))
    }

    fn read_rows(&self, rows: Range<usize>, load: AttachmentLoad) -> PyResult<Vec<ReadEntry>> {
        if rows.len() < PARALLEL_ROWS {
            return rows.map(|row| self.read(row, load)).collect();
        }
        rows.into_par_iter()
            .map(|row| self.read(row, load))
            .collect()
    }
}

/// The messages of a mailbox, or of a selection, as ``MboxEntry`` objects in mailbox order. Each
/// entry holds a full copy of its mail, so a list of entries holds full copies. Looping over it
/// starts afresh each time, and it keeps working after the mailbox is closed.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct MboxEntries {
    kept: Kept,
    load: AttachmentLoad,
}

impl MboxEntries {
    pub(crate) fn fresh_iterator(&self) -> EntryIterator {
        EntryIterator {
            cursor: Cursor::new(),
            load: self.load,
            kept: self.kept.clone(),
        }
    }

    pub(crate) const fn new(mailbox: Shared) -> Self {
        Self::selected(mailbox, None)
    }

    pub(crate) const fn selected(mailbox: Shared, rows: Option<Arc<[usize]>>) -> Self {
        Self {
            kept: Kept { mailbox, rows },
            load: AttachmentLoad::Lazy,
        }
    }
}

/// Iterates entries in file order; safe to share between threads, each ``next`` claiming a
/// distinct message.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct EntryIterator {
    cursor: Cursor,
    kept: Kept,
    load: AttachmentLoad,
}

/// Iterates lists of entries; safe to share between threads, each ``next`` claiming a
/// distinct batch.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct EntryBatchIterator {
    cursor: Cursor,
    kept: Kept,
    load: AttachmentLoad,
    size: usize,
}

pub(crate) fn read_positions(mailbox: Shared, positions: Vec<usize>) -> PyResult<Vec<ReadEntry>> {
    let kept = Kept {
        mailbox,
        rows: Some(positions.into()),
    };
    kept.read_rows(0..kept.len(), AttachmentLoad::Lazy)
}
