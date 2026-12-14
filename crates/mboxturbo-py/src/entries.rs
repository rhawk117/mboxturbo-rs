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
use crate::errors::MboxTurboError;
use crate::shared::{Cursor, Shared};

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
            return Err(MboxTurboError::new_err(format!(
                "row {row} is past the {} rows of the selection",
                self.len()
            )));
        };
        ReadEntry::at(&self.mailbox, position, load)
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

#[cfg(test)]
mod tests {
    use std::env::temp_dir;
    use std::fs::{remove_file, write};
    use std::process::id;

    use super::*;
    use crate::mailbox::open_mapped;

    #[test]
    fn a_row_past_the_selection_names_the_row_and_the_selection_length() {
        let path = temp_dir().join(format!("mboxturbo-py-selection-{}.mbox", id()));
        let message = "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: s\n\nbody\n\n";
        write(&path, message.repeat(3)).expect("the fixture mbox is written to the temp dir");
        let mailbox: Shared =
            Arc::new(open_mapped(&path, None).expect("the three-message fixture mbox opens"));
        let kept = Kept {
            mailbox,
            rows: Some(Arc::from([2_usize])),
        };

        Python::initialize();
        Python::attach(|py| {
            let error = kept
                .read(1, AttachmentLoad::Lazy)
                .expect_err("row 1 is past the one-row selection");
            assert!(
                error.is_instance_of::<MboxTurboError>(py),
                "a row the selection lacks is MboxTurboError"
            );
            let text = error.value(py).to_string();
            assert!(
                text.contains("row 1") && text.contains("1 rows of the selection"),
                "the message names the row and the selection length, got {text:?}"
            );
        });
        drop(kept);
        remove_file(&path).expect("the fixture mbox is removed once the mailbox is closed");
    }
}
