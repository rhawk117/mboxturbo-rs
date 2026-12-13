use std::mem::take;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mboxturbo::{Column, OwnedRecordBatchReader};
use pyo3::prelude::*;
use pyo3::sync::MutexExt as _;
use pyo3::types::PyTuple;

use super::values::RowBatch;
use crate::errors::into_py_err;

const WHOLE_PART_ROWS: usize = 16;
const BODY_ROWS: usize = 128;
const HEADER_ROWS: usize = 1024;

/// Iterates rows in selection order; safe to share between threads, each ``next`` claiming a
/// distinct row. It ends for good after the last row or the first error.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct RowIterator {
    state: Mutex<RowState>,
}

impl RowIterator {
    pub(super) const fn new(columns: Arc<[Column]>, reader: OwnedRecordBatchReader) -> Self {
        Self {
            state: Mutex::new(RowState {
                batch: None,
                columns,
                next_row: 0,
                unclaimed: reader.total(),
                reader: Some(reader),
            }),
        }
    }

    fn state(&self, py: Python<'_>) -> MutexGuard<'_, RowState> {
        // A panic leaves a finished state behind, because `fetch` takes the reader out first.
        self.state
            .lock_py_attached(py)
            .unwrap_or_else(PoisonError::into_inner)
    }
}

struct Claim {
    batch: Arc<RowBatch>,
    row: usize,
}

#[derive(Debug)]
struct RowState {
    batch: Option<Arc<RowBatch>>,
    columns: Arc<[Column]>,
    next_row: usize,
    reader: Option<OwnedRecordBatchReader>,
    unclaimed: usize,
}

impl RowState {
    fn claim(&mut self, py: Python<'_>) -> PyResult<Option<Claim>> {
        let held = self.batch.take();
        let Some(batch) = held.map_or_else(|| self.fetch(py), |batch| Ok(Some(batch)))? else {
            return Ok(None);
        };
        let row = self.next_row;
        self.next_row = row.saturating_add(1);
        self.unclaimed = self.unclaimed.saturating_sub(1);
        // A batch whose last row is claimed is not kept, so its memory goes with that row.
        if self.next_row < batch.len() {
            self.batch = Some(Arc::clone(&batch));
        }
        Ok(Some(Claim { batch, row }))
    }

    fn fetch(&mut self, py: Python<'_>) -> PyResult<Option<Arc<RowBatch>>> {
        let unclaimed = take(&mut self.unclaimed);
        let Some(mut reader) = self.reader.take() else {
            return Ok(None);
        };
        let (kept, read) = py.detach(move || {
            let read = reader.next_batch();
            (reader, read)
        });
        let Some(batch) = read.transpose().map_err(|error| into_py_err(py, error))? else {
            return Ok(None);
        };
        let rows = RowBatch::new(py, &self.columns, &batch)?;
        self.next_row = 0;
        self.reader = Some(kept);
        self.unclaimed = unclaimed;
        Ok(Some(Arc::new(rows)))
    }

    fn finish(&mut self) {
        self.batch = None;
        self.reader = None;
        self.unclaimed = 0;
    }
}

#[pymethods]
impl RowIterator {
    /// Returns the iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The rows not yet claimed; a hint only, since other threads may claim concurrently.
    fn __length_hint__(&self, py: Python<'_>) -> usize {
        self.state(py).unclaimed
    }

    /// The next unclaimed row, or ``None`` (ending iteration) after the last. The interpreter is
    /// released while it waits for the next batch.
    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyTuple>>> {
        let claimed = self.state(py).claim(py)?;
        let Some(Claim { batch, row }) = claimed else {
            return Ok(None);
        };
        batch
            .row(py, row)
            .inspect_err(|_| self.state(py).finish())
            .map(Some)
    }
}

// The reader keeps two batches for each thread, so this bounds the messages a loop holds.
pub(super) fn rows_per_batch(columns: &[Column], chosen: usize) -> usize {
    let is_whole = |column: &Column| {
        matches!(
            column,
            Column::Raw | Column::Attachments | Column::InlineParts
        )
    };
    let bound = if columns.iter().any(is_whole) {
        WHOLE_PART_ROWS
    } else if columns.iter().any(Column::needs_body) {
        BODY_ROWS
    } else {
        HEADER_ROWS
    };
    chosen.min(bound)
}
