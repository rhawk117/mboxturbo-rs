use std::mem::take;
use std::ops::Range;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use mboxturbo::{Column, OwnedRecordBatchReader};
use pyo3::prelude::*;
use pyo3::sync::MutexExt as _;
use pyo3::types::{PyList, PyTuple};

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
    // One lock for the whole run, so no other thread's rows interleave.
    fn claim_run(&self, py: Python<'_>, size: usize) -> PyResult<Vec<Claim>> {
        let mut state = self.state(py);
        let mut claims = Vec::new();
        let mut left = size;
        while left > 0 {
            let Some(claim) = state.claim(py, left)? else {
                break;
            };
            left = left.saturating_sub(claim.rows.len());
            claims.push(claim);
        }
        drop(state);
        Ok(claims)
    }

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
    rows: Range<usize>,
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
    fn claim(&mut self, py: Python<'_>, most: usize) -> PyResult<Option<Claim>> {
        let held = self.batch.take();
        let Some(batch) = held.map_or_else(|| self.fetch(py), |batch| Ok(Some(batch)))? else {
            return Ok(None);
        };
        let start = self.next_row;
        let end = start.saturating_add(most).min(batch.len());
        self.next_row = end;
        self.unclaimed = self.unclaimed.saturating_sub(end.saturating_sub(start));
        // A batch whose last row is claimed is not kept, so its memory goes with that row.
        if self.next_row < batch.len() {
            self.batch = Some(Arc::clone(&batch));
        }
        Ok(Some(Claim {
            batch,
            rows: start..end,
        }))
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
        let claimed = self.state(py).claim(py, 1)?;
        let Some(Claim { batch, rows }) = claimed else {
            return Ok(None);
        };
        batch
            .row(py, rows.start)
            .inspect_err(|_| self.state(py).finish())
            .map(Some)
    }
}

/// Iterates lists of rows in selection order; safe to share between threads, each ``next``
/// claiming a distinct run of consecutive rows. It ends for good after the last row or the
/// first error.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct RowBatchIterator {
    rows: RowIterator,
    size: usize,
}

impl RowBatchIterator {
    pub(super) const fn new(rows: RowIterator, size: usize) -> Self {
        Self { rows, size }
    }
}

#[pymethods]
impl RowBatchIterator {
    /// Returns the iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The next list of up to ``size`` rows, or ``None`` (ending iteration) after the last. The
    /// interpreter is released while it waits for the next batch.
    fn __next__<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyList>>> {
        let claims = self.rows.claim_run(py, self.size)?;
        if claims.is_empty() {
            return Ok(None);
        }
        let list = PyList::empty(py);
        for Claim { batch, rows } in claims {
            for row in rows {
                let tuple = batch
                    .row(py, row)
                    .inspect_err(|_| self.rows.state(py).finish())?;
                list.append(tuple)?;
            }
        }
        Ok(Some(list))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_whole_part_column_bounds_a_loop_to_sixteen_rows() {
        assert_eq!(
            rows_per_batch(&[Column::Subject, Column::Attachments], 100_000),
            16,
            "a column holding decoded parts keeps a loop to 16 rows"
        );
    }

    #[test]
    fn a_body_column_bounds_a_loop_to_128_rows() {
        assert_eq!(
            rows_per_batch(&[Column::Subject, Column::Body], 100_000),
            128,
            "a body column keeps a loop to 128 rows"
        );
    }

    #[test]
    fn a_header_column_bounds_a_loop_to_1024_rows() {
        assert_eq!(
            rows_per_batch(&[Column::Subject, Column::MessageId], 100_000),
            1024,
            "header columns keep a loop to 1024 rows, not 4096"
        );
    }

    #[test]
    fn a_mix_takes_the_smallest_bound() {
        assert_eq!(
            rows_per_batch(
                &[Column::Subject, Column::Body, Column::InlineParts],
                100_000
            ),
            16,
            "a whole-part column wins over a body and a header column"
        );
    }

    #[test]
    fn a_smaller_chosen_size_wins_over_the_bound() {
        assert_eq!(
            rows_per_batch(&[Column::Subject], 7),
            7,
            "a chosen size under the bound is kept"
        );
    }
}
