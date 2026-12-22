#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal helpers \
              cannot join it"
)]

mod exporter;
mod rows;
mod values;
mod worker;

mod methods;

use std::sync::Arc;

use arrow_array::ffi_stream::FFI_ArrowArrayStream;
use mboxturbo::{
    Column, Compression, Destination, DestinationKind, Export, MboxTurboError, Narrowing,
    OwnedRecordBatchReader, ParquetExporter as ParquetSink, Pipeline,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyCapsule, PyDict, PyMapping, PyTuple, PyType};

use self::exporter::PythonExporter;
use self::rows::{RowBatchIterator, RowIterator, rows_per_batch};
use self::worker::run_export;
use crate::errors::into_py_err;
use crate::policy::{
    DatetimeRange, MailboxExporterOptions, Positions, Seconds, SelectionOptions, relays_of,
};

/// Stops a running export from another thread; share one between exports to stop them together.
#[pyclass(frozen, module = "mboxturbo", name = "CancelToken")]
#[derive(Debug, Default)]
pub(crate) struct CancelToken {
    inner: mboxturbo::CancelToken,
}

/// Chosen columns over a mailbox, narrowed by ``filter_messages``. Any Arrow consumer reads it
/// directly (``pyarrow.table``, ``polars.DataFrame``, ``DuckDB``), and ``use_exporter`` writes it.
/// Looping over it gives one tuple of Python values per message. Each read extracts afresh, in
/// parallel, parsing only what the columns need.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Clone, Debug)]
pub(crate) struct MboxSelection {
    columns: Arc<[Column]>,
    excluded_undated: usize,
    mailbox: Arc<mboxturbo::Mailbox>,
    messages: usize,
    options: SelectionOptions,
    pipeline: Arc<Pipeline>,
    rows: Option<Arc<[usize]>>,
}

#[derive(Debug, Default)]
struct Wanted {
    dates: Seconds,
    positions: Vec<Vec<usize>>,
}

impl Wanted {
    fn add(&mut self, filter: &Bound<'_, PyAny>) -> PyResult<()> {
        if let Ok(range) = filter.cast::<DatetimeRange>() {
            self.dates = self.dates.intersect(range.get().seconds());
            return Ok(());
        }
        let Ok(positions) = filter.cast::<Positions>() else {
            return Err(PyTypeError::new_err(format!(
                "filter_messages takes DatetimeRange or Positions, not {}",
                filter.get_type().name()?
            )));
        };
        // Core Narrowing::positions takes ownership; the Python Positions keeps its own list.
        self.positions.push(positions.get().given().to_vec());
        Ok(())
    }

    fn from_python(filters: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let mut wanted = Self::default();
        for filter in filters.iter() {
            wanted.add(&filter)?;
        }
        Ok(wanted)
    }
}

impl MboxSelection {
    fn core_rows(&self) -> mboxturbo::Selection {
        // Core Selection owns its positions, and a selection can be read more than once.
        self.rows
            .as_deref()
            .map_or(mboxturbo::Selection::All, |rows| {
                mboxturbo::Selection::Positions(rows.to_vec())
            })
    }

    fn narrowed(&self, wanted: Wanted) -> Result<mboxturbo::Narrowed, Box<MboxTurboError>> {
        let mut narrowing = Narrowing::new().dates(wanted.dates.bounds());
        if let Some(rows) = self.rows.as_deref() {
            // Core Narrowing::positions takes ownership, and the selection may be read again.
            narrowing = narrowing.positions(rows.to_vec());
        }
        for given in wanted.positions {
            narrowing = narrowing.positions(given);
        }
        Ok(narrowing.select(&self.mailbox, None)?)
    }

    fn narrowed_by(&self, wanted: Wanted) -> Result<Self, Box<MboxTurboError>> {
        let narrowed = self.narrowed(wanted)?;
        let mut selection = self.clone();
        selection.excluded_undated = self
            .excluded_undated
            .saturating_add(narrowed.excluded_undated.unwrap_or(0));
        selection.messages = narrowed.count;
        let kept = narrowed.into_positions();
        // The narrowed rows differ from the parent's, so they need their own allocation.
        if kept.as_deref() != self.rows.as_deref() {
            selection.rows = kept.map(Arc::from);
        }
        Ok(selection)
    }

    fn prepare(&self, destination: Destination, options: &MailboxExporterOptions) -> Export<'_> {
        Export::new(&self.mailbox, &self.pipeline, destination)
            .overwrite(options.overwrite_policy())
            .selection(self.core_rows())
    }

    fn row_iterator(&self, py: Python<'_>) -> PyResult<RowIterator> {
        let rows = rows_per_batch(&self.columns, self.options.rows_per_batch());
        // replace_batch_size consumes its receiver, and the selection keeps its own options.
        let options = self.options.clone().replace_batch_size(rows)?;
        let reader = OwnedRecordBatchReader::new(
            Arc::clone(&self.mailbox),
            Arc::new(pipeline_for(&self.columns, &options)),
            self.core_rows(),
        )
        .map_err(|error| into_py_err(py, error))?;
        Ok(RowIterator::new(Arc::clone(&self.columns), reader))
    }
}

/// Writes a selection to one Parquet file. ``MailboxExporterOptions.extra`` may hold
/// ``compression``: ``'zstd'`` (default), ``'snappy'`` or ``'none'``.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug, Default)]
pub(crate) struct ParquetExporter;

fn instantiated<'py>(exporter: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    if exporter.cast::<PyType>().is_ok() {
        return exporter.call0();
    }
    Ok(exporter.clone())
}

fn parquet_compression(extra: &Bound<'_, PyAny>) -> PyResult<Compression> {
    let mapping = extra.cast::<PyMapping>()?;
    for key in mapping.keys()?.iter() {
        let name = key.extract::<String>()?;
        if name != "compression" {
            return Err(PyValueError::new_err(format!(
                "unknown ParquetExporter option {name:?}; expected 'compression'"
            )));
        }
    }
    if !mapping.contains("compression")? {
        return Ok(Compression::Zstd);
    }
    parse_compression(&mapping.get_item("compression")?.extract::<String>()?)
}

pub(crate) fn select_columns(
    mailbox: Arc<mboxturbo::Mailbox>,
    requested: Vec<Column>,
    options: SelectionOptions,
) -> MboxSelection {
    // Derived selections share this one slice instead of each copying the columns.
    let columns: Arc<[Column]> = Arc::from(requested);
    MboxSelection {
        excluded_undated: 0,
        messages: mailbox.len(),
        mailbox,
        pipeline: Arc::new(pipeline_for(&columns, &options)),
        columns,
        options,
        rows: None,
    }
}

fn pipeline_for(columns: &[Column], options: &SelectionOptions) -> Pipeline {
    options.trust_set().cloned().into_iter().fold(
        // Core Pipeline::new takes ownership of its columns, so the shared slice is copied.
        Pipeline::new(columns.to_vec(), options.rows_per_batch()),
        Pipeline::trust,
    )
}

fn parse_compression(name: &str) -> PyResult<Compression> {
    match name {
        "zstd" => Ok(Compression::Zstd),
        "snappy" => Ok(Compression::Snappy),
        "none" => Ok(Compression::Uncompressed),
        _ => Err(PyValueError::new_err(format!(
            "unknown compression '{name}'; expected 'zstd', 'snappy' or 'none'"
        ))),
    }
}
