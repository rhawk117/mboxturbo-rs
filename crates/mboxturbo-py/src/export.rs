#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal helpers \
              cannot join it"
)]
#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

mod exporter;
mod worker;

use std::sync::Arc;

use arrow_array::ffi_stream::FFI_ArrowArrayStream;
use mboxturbo::{
    Column, Compression, Destination, DestinationKind, Export, Filter, MboxTurboError, Narrowing,
    OwnedRecordBatchReader, ParquetExporter as ParquetSink, Pipeline,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyCapsule, PyDict, PyMapping, PyTuple, PyType};

use self::exporter::PythonExporter;
use self::worker::run_export;
use crate::errors::into_py_err;
use crate::policy::{
    DatetimeRange, HeaderFilters, MailboxExporterOptions, Positions, Seconds, SelectionOptions,
    relays_of,
};

/// Stops a running export from another thread; share one between exports to stop them together.
#[pyclass(frozen, module = "mboxturbo", name = "CancelToken")]
#[derive(Debug, Default)]
pub(crate) struct CancelToken {
    inner: mboxturbo::CancelToken,
}

#[pymethods]
impl CancelToken {
    /// Stops every export given this token after its current batch.
    fn cancel(&self) {
        self.inner.cancel();
    }

    /// Whether ``cancel`` has been called.
    #[getter]
    fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    /// A token that has not been cancelled.
    #[new]
    fn new() -> Self {
        Self::default()
    }
}

/// Chosen columns over a mailbox, narrowed by ``filter_messages``. Any Arrow consumer reads it
/// directly (``pyarrow.table``, ``polars.DataFrame``, ``DuckDB``), and ``use_exporter`` writes it.
/// Each read extracts afresh, in parallel, parsing only what the columns need.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct MailboxColumnSelection {
    columns: Arc<[Column]>,
    excluded_undated: usize,
    filters: Vec<Arc<Wanted>>,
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
    predicates: Vec<mboxturbo::Predicate>,
}

impl Wanted {
    fn add(&mut self, filter: &Bound<'_, PyAny>) -> PyResult<()> {
        if let Ok(range) = filter.cast::<DatetimeRange>() {
            self.dates = self.dates.intersect(range.get().seconds());
            return Ok(());
        }
        if let Ok(headers) = filter.cast::<HeaderFilters>() {
            self.predicates.extend(headers.get().core().cloned());
            return Ok(());
        }
        let Ok(positions) = filter.cast::<Positions>() else {
            return Err(PyTypeError::new_err(format!(
                "filter_messages takes DatetimeRange, HeaderFilters or Positions, not {}",
                filter.get_type().name()?
            )));
        };
        // Wanted outlives the Python Positions object, so it stores its own copy of the positions.
        self.positions.push(positions.get().given().to_vec());
        Ok(())
    }

    fn filter(
        &self,
        trust: Option<&mboxturbo::TrustSet>,
    ) -> Result<Option<Filter>, Box<MboxTurboError>> {
        if self.predicates.is_empty() {
            return Ok(None);
        }
        let filter = Filter::all(&self.predicates)?;
        Ok(Some(trust.cloned().into_iter().fold(filter, Filter::trust)))
    }

    fn from_python(filters: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let mut wanted = Self::default();
        for filter in filters.iter() {
            wanted.add(&filter)?;
        }
        Ok(wanted)
    }
}

impl MailboxColumnSelection {
    fn candidates(
        &self,
        positions: &[Vec<usize>],
    ) -> Result<Option<Vec<usize>>, Box<MboxTurboError>> {
        let mut kept: Option<Vec<usize>> = None;
        for given in positions {
            let checked = sorted_positions(&self.mailbox, given)?;
            kept = Some(match kept.as_deref().or(self.rows.as_deref()) {
                Some(rows) => intersect_sorted(rows, &checked),
                None => checked,
            });
        }
        // Narrowing owns its start positions, and the selection may be read again.
        Ok(kept.or_else(|| self.rows.as_deref().map(<[usize]>::to_vec)))
    }

    fn core_rows(&self) -> mboxturbo::Selection {
        // Core Selection owns its positions, and a selection can be read more than once.
        self.rows
            .as_deref()
            .map_or(mboxturbo::Selection::All, |rows| {
                mboxturbo::Selection::Positions(rows.to_vec())
            })
    }

    fn narrowed(&self, wanted: &Wanted) -> Result<mboxturbo::Narrowed, Box<MboxTurboError>> {
        let filter = wanted.filter(self.options.trust_set())?;
        let mut narrowing = Narrowing::new().dates(wanted.dates.bounds());
        if let Some(start) = self.candidates(&wanted.positions)? {
            narrowing = narrowing.positions(start);
        }
        if let Some(found) = &filter {
            narrowing = narrowing.filter(found);
        }
        Ok(narrowing.select(&self.mailbox, None)?)
    }

    fn narrowed_by(&self, wanted: Arc<Wanted>) -> Result<Self, Box<MboxTurboError>> {
        let narrowed = self.narrowed(&wanted)?;
        let mut filters = self.filters.clone();
        filters.push(wanted);
        let rows = match kept_rows(narrowed.selection, self.mailbox.len()) {
            Some(kept) if self.rows.as_deref() == Some(kept.as_slice()) => self.rows.clone(),
            // The narrowed rows differ from the parent's, so they need their own allocation.
            other => other.map(Arc::from),
        };
        Ok(Self {
            columns: Arc::clone(&self.columns),
            excluded_undated: self
                .excluded_undated
                .saturating_add(narrowed.excluded_undated.unwrap_or(0)),
            filters,
            mailbox: Arc::clone(&self.mailbox),
            messages: narrowed.count,
            options: self.options.clone(),
            pipeline: Arc::clone(&self.pipeline),
            rows,
        })
    }

    fn prepare(&self, destination: Destination, options: &MailboxExporterOptions) -> Export<'_> {
        Export::new(&self.pipeline, &self.mailbox, destination)
            .overwrite(options.overwrite_policy())
            .selection(self.core_rows())
    }

    fn reread(&self, options: SelectionOptions) -> Result<Self, Box<MboxTurboError>> {
        let start = unfiltered(
            Arc::clone(&self.mailbox),
            Arc::clone(&self.columns),
            options,
        );
        let mut replayed = self.filters.iter().try_fold(start, |selection, wanted| {
            selection.narrowed_by(Arc::clone(wanted))
        })?;
        if replayed.rows.as_deref() == self.rows.as_deref() {
            replayed.rows.clone_from(&self.rows);
        }
        Ok(replayed)
    }
}

#[pymethods]
impl MailboxColumnSelection {
    /// Arrow C stream capsule over the selection; ``requested_schema`` is accepted and ignored.
    #[pyo3(signature = (requested_schema = None))]
    fn __arrow_c_stream__<'py>(
        &self,
        py: Python<'py>,
        requested_schema: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyCapsule>> {
        drop(requested_schema);
        let reader = OwnedRecordBatchReader::new(
            Arc::clone(&self.pipeline),
            Arc::clone(&self.mailbox),
            self.core_rows(),
        )
        .map_err(|error| into_py_err(py, error))?;
        let stream = FFI_ArrowArrayStream::new(Box::new(reader));
        PyCapsule::new_with_value(py, stream, c"arrow_array_stream")
    }

    /// ``MailboxColumnSelection(columns=N, messages=M)``, counting the rows the selection keeps.
    fn __repr__(&self) -> String {
        format!(
            "MailboxColumnSelection(columns={}, messages={})",
            self.columns.len(),
            self.messages
        )
    }

    /// A new selection reading ``rows`` rows per batch, keeping these rows; ``ValueError`` when
    /// ``rows`` is zero.
    fn batch_size(&self, rows: usize) -> PyResult<Self> {
        // with_batch_size consumes its receiver, and this selection keeps its own options.
        let options = self.options.clone().with_batch_size(rows)?;
        Ok(Self {
            columns: Arc::clone(&self.columns),
            excluded_undated: self.excluded_undated,
            // Only the vector is cloned: its Arc handles stay shared with this selection.
            filters: self.filters.clone(),
            mailbox: Arc::clone(&self.mailbox),
            messages: self.messages,
            pipeline: Arc::new(pipeline_for(&self.columns, &options)),
            options,
            rows: self.rows.clone(),
        })
    }

    /// Names of the selected columns, in order.
    #[getter]
    fn columns(&self) -> Vec<String> {
        // Python receives a new list, so the names are built from the shared columns.
        self.columns
            .iter()
            .map(|column| column.name().into_owned())
            .collect()
    }

    /// The undated messages the date filters excluded from the rows they looked at, summed over
    /// every ``filter_messages`` call; 0 when no date filter was applied.
    #[getter]
    const fn excluded_undated(&self) -> usize {
        self.excluded_undated
    }

    /// A new selection keeping the rows of this one that every filter admits: a
    /// ``DatetimeRange`` on the index date (a message with no date is dropped and counted in
    /// ``excluded_undated``), a ``HeaderFilters`` decided with the trusted relays, and
    /// ``Positions``. Filters of one kind intersect. ``TypeError`` for any other argument,
    /// ``MboxTurboError`` for a position past the end. The interpreter is released while the
    /// rows are found.
    #[pyo3(signature = (*filters))]
    fn filter_messages(&self, py: Python<'_>, filters: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let wanted = Arc::new(Wanted::from_python(filters)?);
        py.detach(|| self.narrowed_by(wanted))
            .map_err(|error| into_py_err(py, *error))
    }

    /// The number of rows every read yields.
    #[getter]
    const fn messages(&self) -> usize {
        self.messages
    }

    /// The options the selection reads with, as a ``ColumnSelectionOptions`` dict: always
    /// ``batch_size``, and ``trusted_relays`` when relays are set. Changing the dict changes
    /// nothing; use ``batch_size`` and ``trusted_relays``.
    #[getter]
    fn options<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        self.options.to_python(py)
    }

    /// A new selection deciding the trusted flags, the verdict columns and ``verdict``
    /// predicates by ``relays`` (``None`` for none). Every earlier ``filter_messages`` call
    /// is replayed under the new relays, so the order of the calls does not matter.
    /// ``TypeError`` when ``relays`` is not a ``TrustedRelays`` or ``None``. The interpreter is
    /// released while the rows are found.
    fn trusted_relays(&self, py: Python<'_>, relays: &Bound<'_, PyAny>) -> PyResult<Self> {
        let options = self.options.clone().with_relays(relays_of(relays)?);
        py.detach(|| self.reread(options))
            .map_err(|error| into_py_err(py, *error))
    }

    /// Writes the selection through ``exporter`` (an instance, or a class called with no
    /// arguments) to ``options.path`` and returns the row count. A ``ParquetExporter`` reads
    /// ``options.extra`` itself; any other exporter has ``begin(schema, out, extra)``,
    /// ``write_batch(batch, out)`` and ``finish(out)`` and an optional ``kind`` of ``'file'``
    /// (default) or ``'directory'``. Nothing lands at the path unless the export finishes.
    fn use_exporter(
        &self,
        py: Python<'_>,
        exporter: &Bound<'_, PyAny>,
        options: &Bound<'_, MailboxExporterOptions>,
    ) -> PyResult<u64> {
        let instance = instantiated(exporter)?;
        let settings = options.get();
        if instance.cast::<ParquetExporter>().is_ok() {
            let codec = parquet_compression(settings.extra_options().bind(py))?;
            let mut sink =
                ParquetSink::new(codec).batch_aligned_row_groups(self.options.rows_per_batch());
            let export = self.prepare(Destination::File(settings.target()), settings);
            return run_export(export, &mut sink, options).map(|summary| summary.messages);
        }
        let kind = PythonExporter::declared_kind(&instance)?;
        let destination = if kind == DestinationKind::Directory {
            Destination::Directory(settings.target())
        } else {
            Destination::File(settings.target())
        };
        let mut sink = PythonExporter::new(
            instance.unbind(),
            kind,
            settings.extra_options().clone_ref(py),
        );
        let export = self.prepare(destination, settings);
        let result = run_export(export, &mut sink, options).map(|summary| summary.messages);
        sink.take_raised().map_or(result, Err)
    }
}

/// Writes a selection to one Parquet file. ``MailboxExporterOptions.extra`` may hold
/// ``compression``: ``'zstd'`` (default), ``'snappy'`` or ``'none'``.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug, Default)]
pub(crate) struct ParquetExporter;

#[pymethods]
impl ParquetExporter {
    /// ``ParquetExporter()``: the exporter holds no settings of its own.
    #[expect(
        clippy::unused_self,
        reason = "Python's __repr__ protocol passes the instance; every ParquetExporter looks alike"
    )]
    const fn __repr__(&self) -> &'static str {
        "ParquetExporter()"
    }

    /// Always ``'file'``: the export is one file.
    #[classattr]
    const fn kind() -> &'static str {
        "file"
    }

    /// A Parquet exporter; its settings come from the options it is used with.
    #[new]
    const fn new() -> Self {
        Self
    }
}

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

fn sorted_positions(
    mailbox: &mboxturbo::Mailbox,
    given: &[usize],
) -> Result<Vec<usize>, Box<MboxTurboError>> {
    let checked = Narrowing::new()
        // Core Narrowing::positions takes ownership, and the caller keeps its slice.
        .positions(given.to_vec())
        .select(mailbox, None)?;
    // A whole-mailbox narrowing carries no positions, so list every row for the intersection.
    Ok(kept_rows(checked.selection, mailbox.len()).unwrap_or_else(|| (0..mailbox.len()).collect()))
}

fn kept_rows(selection: mboxturbo::Selection, len: usize) -> Option<Vec<usize>> {
    let mut positions = match selection {
        mboxturbo::Selection::All => return None,
        mboxturbo::Selection::Positions(sorted) => return Some(sorted),
        // Core ranges are flattened into the sorted positions the intersection needs.
        mboxturbo::Selection::Ranges(ranges) => ranges.into_iter().flatten().collect::<Vec<_>>(),
        // The core selection is non-exhaustive; a future shape is read as every row, which a
        // narrowing never narrows past.
        _ => (0..len).collect(),
    };
    positions.sort_unstable();
    positions.dedup();
    Some(positions)
}

#[expect(
    clippy::disallowed_methods,
    reason = "each index stays below its slice's length, so adding one never overflows usize"
)]
fn intersect_sorted(left: &[usize], right: &[usize]) -> Vec<usize> {
    let mut kept = Vec::with_capacity(left.len().min(right.len()));
    let (mut at_left, mut at_right) = (0_usize, 0_usize);
    while let (Some(&one), Some(&two)) = (left.get(at_left), right.get(at_right)) {
        if one <= two {
            at_left = at_left.strict_add(1);
        }
        if two <= one {
            at_right = at_right.strict_add(1);
        }
        if one == two {
            kept.push(one);
        }
    }
    kept
}

pub(crate) fn select_columns(
    mailbox: Arc<mboxturbo::Mailbox>,
    requested: Option<Vec<String>>,
    options: SelectionOptions,
) -> PyResult<MailboxColumnSelection> {
    Ok(unfiltered(
        mailbox,
        // Derived selections share this one slice instead of each copying the columns.
        Arc::from(checked_columns(requested)?),
        options,
    ))
}

fn unfiltered(
    mailbox: Arc<mboxturbo::Mailbox>,
    columns: Arc<[Column]>,
    options: SelectionOptions,
) -> MailboxColumnSelection {
    MailboxColumnSelection {
        excluded_undated: 0,
        filters: Vec::new(),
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

fn checked_columns(requested: Option<Vec<String>>) -> PyResult<Vec<Column>> {
    requested.map_or_else(
        || Ok(Column::defaults()),
        |names| Column::parse_all(&names).map_err(|error| PyValueError::new_err(error.to_string())),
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
