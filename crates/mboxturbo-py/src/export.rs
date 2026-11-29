//! Column selections: narrowed by filters, streamed through the Arrow C stream interface, or
//! written through an exporter.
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

use std::panic::resume_unwind;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::thread;
use std::time::Duration;

use arrow_array::ffi_stream::FFI_ArrowArrayStream;
use mboxturbo::{
    Column, Compression, Destination, DestinationKind, Export, ExportSummary, Exporter, Filter,
    MboxTurboError, Narrowing, ParquetExporter as ParquetSink, Pipeline, Progress,
};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyCapsule, PyDict, PyMapping, PyTuple, PyType};

use crate::errors::into_py_err;
use crate::exporter::{Failure, PythonExporter};
use crate::policy::{
    DatetimeRange, HeaderFilters, MailboxExporterOptions, Positions, Seconds, SelectionOptions,
    relays_of,
};

/// The longest the calling thread waits for an export before it checks for signals.
const SIGNAL_INTERVAL: Duration = Duration::from_millis(50);

/// How an export on the worker thread ended.
type Stopped = Result<ExportSummary, Box<MboxTurboError>>;

/// Stops a running export from another thread; share one between exports to stop them together.
#[pyclass(frozen, module = "mboxturbo", name = "CancelToken")]
#[derive(Debug, Default)]
pub(crate) struct CancelToken {
    /// The core token every export given this one watches.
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
    /// The selected columns, kept to rebuild the pipeline when the options change.
    columns: Vec<Column>,
    /// The undated messages the date filters excluded, summed over every `filter_messages` call.
    excluded_undated: usize,
    /// Every `filter_messages` call's narrowing, in order, replayed when the relays change.
    filters: Vec<Arc<Wanted>>,
    /// The mapping the columns are extracted from.
    mailbox: Arc<mboxturbo::Mailbox>,
    /// The number of rows every read yields.
    messages: usize,
    /// The column names, in selection order.
    names: Vec<String>,
    /// The batch size and trusted relays the selection reads with.
    options: SelectionOptions,
    /// The extraction plan shared by every read.
    pipeline: Arc<Pipeline>,
    /// The rows every read visits, ascending without repeats; `None` for every row.
    rows: Option<Vec<usize>>,
}

/// Which catalogue columns `column_names` lists.
#[derive(Clone, Copy, Debug)]
enum ColumnGroup {
    /// Every named column.
    All,
    /// The columns selected when none are named.
    Defaults,
    /// The columns left out of the defaults.
    OptIn,
}

/// The narrowing one ``filter_messages`` call asks for, from its filter arguments.
#[derive(Debug, Default)]
struct Wanted {
    /// The window every date filter admits.
    dates: Seconds,
    /// Each ``Positions`` filter's positions, as given.
    positions: Vec<Vec<usize>>,
    /// Every predicate of every ``HeaderFilters``.
    predicates: Vec<mboxturbo::Predicate>,
}

impl Wanted {
    /// Folds one filter argument into this narrowing; `TypeError` for an argument that is not a
    /// ``DatetimeRange``, ``HeaderFilters`` or ``Positions``.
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
        self.positions.push(positions.get().given().to_vec());
        Ok(())
    }

    /// The filter every predicate makes together, deciding verdicts by `trust`; `None` without a
    /// predicate, the core invalid-predicate error for one that does not compile.
    fn filter(
        &self,
        trust: Option<&mboxturbo::TrustSet>,
    ) -> Result<Option<Filter>, Box<MboxTurboError>> {
        let combined = match self.predicates.as_slice() {
            [] => return Ok(None),
            [single] => single.clone(),
            _ => mboxturbo::Predicate::and(self.predicates.clone())?,
        };
        let filter = Filter::new(&combined)?;
        Ok(Some(
            trust.cloned().into_iter().fold(filter, Filter::with_trust),
        ))
    }

    /// The narrowing `filters` ask for; `TypeError` for an argument that is not a
    /// ``DatetimeRange``, ``HeaderFilters`` or ``Positions``.
    fn from_python(filters: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let mut wanted = Self::default();
        for filter in filters.iter() {
            wanted.add(&filter)?;
        }
        Ok(wanted)
    }
}

impl MailboxColumnSelection {
    /// The positions a narrowing starts from: the rows this selection keeps that every
    /// `positions` list holds, or `None` when both keep every row. A position at or past the end
    /// is the core out-of-range error.
    fn candidates(
        &self,
        positions: &[Vec<usize>],
    ) -> Result<Option<Vec<usize>>, Box<MboxTurboError>> {
        let mut kept = self.rows.clone();
        for given in positions {
            let checked = sorted_positions(&self.mailbox, given)?;
            kept = Some(match kept {
                Some(rows) => intersect_sorted(&rows, &checked),
                None => checked,
            });
        }
        Ok(kept)
    }

    /// The rows as the core selection reads them.
    fn core_rows(&self) -> mboxturbo::Selection {
        self.rows
            .clone()
            .map_or(mboxturbo::Selection::All, mboxturbo::Selection::Positions)
    }

    /// The rows `wanted` keeps among this selection's rows.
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

    /// A new selection keeping the rows of this one that `wanted` admits, with `wanted` added to
    /// the filters replayed when the relays change; the core error for a position past the end
    /// or a predicate that does not compile.
    fn narrowed_by(&self, wanted: Arc<Wanted>) -> Result<Self, Box<MboxTurboError>> {
        let narrowed = self.narrowed(&wanted)?;
        let mut filters = self.filters.clone();
        filters.push(wanted);
        Ok(Self {
            columns: self.columns.clone(),
            excluded_undated: self
                .excluded_undated
                .saturating_add(narrowed.excluded_undated.unwrap_or(0)),
            filters,
            mailbox: Arc::clone(&self.mailbox),
            messages: narrowed.count,
            names: self.names.clone(),
            options: self.options.clone(),
            pipeline: Arc::clone(&self.pipeline),
            rows: kept_rows(narrowed.selection, self.mailbox.len()),
        })
    }

    /// An export of this selection to `destination` that handles an existing target as
    /// `options` says.
    fn prepare(&self, destination: Destination, options: &MailboxExporterOptions) -> Export {
        Export::new(
            Arc::clone(&self.pipeline),
            Arc::clone(&self.mailbox),
            destination,
        )
        .overwrite(options.overwrite_policy())
        .selection(self.core_rows())
    }

    /// This selection over every row read with `options`, with every filter replayed in order
    /// so verdict predicates are decided by the new relays; errors as `narrowed_by`.
    fn reread(&self, options: SelectionOptions) -> Result<Self, Box<MboxTurboError>> {
        let start = unfiltered(Arc::clone(&self.mailbox), self.columns.clone(), options);
        self.filters.iter().try_fold(start, |selection, wanted| {
            selection.narrowed_by(Arc::clone(wanted))
        })
    }

    /// Runs `sink` over this selection to `destination` with the progress and cancel hooks in
    /// `options`; returns the row count.
    fn run(
        &self,
        py: Python<'_>,
        sink: Box<dyn Exporter>,
        destination: Destination,
        options: &MailboxExporterOptions,
    ) -> PyResult<u64> {
        let export = self.prepare(destination, options);
        let cancel = options.cancel_token().map(Py::get);
        run_export(py, export, sink, options.progress_callback(py), cancel)
            .map(|summary| summary.messages)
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
        let reader = self
            .pipeline
            .select(&self.mailbox, self.core_rows())
            .map_err(|error| into_py_err(py, error))?;
        let stream = FFI_ArrowArrayStream::new(Box::new(reader));
        PyCapsule::new_with_value(py, stream, c"arrow_array_stream")
    }

    /// ``MailboxColumnSelection(columns=N, messages=M)``, counting the rows the selection keeps.
    fn __repr__(&self) -> String {
        format!(
            "MailboxColumnSelection(columns={}, messages={})",
            self.names.len(),
            self.messages
        )
    }

    /// A new selection reading ``rows`` rows per batch, keeping these rows; ``ValueError`` when
    /// ``rows`` is zero.
    fn batch_size(&self, rows: usize) -> PyResult<Self> {
        let options = self.options.clone().with_batch_size(rows)?;
        Ok(Self {
            columns: self.columns.clone(),
            excluded_undated: self.excluded_undated,
            filters: self.filters.clone(),
            mailbox: Arc::clone(&self.mailbox),
            messages: self.messages,
            names: self.names.clone(),
            pipeline: Arc::new(pipeline_for(self.columns.clone(), &options)),
            options,
            rows: self.rows.clone(),
        })
    }

    /// Names of the selected columns, in order.
    #[getter]
    fn columns(&self) -> Vec<String> {
        self.names.clone()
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
            let sink = ParquetSink::new(codec)
                .with_row_groups_for_batch_size(self.options.rows_per_batch());
            return self.run(
                py,
                Box::new(sink),
                Destination::File(settings.target()),
                settings,
            );
        }
        let kind = PythonExporter::declared_kind(&instance)?;
        let destination = if kind == DestinationKind::Directory {
            Destination::Directory(settings.target())
        } else {
            Destination::File(settings.target())
        };
        let failure = Arc::new(Failure::default());
        let sink = PythonExporter::new(
            instance.unbind(),
            kind,
            Arc::clone(&failure),
            settings.extra_options().clone_ref(py),
        );
        let result = self.run(py, Box::new(sink), destination, settings);
        failure.take().map_or(result, Err)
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

impl ColumnGroup {
    /// The group called `group`, or `ValueError` naming the allowed groups.
    fn parse(group: &str) -> PyResult<Self> {
        match group {
            "all" => Ok(Self::All),
            "defaults" => Ok(Self::Defaults),
            "opt_in" => Ok(Self::OptIn),
            other => Err(PyValueError::new_err(format!(
                "unknown column group {other:?}; expected 'all', 'defaults' or 'opt_in'"
            ))),
        }
    }
}

/// `exporter` called with no arguments when it is a class, else `exporter` itself.
fn instantiated<'py>(exporter: &Bound<'py, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    if exporter.cast::<PyType>().is_ok() {
        return exporter.call0();
    }
    Ok(exporter.clone())
}

/// The codec `extra` names under ``compression`` (`zstd` when absent); `ValueError` for an
/// unknown codec or any other key, `TypeError` when the codec is not a string.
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

/// The positions in `given`, ascending without repeats; the core out-of-range error for the
/// first one at or past the end of `mailbox`.
fn sorted_positions(
    mailbox: &mboxturbo::Mailbox,
    given: &[usize],
) -> Result<Vec<usize>, Box<MboxTurboError>> {
    let checked = Narrowing::new()
        .positions(given.to_vec())
        .select(mailbox, None)?;
    Ok(kept_rows(checked.selection, mailbox.len()).unwrap_or_else(|| (0..mailbox.len()).collect()))
}

/// The positions a narrowed `selection` of a `len`-message mailbox keeps, ascending without
/// repeats, or `None` when it keeps every row. [`mboxturbo::Narrowing::select`] only returns
/// `All` or sorted `Positions`; any other shape is expanded and sorted to keep that invariant.
fn kept_rows(selection: mboxturbo::Selection, len: usize) -> Option<Vec<usize>> {
    let mut positions = match selection {
        mboxturbo::Selection::All => return None,
        mboxturbo::Selection::Positions(sorted) => return Some(sorted),
        mboxturbo::Selection::Ranges(ranges) => ranges.into_iter().flatten().collect::<Vec<_>>(),
        // The core selection is non-exhaustive; a future shape is read as every row, which a
        // narrowing never narrows past.
        _ => (0..len).collect(),
    };
    positions.sort_unstable();
    positions.dedup();
    Some(positions)
}

/// The values both ascending, repeat-free slices hold, ascending.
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

/// Runs `export` through `sink` on a worker thread with the interpreter released, while this
/// thread checks for signals. `progress(done, total)` runs after each batch. An interrupt, a
/// raising callback or a cancelled `cancel` stops the export through the core token, and the
/// stopped export raises `Cancelled` caused by the interrupt or the callback's exception.
pub(crate) fn run_export(
    py: Python<'_>,
    export: Export,
    sink: Box<dyn Exporter>,
    progress: Option<Py<PyAny>>,
    cancel: Option<&CancelToken>,
) -> PyResult<ExportSummary> {
    let token = cancel.map_or_else(mboxturbo::CancelToken::new, |wrapped| wrapped.inner.clone());
    let (raised_sender, raised) = mpsc::channel::<PyErr>();
    let watched = export.cancel_token(token.clone());
    let armed = match progress {
        Some(callback) => {
            let stop = token.clone();
            watched.on_progress(move |report| {
                report_progress(&callback, &stop, &raised_sender, report);
            })
        },
        None => watched,
    };
    let (result, interrupt) = run_on_worker(py, armed, sink, &token);
    match (result, raised.try_iter().next().or(interrupt)) {
        (Ok(summary), None) => Ok(summary),
        (Ok(_finished_first), Some(cause)) => Err(cause),
        (Err(error), cause) => {
            let stopped = into_py_err(py, *error);
            stopped.set_cause(py, cause);
            Err(stopped)
        },
    }
}

/// Runs `export` on a worker thread while the calling thread, with the interpreter released,
/// checks for signals every `SIGNAL_INTERVAL`; a signal that raises cancels `token` and is
/// returned beside the export's result once the worker has stopped.
fn run_on_worker(
    py: Python<'_>,
    export: Export,
    sink: Box<dyn Exporter>,
    token: &mboxturbo::CancelToken,
) -> (Stopped, Option<PyErr>) {
    let done = Arc::new(AtomicBool::new(false));
    let caller = thread::current();
    let worker = thread::spawn({
        let flag = Arc::clone(&done);
        move || {
            let result = export.run(sink).map_err(Box::new);
            flag.store(true, Ordering::Release);
            caller.unpark();
            result
        }
    });
    let mut interrupt = None;
    while !done.load(Ordering::Acquire) {
        py.detach(|| thread::park_timeout(SIGNAL_INTERVAL));
        if interrupt.is_none()
            && let Err(signal) = py.check_signals()
        {
            token.cancel();
            interrupt = Some(signal);
        }
    }
    let result = py
        .detach(move || worker.join())
        .unwrap_or_else(|payload| resume_unwind(payload));
    (result, interrupt)
}

/// Calls `callback(done, total)` with the GIL held; an exception cancels the export through
/// `token` and is passed to `raised` to become the cause of `Cancelled`.
fn report_progress(
    callback: &Py<PyAny>,
    token: &mboxturbo::CancelToken,
    raised: &Sender<PyErr>,
    report: Progress,
) {
    if token.is_cancelled() {
        return;
    }
    Python::attach(|py| {
        if let Err(error) = callback.call1(py, (report.messages, report.total)) {
            token.cancel();
            if let Err(lost) = raised.send(error) {
                lost.0.write_unraisable(py, None);
            }
        }
    });
}

/// The catalogue column names in order: every named column for `all`, the defaults for
/// `defaults` and the opt-in columns for `opt_in`; `ValueError` for any other group.
#[pyfunction]
#[pyo3(signature = (group="all"))]
pub(crate) fn column_names(group: &str) -> PyResult<Vec<String>> {
    let columns = match ColumnGroup::parse(group)? {
        ColumnGroup::Defaults => Column::defaults(),
        ColumnGroup::All => Column::catalogue(),
        ColumnGroup::OptIn => Column::catalogue()
            .into_iter()
            .filter(Column::is_opt_in)
            .collect(),
    };
    Ok(columns
        .iter()
        .map(|column| column.name().into_owned())
        .collect())
}

/// A selection of `requested` over every message of `mailbox`, read as `options` says;
/// `ValueError` for an unknown column, with every column in `Column::defaults` when `requested`
/// is `None`.
pub(crate) fn select_columns(
    mailbox: Arc<mboxturbo::Mailbox>,
    requested: Option<Vec<String>>,
    options: SelectionOptions,
) -> PyResult<MailboxColumnSelection> {
    Ok(unfiltered(mailbox, checked_columns(requested)?, options))
}

/// A selection of `columns` over every message of `mailbox` with no filters, read as
/// `options` says.
fn unfiltered(
    mailbox: Arc<mboxturbo::Mailbox>,
    columns: Vec<Column>,
    options: SelectionOptions,
) -> MailboxColumnSelection {
    MailboxColumnSelection {
        excluded_undated: 0,
        filters: Vec::new(),
        messages: mailbox.len(),
        mailbox,
        names: names_of(&columns),
        pipeline: Arc::new(pipeline_for(columns.clone(), &options)),
        columns,
        options,
        rows: None,
    }
}

/// The extraction plan for `columns` in batches of the options' size, deciding trusted flags and
/// verdicts by the options' relays.
fn pipeline_for(columns: Vec<Column>, options: &SelectionOptions) -> Pipeline {
    options.trust_set().cloned().into_iter().fold(
        Pipeline::new(columns, options.rows_per_batch()),
        Pipeline::with_trust,
    )
}

/// The names of `columns`, in order, in the form [`Column::from_name`] accepts (`header:<Name>` for
/// header columns).
fn names_of(columns: &[Column]) -> Vec<String> {
    columns
        .iter()
        .map(|column| column.name().into_owned())
        .collect()
}

/// The columns `requested` names (every default when `None`), or `ValueError` naming an
/// unknown column.
fn checked_columns(requested: Option<Vec<String>>) -> PyResult<Vec<Column>> {
    requested.map_or_else(
        || Ok(Column::defaults()),
        |names| Column::parse_all(&names).map_err(|error| PyValueError::new_err(error.to_string())),
    )
}

/// The codec `name` names (`zstd`, `snappy` or `none`), or `ValueError` for anything else.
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
