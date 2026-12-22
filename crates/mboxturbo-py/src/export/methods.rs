#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use pyo3::prelude::*;
use pyo3::types::{PyGenericAlias, PyType};

use super::{
    Arc, CancelToken, Destination, DestinationKind, FFI_ArrowArrayStream, MailboxExporterOptions,
    MboxSelection, OwnedRecordBatchReader, ParquetExporter, ParquetSink, PyCapsule, PyDict,
    PyTuple, PyValueError, PythonExporter, RowBatchIterator, RowIterator, Wanted, instantiated,
    into_py_err, parquet_compression, pipeline_for, relays_of, run_export,
};
use crate::entries::MboxEntries;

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

#[pymethods]
impl MboxSelection {
    /// Arrow C stream capsule over the selection; ``requested_schema`` is accepted and ignored.
    #[pyo3(signature = (requested_schema = None))]
    fn __arrow_c_stream__<'py>(
        &self,
        py: Python<'py>,
        requested_schema: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyCapsule>> {
        drop(requested_schema);
        let reader = OwnedRecordBatchReader::new(
            Arc::clone(&self.mailbox),
            Arc::clone(&self.pipeline),
            self.core_rows(),
        )
        .map_err(|error| into_py_err(py, error))?;
        let stream = FFI_ArrowArrayStream::new(Box::new(reader));
        PyCapsule::new_with_value(py, stream, c"arrow_array_stream")
    }

    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, PyType>,
        item: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyGenericAlias>> {
        PyGenericAlias::new(cls.py(), cls.as_any(), item)
    }

    /// A fresh iterator of one tuple per message, one value per column, in mailbox order. Batches
    /// are extracted ahead in parallel with the interpreter released; a batch holds at most 16
    /// messages when raw bytes or whole attachments are selected, 128 for other body reads and
    /// 1024 for headers, or ``batch_size`` when that is smaller.
    fn __iter__(&self, py: Python<'_>) -> PyResult<RowIterator> {
        self.row_iterator(py)
    }

    /// ``MboxSelection(columns=N, messages=M)``, counting the rows the selection keeps.
    fn __repr__(&self) -> String {
        format!(
            "MboxSelection(columns={}, messages={})",
            self.columns.len(),
            self.messages
        )
    }

    /// A new selection reading ``rows`` rows per batch, keeping these rows; ``ValueError`` when
    /// ``rows`` is zero.
    fn batch_size(&self, rows: usize) -> PyResult<Self> {
        let mut selection = self.clone();
        // replace_batch_size consumes its receiver, so the clone's options are rebuilt in place.
        selection.options = selection.options.replace_batch_size(rows)?;
        selection.pipeline = Arc::new(pipeline_for(&selection.columns, &selection.options));
        Ok(selection)
    }

    /// Lists of ``size`` rows, the last one shorter, claimed by whichever thread asks first. A
    /// list is a run of consecutive rows, and ``size`` is not the extraction ``batch_size``.
    /// ``ValueError`` when ``size`` is zero, ``OverflowError`` when it is negative.
    fn batches(&self, py: Python<'_>, size: usize) -> PyResult<RowBatchIterator> {
        if size == 0 {
            return Err(PyValueError::new_err("batch size must be positive"));
        }
        Ok(RowBatchIterator::new(self.row_iterator(py)?, size))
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

    /// The whole messages this selection keeps, as the same ``MboxEntries`` that
    /// ``Mailbox.entries()`` returns: every header, body and attachment, whichever columns were
    /// selected. Filters hold; ``batch_size`` and ``trusted_relays`` do not affect entries.
    fn entries(&self) -> MboxEntries {
        MboxEntries::selected(Arc::clone(&self.mailbox), self.rows.clone())
    }

    /// The undated messages the date filters excluded from the rows they looked at, summed over
    /// every ``filter_messages`` call; 0 when no date filter was applied.
    #[getter]
    const fn excluded_undated(&self) -> usize {
        self.excluded_undated
    }

    /// A new selection keeping the rows of this one that every filter admits: a
    /// ``DatetimeRange`` on the index date (a message with no date is dropped and counted in
    /// ``excluded_undated``), and ``Positions``. Filters of one kind intersect. ``TypeError``
    /// for any other argument, ``MboxTurboError`` for a position past the end. The interpreter
    /// is released while the rows are found.
    #[pyo3(signature = (*filters))]
    fn filter_messages(&self, py: Python<'_>, filters: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let wanted = Wanted::from_python(filters)?;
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

    /// A new selection deciding the trusted flags and the verdict columns by ``relays``
    /// (``None`` for none), keeping its rows. ``TypeError`` when ``relays`` is not a
    /// ``TrustedRelays`` or ``None``.
    fn trusted_relays(&self, relays: &Bound<'_, PyAny>) -> PyResult<Self> {
        let mut selection = self.clone();
        selection.options = selection.options.replace_trusted_relays(relays_of(relays)?);
        selection.pipeline = Arc::new(pipeline_for(&selection.columns, &selection.options));
        Ok(selection)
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
