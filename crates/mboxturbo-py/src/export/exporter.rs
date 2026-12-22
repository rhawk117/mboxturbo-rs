mod methods;

use std::io;
use std::mem::take;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};

use arrow_array::ffi::{FFI_ArrowSchema, to_ffi};
use arrow_array::{Array as _, RecordBatch, StructArray};
use arrow_schema::{ArrowError, Schema, SchemaRef};
use mboxturbo::{DestinationKind, DestinationSink, Exporter, MboxTurboError, Staged};
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::pybacked::PyBackedBytes;
use pyo3::types::{PyCapsule, PyTuple};

use crate::errors::MboxTurboError as PyMboxTurboError;

/// The schema of an export, readable through the Arrow `PyCapsule` interface.
#[pyclass(frozen, module = "mboxturbo", name = "ArrowSchema")]
struct ArrowSchema {
    schema: SchemaRef,
}

/// One batch of an export, readable through the Arrow `PyCapsule` interface.
#[pyclass(frozen, module = "mboxturbo", name = "ArrowBatch")]
struct ArrowBatch {
    batch: RecordBatch,
}

/// The write target a file exporter receives; its bytes join the staged file when the Python
/// call that wrote them returns.
#[pyclass(frozen, module = "mboxturbo", name = "ExportWriter")]
#[derive(Debug, Default)]
struct ExportWriter {
    pending: Mutex<Vec<u8>>,
}

pub(crate) struct PythonExporter {
    carried: u64,
    kind: DestinationKind,
    object: Py<PyAny>,
    options: Py<PyAny>,
    raised: Option<PyErr>,
}

#[derive(Debug, Clone, Copy)]
enum Operation<'input> {
    Begin(&'input SchemaRef),
    Finish,
    Write(&'input RecordBatch),
}

impl Operation<'_> {
    fn arguments<'py>(
        self,
        out: Bound<'py, PyAny>,
        options: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyTuple>> {
        let py = out.py();
        match self {
            Self::Begin(schema) => {
                let wrapped = ArrowSchema {
                    schema: Arc::clone(schema),
                };
                let subject = Bound::new(py, wrapped)?.into_any();
                PyTuple::new(py, [subject, out, options.clone()])
            },
            Self::Write(batch) => {
                let wrapped = ArrowBatch {
                    batch: batch.clone(),
                };
                let subject = Bound::new(py, wrapped)?.into_any();
                PyTuple::new(py, [subject, out])
            },
            Self::Finish => PyTuple::new(py, [out]),
        }
    }

    const fn method(self) -> &'static str {
        match self {
            Self::Begin(_) => "begin",
            Self::Finish => "finish",
            Self::Write(_) => "write_batch",
        }
    }
}

type ExporterOutArgument<'py> = (Bound<'py, PyAny>, Option<Bound<'py, ExportWriter>>);

impl PythonExporter {
    fn call(
        &mut self,
        staged: &mut Staged,
        operation: Operation<'_>,
    ) -> Result<u64, Box<MboxTurboError>> {
        let outcome = Python::attach(|py| {
            let (out, writer) = sink(py, staged)?;
            let arguments = operation.arguments(out, self.options.bind(py))?;
            drop(
                self.object
                    .bind(py)
                    .call_method1(operation.method(), arguments)?,
            );
            Ok(writer.map(|bound| take_pending_bytes(bound.get())))
        });
        match outcome {
            Ok(Some(bytes)) => append(staged, &bytes),
            Ok(None) => Ok(0),
            Err(error) => {
                if self.raised.is_none() {
                    self.raised = Some(error);
                }
                Err(Box::new(MboxTurboError::write_failure(
                    staged.target(),
                    io::Error::other("the Python exporter raised"),
                )))
            },
        }
    }

    pub(crate) fn declared_kind(object: &Bound<'_, PyAny>) -> PyResult<DestinationKind> {
        let Some(declared) = object.getattr_opt("kind")? else {
            return Ok(DestinationKind::File);
        };
        match declared.extract::<&str>()? {
            "file" => Ok(DestinationKind::File),
            "directory" => Ok(DestinationKind::Directory),
            other => Err(PyValueError::new_err(format!(
                "unknown exporter kind '{other}'; expected 'file' or 'directory'"
            ))),
        }
    }

    pub(crate) const fn new(object: Py<PyAny>, kind: DestinationKind, options: Py<PyAny>) -> Self {
        Self {
            carried: 0,
            kind,
            object,
            options,
            raised: None,
        }
    }

    pub(crate) const fn take_raised(&mut self) -> Option<PyErr> {
        self.raised.take()
    }
}

impl Exporter for PythonExporter {
    fn accepts_destination_kind(&self, kind: DestinationKind) -> bool {
        kind == self.kind
    }

    fn begin(&mut self, schema: &SchemaRef, staged: &mut Staged) -> Result<(), MboxTurboError> {
        self.carried = self
            .call(staged, Operation::Begin(schema))
            .map_err(|boxed| *boxed)?;
        Ok(())
    }

    fn finish(&mut self, staged: &mut Staged) -> Result<u64, MboxTurboError> {
        let written = self
            .call(staged, Operation::Finish)
            .map_err(|boxed| *boxed)?;
        Ok(written.saturating_add(take(&mut self.carried)))
    }

    fn write_batch(
        &mut self,
        batch: &RecordBatch,
        staged: &mut Staged,
    ) -> Result<u64, MboxTurboError> {
        let written = self
            .call(staged, Operation::Write(batch))
            .map_err(|boxed| *boxed)?;
        Ok(written.saturating_add(take(&mut self.carried)))
    }
}

fn arrow_error(error: &ArrowError) -> PyErr {
    PyMboxTurboError::new_err(error.to_string())
}

#[expect(
    clippy::disallowed_methods,
    reason = "usize is at most 64 bits on every supported target, so the conversion never fails"
)]
fn append(staged: &mut Staged, bytes: &[u8]) -> Result<u64, Box<MboxTurboError>> {
    let target = staged.target().map(Path::to_path_buf);
    match staged.sink() {
        DestinationSink::Writer(writer) => writer
            .write_all(bytes)
            .map_err(|source| Box::new(MboxTurboError::write_failure(target.as_deref(), source)))?,
        DestinationSink::Directory(_) => return Ok(0),
    }
    Ok(u64::try_from(bytes.len()).unwrap_or(u64::MAX))
}

fn take_pending_bytes(writer: &ExportWriter) -> Vec<u8> {
    take(
        &mut *writer
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
    )
}

fn schema_capsule<'py>(py: Python<'py>, schema: &Schema) -> PyResult<Bound<'py, PyCapsule>> {
    let exported = FFI_ArrowSchema::try_from(schema).map_err(|error| arrow_error(&error))?;
    PyCapsule::new_with_value(py, exported, c"arrow_schema")
}

fn sink<'py>(py: Python<'py>, staged: &mut Staged) -> PyResult<ExporterOutArgument<'py>> {
    match staged.sink() {
        DestinationSink::Directory(path) => {
            let made = py.import("pathlib")?.getattr("Path")?.call1((path,))?;
            Ok((made, None))
        },
        DestinationSink::Writer(_) => {
            let writer = Bound::new(py, ExportWriter::default())?;
            Ok((writer.clone().into_any(), Some(writer)))
        },
    }
}
