use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::PyEntryAttachment;
use crate::convert::python_repr;

#[pymethods]
impl PyEntryAttachment {
    /// ``EntryAttachment(filename=..., content_type=..., size=N)`` with ``size`` in bytes; for an
    /// attachment of an entry it decodes the bytes to learn the size.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "EntryAttachment(filename={}, content_type={}, size={})",
            python_repr(py, self.filename.as_deref())?,
            python_repr(py, self.content_type.as_deref())?,
            self.bytes(py)?.as_bytes().len()
        ))
    }

    /// The decoded bytes. An attachment of an entry decodes them on each read, unless the entry
    /// came from ``eager_load_attachments()``, which returns the same object each time; one read
    /// by looping over a selection is decoded already and is the same object each time.
    #[getter]
    fn data<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        self.bytes(py)
    }
}
