#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use super::*;

#[pymethods]
impl Address {
    /// Equal when both parts are equal.
    fn __eq__(&self, other: &Self) -> bool {
        self == other
    }

    /// Hash consistent with equality: equal addresses hash equal.
    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }

    /// ``Address(name=..., email=...)`` with each part as a Python ``repr``.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Address(name={}, email={})",
            python_repr(py, self.name.as_deref())?,
            python_repr(py, self.email.as_deref())?
        ))
    }
}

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
