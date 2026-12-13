#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use super::*;

#[pymethods]
impl PyMboxEntry {
    /// Whether ``other`` is an entry with the same raw bytes; ``NotImplemented`` for any other
    /// type.
    fn __eq__(&self, other: &Bound<'_, Self>) -> bool {
        self.inner == other.get().inner
    }

    /// A hash of the raw bytes, so equal entries hash alike.
    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.inner.raw_bytes().hash(&mut hasher);
        hasher.finish()
    }

    /// ``MboxEntry(position=N, subject=..., size=N)`` with ``size`` the raw length in bytes.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "MboxEntry(position={}, subject={}, size={})",
            self.inner.position(),
            python_repr(py, self.inner.headers().subject())?,
            self.inner.raw_bytes().len()
        ))
    }

    /// The decoded plain-text and HTML bodies. They share this entry's data, so keeping them
    /// keeps the whole entry in memory.
    #[getter]
    fn body(&self) -> PyMessageBody {
        PyMessageBody::new(Arc::clone(&self.inner))
    }

    /// The decoded headers. They share this entry's data, so keeping them keeps the whole entry
    /// in memory.
    #[getter]
    fn headers(&self) -> PyMessageHeaders {
        PyMessageHeaders::new(Arc::clone(&self.inner))
    }

    /// The zero-based position the message had in its mailbox. It plays no part in equality.
    #[getter]
    fn position(&self) -> usize {
        self.inner.position()
    }

    /// Raw bytes exactly as stored, including the mbox ``From `` separator line.
    #[getter]
    fn raw_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.raw_bytes())
    }

    /// The same message parsed by the standard library, for code that needs ``EmailMessage``.
    fn to_email_message<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        email_message(py, self.raw_bytes(py))
    }
}
