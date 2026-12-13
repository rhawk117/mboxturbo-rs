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
        self.inner.mail == other.get().inner.mail
    }

    /// A hash of the raw bytes, so equal entries hash alike.
    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.inner.mail.raw_bytes().hash(&mut hasher);
        hasher.finish()
    }

    /// ``MboxEntry(position=N, subject=..., size=N)`` with ``size`` the raw length in bytes.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "MboxEntry(position={}, subject={}, size={})",
            self.inner.mail.position(),
            python_repr(py, self.inner.mail.headers().subject())?,
            self.inner.mail.raw_bytes().len()
        ))
    }

    /// Every attachment. Each one decodes its bytes when ``data`` is read, unless the entry was
    /// read with its attachments loaded ahead.
    #[getter]
    fn attachments(&self) -> Vec<PyEntryAttachment> {
        self.parts(PartList::Attachments, self.inner.mail.attachments())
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

    /// The parts that are neither containers, text bodies nor attachments, such as an inline
    /// image. Each one decodes its bytes when ``data`` is read, unless the entry was read with
    /// its attachments loaded ahead.
    #[getter]
    fn inline_parts(&self) -> Vec<PyEntryAttachment> {
        self.parts(PartList::Inline, self.inner.mail.inline_parts())
    }

    /// The zero-based position the message had in its mailbox. It plays no part in equality.
    #[getter]
    fn position(&self) -> usize {
        self.inner.mail.position()
    }

    /// Raw bytes exactly as stored, including the mbox ``From `` separator line.
    #[getter]
    fn raw_bytes<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.inner.mail.raw_bytes())
    }

    /// The same message parsed by the standard library, for code that needs ``EmailMessage``.
    fn to_email_message<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        email_message(py, self.raw_bytes(py))
    }
}
