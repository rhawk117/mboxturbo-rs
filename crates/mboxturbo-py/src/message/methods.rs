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

    /// The decoded bytes. An attachment of an entry decodes them on each read; one of a message
    /// is decoded already and is the same object each time.
    #[getter]
    fn data<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        self.bytes(py)
    }
}

#[pymethods]
impl PyMboxMessage {
    /// Whether ``other`` is a message with the same raw bytes; ``NotImplemented`` for any
    /// other type.
    fn __eq__(&self, other: &Bound<'_, Self>) -> bool {
        self.raw_bytes() == other.get().raw_bytes()
    }

    /// A hash of the raw bytes, so equal messages hash alike.
    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.raw_bytes().hash(&mut hasher);
        hasher.finish()
    }

    /// ``MboxMessage(subject=..., size=N)`` with ``size`` the raw length in bytes.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "MboxMessage(subject={}, size={})",
            python_repr(
                py,
                self.inner.with_dependent(|_, message| message.subject())
            )?,
            self.raw_bytes().len()
        ))
    }

    /// Every attachment, decoded.
    #[getter]
    fn attachments(&self, py: Python<'_>) -> Vec<PyEntryAttachment> {
        self.inner.with_dependent(|_, message| {
            message
                .attachments()
                .map(|attachment| PyEntryAttachment {
                    filename: attachment.filename.map(str::to_owned),
                    content_id: None,
                    content_type: attachment.content_type(),
                    data: PartData::Decoded(PyBytes::new(py, &attachment.data).unbind()),
                    is_inline: false,
                })
                .collect()
        })
    }

    /// Every address in ``Cc:``.
    #[getter]
    fn cc(&self) -> Vec<Address> {
        self.inner
            .with_dependent(|_, message| message.cc().map(Address::from).collect())
    }

    /// ``Date:`` as an aware datetime in the header's own UTC offset, or ``None`` when the
    /// header is absent, unreadable, or a moment outside the years 1 to 9999 in UTC or in that
    /// offset.
    #[getter]
    fn date<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDateTime>>> {
        self.inner
            .with_dependent(|_, message| message.date())
            .map_or(Ok(None), |timestamp| aware_datetime(py, timestamp))
    }

    /// Every address in ``From:``.
    #[getter]
    fn from_(&self) -> Vec<Address> {
        self.inner
            .with_dependent(|_, message| message.from().map(Address::from).collect())
    }

    /// First value of the header called ``name`` (any case), unfolded; encoded words are
    /// left as written.
    fn get(&self, name: &str) -> Option<Cow<'_, str>> {
        self.inner.with_dependent(|_, message| message.header(name))
    }

    /// Every value of the header called ``name`` (any case) in file order, unfolded.
    fn get_all(&self, name: &str) -> Vec<Cow<'_, str>> {
        self.inner
            .with_dependent(|_, message| message.header_values(name).collect())
    }

    /// HTML bodies; a text-only message yields its text converted to HTML.
    #[getter]
    fn html(&self) -> Vec<Cow<'_, str>> {
        self.inner
            .with_dependent(|_, message| message.html_bodies().collect())
    }

    /// ``Message-ID:`` without angle brackets.
    #[getter]
    fn message_id(&self) -> Option<&str> {
        self.inner.with_dependent(|_, message| message.message_id())
    }

    /// Raw bytes exactly as stored, including the mbox ``From `` separator line.
    #[getter]
    fn raw<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, self.raw_bytes())
    }

    /// Decoded ``Subject:``.
    #[getter]
    fn subject(&self) -> Option<&str> {
        self.inner.with_dependent(|_, message| message.subject())
    }

    /// Plain-text bodies; an HTML-only message yields its HTML converted to text.
    #[getter]
    fn text(&self) -> Vec<Cow<'_, str>> {
        self.inner
            .with_dependent(|_, message| message.text_bodies().collect())
    }

    /// Every address in ``To:``.
    #[getter]
    fn to(&self) -> Vec<Address> {
        self.inner
            .with_dependent(|_, message| message.to().map(Address::from).collect())
    }

    /// The same message parsed by the standard library, for code that needs ``EmailMessage``.
    fn to_email_message<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        email_message(py, self.raw(py))
    }
}
