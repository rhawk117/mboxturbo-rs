#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use pyo3::prelude::*;
use pyo3::types::{PyGenericAlias, PyTuple, PyType};

use super::{
    ARC_SETS, ATTACHMENT_FORMS, AUTH_RESULTS, AttachmentSelector, BODY, BodySelector, COMPAUTH,
    DKIM, DKIM_SIGNATURES, DMARC, HTML, HeaderSelector, INLINE_FORMS, MICROSOFT_ANTISPAM,
    MessageSelector, OFFSET, POSITION, RAW, RECEIVED_HOPS, RECEIVED_SPF, Read, SIZE, SPF,
    SecuritySelector, Selector, TEXT, checked_header_name,
};

#[pymethods]
impl Selector {
    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, PyType>,
        item: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyGenericAlias>> {
        PyGenericAlias::new(cls.py(), cls.as_any(), item)
    }

    /// Whether ``other`` selects the same column; ``NotImplemented`` for anything
    /// but a selector.
    fn __eq__(&self, other: &Bound<'_, Self>) -> bool {
        self.column == other.get().column
    }

    /// A hash consistent with equality: selectors of one column hash equal.
    fn __hash__(&self) -> u64 {
        self.hash_value()
    }

    /// The code that makes the selector, such as ``Header('Date').date()``.
    fn __repr__(&self) -> String {
        self.code.clone()
    }

    /// The Arrow column name, such as ``'subject'`` or ``'header:X-Mailer:text'``.
    fn __str__(&self) -> String {
        self.column.name().into_owned()
    }
}

#[pymethods]
impl HeaderSelector {
    /// The addresses of the last value, empty when there are none.
    ///
    /// An entry with a name but no address, such as ``MAILER-DAEMON``, reads as
    /// ``None``, so the list keeps every entry of the header.
    fn addresses(&self, py: Python<'_>) -> PyResult<Selector> {
        Selector::of_header(py, &self.name, Read::Addresses)
    }

    /// Every raw value of the header, in message order.
    fn all(&self, py: Python<'_>) -> PyResult<Selector> {
        Selector::of_header(py, &self.name, Read::All)
    }

    /// The last value as a datetime in UTC, ``None`` when it is absent or unreadable.
    fn date(&self, py: Python<'_>) -> PyResult<Selector> {
        Selector::of_header(py, &self.name, Read::Date)
    }

    /// The last id without angle brackets; the last one when the header holds several.
    fn message_id(&self, py: Python<'_>) -> PyResult<Selector> {
        Selector::of_header(py, &self.name, Read::MessageId)
    }

    #[new]
    #[pyo3(signature = (name, /))]
    fn new(py: Python<'_>, name: &str) -> PyResult<PyClassInitializer<Self>> {
        checked_header_name(name)?;
        let selector = Selector::of_header(py, name, Read::Text)?;
        Ok(PyClassInitializer::from(selector).add_subclass(Self {
            name: name.to_owned(),
        }))
    }

    /// The UTC offset of the last value read as a date, in minutes.
    fn utc_offset(&self, py: Python<'_>) -> PyResult<Selector> {
        Selector::of_header(py, &self.name, Read::UtcOffset)
    }
}

#[pymethods]
impl BodySelector {
    /// The HTML bodies joined by newlines.
    ///
    /// An empty string when the message has no body, ``None`` only when it could not be
    /// parsed. A text-only message gives its text converted to HTML.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn html(&self) -> Selector {
        Selector::of_form(&HTML)
    }

    #[new]
    fn new() -> PyClassInitializer<Self> {
        PyClassInitializer::from(Selector::of_form(&BODY)).add_subclass(Self)
    }

    /// The plain-text bodies joined by newlines.
    ///
    /// An empty string when the message has no body, ``None`` only when it could not be
    /// parsed. An HTML-only message gives its HTML converted to text.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn text(&self) -> Selector {
        Selector::of_form(&TEXT)
    }
}

#[pymethods]
impl AttachmentSelector {
    /// The same selectors over the inline parts instead of the attachments; on inline parts it
    /// is the same selection.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn inline(&self, py: Python<'_>) -> PyResult<Py<Self>> {
        Py::new(py, Self::initializer(&INLINE_FORMS))
    }

    /// The file name of each part, ``None`` for an unnamed one.
    fn names(&self) -> Selector {
        Selector::of_form(&self.forms.names)
    }

    #[new]
    fn new() -> PyClassInitializer<Self> {
        Self::initializer(&ATTACHMENT_FORMS)
    }

    /// The lowercase hex SHA-256 of each decoded part.
    fn sha256(&self) -> Selector {
        Selector::of_form(&self.forms.sha256)
    }

    /// The decoded size of each part in bytes.
    fn sizes(&self) -> Selector {
        Selector::of_form(&self.forms.sizes)
    }

    /// The media type of each part.
    fn types(&self) -> Selector {
        Selector::of_form(&self.forms.types)
    }
}

#[pymethods]
impl MessageSelector {
    #[new]
    const fn new() -> Self {
        Self
    }

    /// The byte offset of the message in the mbox file.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn offset(&self) -> Selector {
        Selector::of_form(&OFFSET)
    }

    /// The message's position in the mailbox.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn position(&self) -> Selector {
        Selector::of_form(&POSITION)
    }

    /// The raw bytes of the message, including the mbox ``From`` separator line.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn raw(&self) -> Selector {
        Selector::of_form(&RAW)
    }

    /// The size of the message in bytes, including the mbox ``From`` separator line.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn size(&self) -> Selector {
        Selector::of_form(&SIZE)
    }
}

#[pymethods]
impl SecuritySelector {
    /// The ARC sets of the message, parsed.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn arc_sets(&self) -> Selector {
        Selector::of_form(&ARC_SETS)
    }

    /// Every ``Authentication-Results`` header, parsed.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn auth_results(&self) -> Selector {
        Selector::of_form(&AUTH_RESULTS)
    }

    /// The ``compauth`` verdict of the newest trusted ``Authentication-Results``.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn compauth(&self) -> Selector {
        Selector::of_form(&COMPAUTH)
    }

    /// The DKIM verdict of the newest trusted ``Authentication-Results``.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn dkim(&self) -> Selector {
        Selector::of_form(&DKIM)
    }

    /// Every ``DKIM-Signature`` header, parsed.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn dkim_signatures(&self) -> Selector {
        Selector::of_form(&DKIM_SIGNATURES)
    }

    /// The DMARC verdict of the newest trusted ``Authentication-Results``.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn dmarc(&self) -> Selector {
        Selector::of_form(&DMARC)
    }

    /// Every ``X-Microsoft-Antispam`` and ``X-Forefront-Antispam-Report`` header, parsed.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn microsoft_antispam(&self) -> Selector {
        Selector::of_form(&MICROSOFT_ANTISPAM)
    }

    #[new]
    const fn new() -> Self {
        Self
    }

    /// One struct per message, with the parsed ``hops`` of the ``Received`` headers and their
    /// ``issues``.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn received_hops(&self) -> Selector {
        Selector::of_form(&RECEIVED_HOPS)
    }

    /// Every ``Received-SPF`` header, parsed.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn received_spf(&self) -> Selector {
        Selector::of_form(&RECEIVED_SPF)
    }

    /// The SPF verdict of the newest trusted ``Authentication-Results``.
    #[expect(clippy::unused_self, reason = "a method of the class, as called")]
    fn spf(&self) -> Selector {
        Selector::of_form(&SPF)
    }

    /// The selectors for security triage: the default columns plus every structured and verdict
    /// column, for ``select(*Security.triage())``.
    #[staticmethod]
    fn triage(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        Selector::triage(py)
    }
}
