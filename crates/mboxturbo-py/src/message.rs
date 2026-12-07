#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal accessor \
              cannot join it"
)]
#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope; no \
              signature in this module has that many"
)]

mod cell {
    #![expect(
        clippy::mem_forget,
        reason = "self_cell's expansion forgets its guard on purpose once ownership has moved"
    )]

    use mboxturbo::MboxMessage;
    use self_cell::self_cell;

    use crate::mailbox::Shared;

    self_cell!(
        pub(super) struct Held {
            owner: Shared,

            #[not_covariant]
            dependent: MboxMessage,
        }

        impl {Debug}
    );
}

use std::borrow::Cow;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use cell::Held;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDateTime, PyDelta, PyDict, PyString, PyTzInfo};

use crate::mailbox::Shared;

/// One message from a mailbox. Fields parse in Rust on first access and are not copied out
/// of the mapping until read.
#[pyclass(frozen, module = "mboxturbo", name = "MboxMessage")]
#[derive(Debug)]
pub(crate) struct PyMboxMessage {
    inner: Held,
}

/// A mailbox address from a header; either part may be missing.
#[pyclass(frozen, get_all, eq, module = "mboxturbo")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Address {
    email: Option<String>,
    name: Option<String>,
}

/// A decoded attachment.
#[pyclass(frozen, get_all, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct Attachment {
    content_type: Option<String>,
    data: Py<PyBytes>,
    filename: Option<String>,
}

#[pymethods]
impl Address {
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
impl Attachment {
    /// ``Attachment(filename=..., content_type=..., size=N)`` with ``size`` in bytes.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "Attachment(filename={}, content_type={}, size={})",
            python_repr(py, self.filename.as_deref())?,
            python_repr(py, self.content_type.as_deref())?,
            self.data.bind(py).as_bytes().len()
        ))
    }
}

impl PyMboxMessage {
    pub(crate) fn at(mailbox: Shared, position: usize) -> Option<Self> {
        let Ok(inner) = Held::try_new(mailbox, |opened| opened.message(position).ok_or(())) else {
            return None;
        };
        Some(Self { inner })
    }

    pub(crate) fn parsed_at(mailbox: Shared, position: usize) -> Option<Self> {
        let message = Self::at(mailbox, position)?;
        // a message with no MIME part still belongs to the batch, as the core parse_batch keeps it
        let _has_parts = message.inner.with_dependent(|_, parsed| parsed.parse());
        Some(message)
    }

    pub(crate) fn raw_bytes(&self) -> &[u8] {
        self.inner.with_dependent(|_, message| message.raw())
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
    fn attachments(&self, py: Python<'_>) -> Vec<Attachment> {
        self.inner.with_dependent(|_, message| {
            message
                .attachments()
                .map(|attachment| Attachment {
                    filename: attachment.filename.map(str::to_owned),
                    content_type: attachment.content_type(),
                    data: PyBytes::new(py, &attachment.data).unbind(),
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

    /// ``Date:`` as an aware datetime in the header's own UTC offset.
    #[getter]
    fn date<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDateTime>>> {
        self.inner
            .with_dependent(|_, message| message.date())
            .map(|timestamp| aware_datetime(py, timestamp))
            .transpose()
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
        let policy = py
            .import(intern!(py, "email.policy"))?
            .getattr(intern!(py, "default"))?;
        let options = PyDict::new(py);
        options.set_item(intern!(py, "policy"), policy)?;
        py.import(intern!(py, "email"))?
            .getattr(intern!(py, "message_from_bytes"))?
            .call((self.raw(py),), Some(&options))
    }
}

impl From<mboxturbo::Address<'_>> for Address {
    fn from(address: mboxturbo::Address<'_>) -> Self {
        Self {
            name: address.name.map(str::to_owned),
            email: address.email.map(str::to_owned),
        }
    }
}

fn python_repr(py: Python<'_>, value: Option<&str>) -> PyResult<String> {
    value.map_or_else(
        || Ok("None".to_owned()),
        |text| Ok(PyString::new(py, text).repr()?.to_string()),
    )
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::disallowed_methods,
    reason = "unix seconds below 2^53 convert to f64 exactly, which covers every date until \
              the year 285 million; the core parser caps |offset_minutes| below 24 * 60, so \
              * 60 fits in i32"
)]
fn aware_datetime(
    py: Python<'_>,
    timestamp: mboxturbo::Timestamp,
) -> PyResult<Bound<'_, PyDateTime>> {
    let offset = PyDelta::new(py, 0, timestamp.offset_minutes.strict_mul(60), 0, true)?;
    let zone = PyTzInfo::fixed_offset(py, offset)?;
    PyDateTime::from_timestamp(py, timestamp.unix_seconds as f64, Some(&zone))
}
