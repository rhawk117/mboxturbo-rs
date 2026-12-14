#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyDateTime;

use crate::convert::{aware_datetime, python_repr};
use crate::entry::EntryData;

/// The decoded headers of one entry.
///
/// It shares the entry's data, so keeping a headers object keeps the whole entry, its raw bytes
/// included, in memory.
#[pyclass(frozen, module = "mboxturbo", name = "MessageHeaders")]
#[derive(Debug)]
pub(crate) struct PyMessageHeaders {
    entry: Arc<EntryData>,
}

impl PyMessageHeaders {
    fn headers(&self) -> &mboxturbo::MessageHeaders {
        self.entry.mail.headers()
    }

    pub(super) const fn new(entry: Arc<EntryData>) -> Self {
        Self { entry }
    }
}

#[pymethods]
impl PyMessageHeaders {
    /// ``MessageHeaders(subject=..., fields=N)`` with ``N`` the number of header lines.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "MessageHeaders(subject={}, fields={})",
            python_repr(py, self.headers().subject())?,
            self.headers().fields().count()
        ))
    }

    /// Every address in ``Cc:``.
    #[getter]
    fn cc(&self) -> Vec<Address> {
        self.headers().cc().map(Address::from).collect()
    }

    /// ``Date:`` as an aware datetime in the header's own UTC offset, or ``None`` when the
    /// header is absent, unreadable, or a moment outside the years 1 to 9999 in UTC or in
    /// that offset.
    #[getter]
    fn date<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyDateTime>>> {
        self.headers()
            .date()
            .map_or(Ok(None), |timestamp| aware_datetime(py, timestamp))
    }

    /// Every header line in file order, repeats included, as ``(name, value)`` with the name as
    /// written and the value unfolded.
    #[getter]
    fn fields(&self) -> Vec<(&str, &str)> {
        self.headers().fields().collect()
    }

    /// Every address in ``From:``.
    #[getter]
    fn from_(&self) -> Vec<Address> {
        self.headers().from().map(Address::from).collect()
    }

    /// First value of the header called ``name`` (any case), unfolded; encoded words are left
    /// as written.
    fn get(&self, name: &str) -> Option<&str> {
        self.headers().get(name)
    }

    /// Every value of the header called ``name`` (any case) in file order, unfolded.
    fn get_all<'src>(&'src self, name: &'src str) -> Vec<&'src str> {
        self.headers().get_all(name).collect()
    }

    /// ``Message-ID:`` without angle brackets.
    #[getter]
    fn message_id(&self) -> Option<&str> {
        self.headers().message_id()
    }

    /// Every address in ``Reply-To:``.
    #[getter]
    fn reply_to(&self) -> Vec<Address> {
        self.headers().reply_to().map(Address::from).collect()
    }

    /// Decoded ``Subject:``.
    #[getter]
    fn subject(&self) -> Option<&str> {
        self.headers().subject()
    }

    /// Every address in ``To:``.
    #[getter]
    fn to(&self) -> Vec<Address> {
        self.headers().to().map(Address::from).collect()
    }
}

/// A mailbox address from a header; either part may be missing.
#[pyclass(frozen, get_all, module = "mboxturbo")]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Address {
    email: Option<String>,
    name: Option<String>,
}

impl From<mboxturbo::Address<'_>> for Address {
    fn from(address: mboxturbo::Address<'_>) -> Self {
        Self {
            name: address.name.map(str::to_owned),
            email: address.email.map(str::to_owned),
        }
    }
}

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
