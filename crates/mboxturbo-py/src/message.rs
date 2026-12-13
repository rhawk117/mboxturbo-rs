#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal accessor \
              cannot join it"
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

mod methods;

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

/// A decoded attachment.
#[pyclass(frozen, get_all, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct Attachment {
    content_type: Option<String>,
    data: Py<PyBytes>,
    filename: Option<String>,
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
        // Batches are built with the interpreter released, so the parse cost lands there.
        let _has_parts = message.inner.with_dependent(|_, parsed| parsed.parse());
        Some(message)
    }

    pub(crate) fn raw_bytes(&self) -> &[u8] {
        self.inner.with_dependent(|_, message| message.raw())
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

pub(crate) fn python_repr(py: Python<'_>, value: Option<&str>) -> PyResult<String> {
    value.map_or_else(
        || Ok("None".to_owned()),
        |text| Ok(PyString::new(py, text).repr()?.to_string()),
    )
}

pub(crate) fn email_message<'py>(
    py: Python<'py>,
    raw: Bound<'py, PyBytes>,
) -> PyResult<Bound<'py, PyAny>> {
    let policy = py
        .import(intern!(py, "email.policy"))?
        .getattr(intern!(py, "default"))?;
    let options = PyDict::new(py);
    options.set_item(intern!(py, "policy"), policy)?;
    py.import(intern!(py, "email"))?
        .getattr(intern!(py, "message_from_bytes"))?
        .call((raw,), Some(&options))
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    clippy::disallowed_methods,
    reason = "unix seconds below 2^53 convert to f64 exactly, which covers every date until \
              the year 285 million; the core parser caps |offset_minutes| below 24 * 60, so \
              * 60 fits in i32"
)]
pub(crate) fn aware_datetime(
    py: Python<'_>,
    timestamp: mboxturbo::Timestamp,
) -> PyResult<Bound<'_, PyDateTime>> {
    let offset = PyDelta::new(py, 0, timestamp.offset_minutes.strict_mul(60), 0, true)?;
    let zone = PyTzInfo::fixed_offset(py, offset)?;
    PyDateTime::from_timestamp(py, timestamp.unix_seconds as f64, Some(&zone))
}
