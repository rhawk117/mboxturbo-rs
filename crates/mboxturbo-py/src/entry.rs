#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal constructor \
              cannot join it"
)]

mod body;
mod headers;
mod methods;

use std::hash::{DefaultHasher, Hash as _, Hasher as _};
use std::sync::Arc;

pub(crate) use body::PyMessageBody;
pub(crate) use headers::PyMessageHeaders;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::mailbox::Shared;
use crate::message::{email_message, python_repr};

/// One message of a mailbox, owned. It holds a full copy of its mail, so a list of entries holds
/// full copies, and it stays usable after the mailbox is closed.
#[pyclass(frozen, module = "mboxturbo", name = "MboxEntry")]
#[derive(Debug)]
pub(crate) struct PyMboxEntry {
    inner: Arc<mboxturbo::MboxEntry>,
}

impl PyMboxEntry {
    pub(crate) fn at(mailbox: &Shared, position: usize) -> Option<Self> {
        let message = mailbox.message(position)?;
        Some(Self {
            inner: Arc::new(message.to_entry()),
        })
    }
}
