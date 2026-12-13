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
use std::sync::Arc;

use cell::Held;
use pyo3::intern;
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDateTime, PyDelta, PyDict, PyString, PyTzInfo};

use crate::entry::EntryData;
use crate::errors::MboxTurboError;
use crate::mailbox::Shared;

const FIRST_DATETIME_SECOND: i64 = -62_135_596_800;
const LAST_DATETIME_SECOND: i64 = 253_402_300_799;

/// One message from a mailbox. Fields parse in Rust on first access and are not copied out
/// of the mapping until read.
#[pyclass(frozen, module = "mboxturbo", name = "MboxMessage")]
#[derive(Debug)]
pub(crate) struct PyMboxMessage {
    inner: Held,
}

/// One attachment of a message or an entry.
#[pyclass(frozen, module = "mboxturbo", name = "EntryAttachment")]
#[derive(Debug)]
pub(crate) struct PyEntryAttachment {
    #[pyo3(get)]
    content_id: Option<String>,
    #[pyo3(get)]
    content_type: Option<String>,
    data: PartData,
    #[pyo3(get)]
    filename: Option<String>,
    #[pyo3(get)]
    is_inline: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum PartList {
    Attachments,
    Inline,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PartSlot {
    index: usize,
    list: PartList,
}

impl PartSlot {
    pub(crate) const fn new(index: usize, list: PartList) -> Self {
        Self { index, list }
    }
}

#[derive(Debug)]
enum PartData {
    Decoded(Py<PyBytes>),
    InEntry {
        entry: Arc<EntryData>,
        slot: PartSlot,
    },
}

impl PyEntryAttachment {
    fn bytes<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        match &self.data {
            PartData::Decoded(bytes) => Ok(bytes.bind(py).clone()),
            PartData::InEntry { entry, slot } => {
                if let Some(bytes) = entry.decoded_part(slot.list, slot.index) {
                    return Ok(bytes.bind(py).clone());
                }
                let decoded = py.detach(|| part_data(entry.mail(), *slot));
                decoded.map_or_else(
                    || {
                        Err(MboxTurboError::new_err(format!(
                            "the entry has no part {} in its {:?} list",
                            slot.index, slot.list
                        )))
                    },
                    |data| Ok(PyBytes::new(py, &data)),
                )
            },
        }
    }

    pub(crate) fn in_entry(
        entry: &Arc<EntryData>,
        slot: PartSlot,
        part: &mboxturbo::EntryAttachment<'_>,
    ) -> Self {
        Self {
            content_id: part.content_id().map(str::to_owned),
            content_type: part.content_type().map(str::to_owned),
            data: PartData::InEntry {
                entry: Arc::clone(entry),
                slot,
            },
            filename: part.filename().map(str::to_owned),
            is_inline: part.is_inline(),
        }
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

fn part_data(entry: &mboxturbo::MboxEntry, slot: PartSlot) -> Option<Cow<'_, [u8]>> {
    let part = match slot.list {
        PartList::Attachments => entry.attachments().nth(slot.index),
        PartList::Inline => entry.inline_parts().nth(slot.index),
    };
    part.map(|found| found.data())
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

fn offset_seconds_within_datetime(timestamp: mboxturbo::Timestamp) -> Option<i32> {
    let in_range = |seconds: i64| (FIRST_DATETIME_SECOND..=LAST_DATETIME_SECOND).contains(&seconds);
    let offset = timestamp.offset_minutes.checked_mul(60)?;
    let local = timestamp.unix_seconds.checked_add(i64::from(offset))?;
    (in_range(timestamp.unix_seconds) && in_range(local)).then_some(offset)
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "a timestamp that offset_seconds_within_datetime accepts is below 2^53, so it \
              converts to f64 exactly"
)]
pub(crate) fn aware_datetime(
    py: Python<'_>,
    timestamp: mboxturbo::Timestamp,
) -> PyResult<Option<Bound<'_, PyDateTime>>> {
    let Some(offset_seconds) = offset_seconds_within_datetime(timestamp) else {
        return Ok(None);
    };
    let offset = PyDelta::new(py, 0, offset_seconds, 0, true)?;
    let zone = PyTzInfo::fixed_offset(py, offset)?;
    PyDateTime::from_timestamp(py, timestamp.unix_seconds as f64, Some(&zone)).map(Some)
}
