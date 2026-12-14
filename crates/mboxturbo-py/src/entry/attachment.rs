#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal accessor \
              cannot join it"
)]

mod methods;

use std::borrow::Cow;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::entry::EntryData;
use crate::errors::MboxTurboError;

/// One attachment of an entry or a selected row.
#[pyclass(frozen, module = "mboxturbo", name = "EntryAttachment")]
#[derive(Debug)]
#[expect(
    clippy::field_scoped_visibility_modifiers,
    reason = "the row reader in export::values builds the attachment with every field named"
)]
pub(crate) struct PyEntryAttachment {
    #[pyo3(get)]
    pub(crate) content_id: Option<String>,
    #[pyo3(get)]
    pub(crate) content_type: Option<String>,
    pub(crate) data: PartData,
    #[pyo3(get)]
    pub(crate) filename: Option<String>,
    #[pyo3(get)]
    pub(crate) is_inline: bool,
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
pub(crate) enum PartData {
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

fn part_data(entry: &mboxturbo::MboxEntry, slot: PartSlot) -> Option<Cow<'_, [u8]>> {
    let part = match slot.list {
        PartList::Attachments => entry.attachments().nth(slot.index),
        PartList::Inline => entry.inline_parts().nth(slot.index),
    };
    part.map(|found| found.data())
}
