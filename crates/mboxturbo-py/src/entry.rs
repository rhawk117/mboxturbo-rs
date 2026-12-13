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

pub(crate) use body::{BodySource, PyMessageBody};
pub(crate) use headers::PyMessageHeaders;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::mailbox::Shared;
use crate::message::{PartList, PartSlot, PyEntryAttachment, email_message, python_repr};

/// Whether an entries object decodes every attachment while it reads, or leaves each one to be
/// decoded when its data is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttachmentLoad {
    Eager,
    Lazy,
}

/// What the Python classes of one entry share: the mail and, for an eager entry, the decoded
/// bytes of its attachments and inline parts.
#[derive(Debug)]
pub(crate) struct EntryData {
    decoded: Option<DecodedParts>,
    mail: mboxturbo::MboxEntry,
}

impl EntryData {
    pub(crate) fn decoded_part(&self, list: PartList, index: usize) -> Option<&Py<PyBytes>> {
        let parts = self.decoded.as_ref()?;
        match list {
            PartList::Attachments => parts.attachments.get(index),
            PartList::Inline => parts.inline.get(index),
        }
    }

    pub(crate) const fn mail(&self) -> &mboxturbo::MboxEntry {
        &self.mail
    }
}

#[derive(Debug)]
struct DecodedParts {
    attachments: Vec<Py<PyBytes>>,
    inline: Vec<Py<PyBytes>>,
}

#[derive(Debug)]
struct AheadParts {
    attachments: Vec<Vec<u8>>,
    inline: Vec<Vec<u8>>,
}

impl AheadParts {
    fn decode(mail: &mboxturbo::MboxEntry) -> Self {
        let owned = |parts: &mut dyn Iterator<Item = mboxturbo::EntryAttachment<'_>>| {
            parts.map(|part| part.data().into_owned()).collect()
        };
        Self {
            attachments: owned(&mut mail.attachments()),
            inline: owned(&mut mail.inline_parts()),
        }
    }

    fn into_python(self, py: Python<'_>) -> DecodedParts {
        let wrap = |parts: Vec<Vec<u8>>| {
            parts
                .iter()
                .map(|data| PyBytes::new(py, data).unbind())
                .collect()
        };
        DecodedParts {
            attachments: wrap(self.attachments),
            inline: wrap(self.inline),
        }
    }
}

/// An entry read with the interpreter released; it becomes a Python object once the interpreter
/// is held again.
#[derive(Debug)]
pub(crate) struct ReadEntry {
    ahead: Option<AheadParts>,
    mail: mboxturbo::MboxEntry,
}

impl ReadEntry {
    pub(crate) fn at(mailbox: &Shared, position: usize, load: AttachmentLoad) -> Option<Self> {
        let mail = mailbox.message(position)?.to_entry();
        let ahead = match load {
            AttachmentLoad::Lazy => None,
            AttachmentLoad::Eager => Some(AheadParts::decode(&mail)),
        };
        Some(Self { ahead, mail })
    }

    pub(crate) fn into_python(self, py: Python<'_>) -> PyMboxEntry {
        PyMboxEntry {
            inner: Arc::new(EntryData {
                decoded: self.ahead.map(|ahead| ahead.into_python(py)),
                mail: self.mail,
            }),
        }
    }
}

/// One message of a mailbox, owned. It holds a full copy of its mail, so a list of entries holds
/// full copies, and it stays usable after the mailbox is closed.
#[pyclass(frozen, module = "mboxturbo", name = "MboxEntry")]
#[derive(Debug)]
pub(crate) struct PyMboxEntry {
    inner: Arc<EntryData>,
}

impl PyMboxEntry {
    fn parts<'part>(
        &self,
        list: PartList,
        parts: impl Iterator<Item = mboxturbo::EntryAttachment<'part>>,
    ) -> Vec<PyEntryAttachment> {
        parts
            .enumerate()
            .map(|(index, part)| {
                PyEntryAttachment::in_entry(&self.inner, PartSlot::new(index, list), &part)
            })
            .collect()
    }
}
