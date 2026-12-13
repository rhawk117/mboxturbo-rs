#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal constructor \
              cannot join it"
)]

mod methods;

use pyo3::prelude::*;

use crate::entry::{AttachmentLoad, ReadEntry};
use crate::mailbox::{Cursor, Shared, lookup_failed};

/// Every message of a mailbox as an ``MboxEntry``, in mailbox order. Each entry holds a full copy
/// of its mail, so a list of entries holds full copies. Looping over it starts afresh each time,
/// and it keeps working after the mailbox is closed.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct MboxEntries {
    load: AttachmentLoad,
    mailbox: Shared,
}

impl MboxEntries {
    pub(crate) const fn new(mailbox: Shared) -> Self {
        Self {
            load: AttachmentLoad::Lazy,
            mailbox,
        }
    }
}

/// Iterates entries in file order; safe to share between threads, each ``next`` claiming a
/// distinct message.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct EntryIterator {
    cursor: Cursor,
    load: AttachmentLoad,
    mailbox: Shared,
}

/// Iterates lists of entries; safe to share between threads, each ``next`` claiming a distinct
/// batch.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct EntryBatchIterator {
    cursor: Cursor,
    load: AttachmentLoad,
    mailbox: Shared,
    size: usize,
}
