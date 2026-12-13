//! Python bindings for `mboxturbo`: converts types, maps errors, and releases the interpreter
//! while Rust indexes, loads or parses.
#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]

mod columns;
mod entries;
mod entry;
mod errors;
mod export;
mod mailbox;
mod message;
mod policy;
mod selectors;

use pyo3::prelude::*;

/// Offset-indexed random access, parallel indexing and Rust-parsed messages for mbox files.
#[pymodule]
mod _core {
    use pyo3::prelude::*;
    use pyo3::types::PySequence;

    #[pymodule_export]
    use super::columns::CatalogueColumn;
    #[pymodule_export]
    use super::entries::MboxEntries;
    #[pymodule_export]
    use super::entry::{PyMboxEntry, PyMessageBody, PyMessageHeaders};
    #[pymodule_export]
    use super::errors::{
        Cancelled, CorruptIndexError, MailboxChangedError, MailboxLockWarning, MailboxLockedError,
        MboxTurboError, StaleIndexError,
    };
    #[pymodule_export]
    use super::export::{CancelToken, MboxSelection, ParquetExporter};
    #[pymodule_export]
    use super::mailbox::{Mailbox, disable_memory_leak_warnings, index_mbox_file};
    #[pymodule_export]
    use super::message::{Address, PyEntryAttachment, PyMboxMessage};
    #[pymodule_export]
    use super::policy::{DatetimeRange, MailboxExporterOptions, Positions, TrustedRelays};
    #[pymodule_export]
    use super::selectors::{
        AttachmentSelector, BodySelector, HeaderSelector, MessageSelector, SecuritySelector,
        Selector,
    };

    /// Registers ``Mailbox`` as a virtual subclass of ``collections.abc.Sequence``, so
    /// ``isinstance(mailbox, Sequence)`` holds as soon as ``mboxturbo._core`` is imported.
    /// Raises whatever importing ``collections.abc`` or calling ``register`` raises.
    #[pymodule_init]
    fn init(module: &Bound<'_, PyModule>) -> PyResult<()> {
        PySequence::register::<Mailbox>(module.py())
    }
}
