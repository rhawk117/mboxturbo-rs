//! Offset-indexed random access, parallel indexing and zero-copy parsing for large mbox files.
//!
//! [`Mailbox`] maps an mbox file read-only, finds every message boundary with a SIMD scan
//! split across threads, and hands out raw slices or lazily parsed [`MboxMessage`]s that borrow
//! straight from the mapping, so a message cannot outlive the [`Mailbox`] it came from. A
//! [`MessageIndex`] can be saved and reloaded; a [`Fingerprint`] ties it to the exact mailbox it
//! was built from.
//!
//! The mailbox file must not be modified or truncated while a [`Mailbox`] is alive: the bytes are
//! memory-mapped, not copied, and every [`MboxMessage`] borrows them from its mailbox.
#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]
#![expect(
    clippy::multiple_crate_versions,
    reason = "build-time only: arrow's ahash compiles zerocopy-derive on syn 2 while thiserror 2 \
              uses syn 3"
)]

mod arrow_handle;
mod columns;
mod error;
mod export;
pub mod filter;
mod index;
mod mailbox;
mod mapped_file;
pub mod message;
pub mod pipeline;
#[cfg(unix)]
mod sigbus;
pub mod sink;
mod structured;
mod width;

pub use columns::{Column, UnknownColumn};
pub use error::{Corruption, MailboxChange, MboxTurboError, PredicateFault};
pub use export::borrowed::Export;
pub use export::{CancelToken, Exporter, Progress};
pub use filter::{DateBounds, Filter, Narrowed, Narrowing, Predicate, Selection, VerdictMethod};
pub use index::{BlockSize, Fingerprint, IndexBytes, MessageIndex, MessageIndexView};
pub use mailbox::{
    BoundaryCheck, DateRange, IndexOrigin, IndexPolicy, IndexSource, LockState, Mailbox,
    MailboxBuilder, ParsedBatch,
};
pub use mboxturbo_headers::{TrustSet, civil_from_days, days_from_civil, rfc3339, rfc3339_micros};
pub use message::{Address, Attachment, MboxMessage, Timestamp};
pub use pipeline::{Compression, Extraction, OwnedRecordBatchReader, Pipeline};
pub use sink::{
    CsvExporter, Destination, DestinationKind, DestinationSink, EmlExporter, ExportSummary,
    FormulaEscaping, IpcExporter, JsonlExporter, MboxExporter, Overwrite, ParquetExporter, Staged,
};

#[cfg(test)]
mod test_open {
    use std::fs::File;
    use std::path::Path;

    use crate::error::MboxTurboError;
    use crate::mailbox::{Mailbox, MailboxBuilder};
    use crate::mapped_file::MappedFile;

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
    )]
    pub(crate) fn open(path: impl AsRef<Path>) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
        unsafe { Mailbox::open(path) }
    }

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary files and never writes them while the mailbox lives"
    )]
    pub(crate) fn open_cached(
        path: impl AsRef<Path>,
        index_path: impl AsRef<Path>,
    ) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary files are not written or truncated while the mailbox lives.
        unsafe { Mailbox::open_cached(path, index_path) }
    }

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
    )]
    pub(crate) fn open_with(
        builder: &MailboxBuilder,
        path: impl AsRef<Path>,
    ) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
        unsafe { builder.open(path) }
    }

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary file and never writes it while the map lives"
    )]
    pub(crate) fn map(file: &File) -> MappedFile {
        // SAFETY: the test's temporary file is not written or truncated while the map lives.
        unsafe { MappedFile::open(file) }.expect("the fixture maps")
    }
}
