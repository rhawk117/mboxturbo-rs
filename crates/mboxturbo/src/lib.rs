//! Offset-indexed random access, parallel indexing and zero-copy parsing for large mbox files.
//!
//! [`Mailbox`] maps an mbox file read-only, finds every message boundary with a SIMD scan
//! split across threads, and hands out raw slices or lazily parsed [`MboxMessage`]s that borrow
//! straight from the mapping, so a message cannot outlive the [`Mailbox`] it came from. A
//! message index can be saved and reloaded; a [`Fingerprint`] ties it to the exact mailbox it
//! was built from.
//!
//! The mailbox file must not be modified or truncated while a [`Mailbox`] is alive: the bytes are
//! memory-mapped, not copied, and every [`MboxMessage`] borrows them from its mailbox.
//! [`MboxMessage::to_entry`] gives an [`MboxEntry`] that owns its bytes and outlives the mailbox;
//! an entry made before a change is not affected by it, but making one reads the mapping.
//!
//! # Walking the parts of a message
//!
//! [`MboxMessage::mime_parts`] gives every MIME part of a message in document order, the parts of
//! embedded messages included. Each part knows its IMAP section number, its media type and where
//! its body is stored in the mbox file. The walk triggers the full MIME parse of the message,
//! while [`MboxMessage::header_block`] and [`MboxMessage::from_line`] read only the header block
//! and the separator line.
//!
//! ```
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let directory = tempfile::tempdir()?;
//! let path = directory.path().join("parts.mbox");
//! std::fs::write(
//!     &path,
//!     "From a@example.com Mon Jan  1 00:00:00 2024\n\
//!      Content-Type: multipart/mixed; boundary=\"B\"\n\
//!      \n\
//!      --B\n\
//!      Content-Type: text/plain\n\
//!      \n\
//!      hello\n\
//!      --B\n\
//!      Content-Type: image/png\n\
//!      \n\
//!      PNG\n\
//!      --B--\n",
//! )?;
//! // SAFETY: nothing writes the temporary file while the mailbox lives.
//! let mailbox = unsafe { mboxturbo::Mailbox::open(&path)? };
//! let message = mailbox.message(0).ok_or("the mailbox holds one message")?;
//! let mut lines = Vec::new();
//! for part in message.mime_parts() {
//!     let section = part
//!         .section()
//!         .map_or_else(|| "-".to_owned(), |section| section.to_string());
//!     let media = format!(
//!         "{}/{}",
//!         part.media_type().unwrap_or("text"),
//!         part.media_subtype().unwrap_or("plain")
//!     );
//!     let range = part.body_span().map(|span| span.range());
//!     lines.push(format!("{section} {media} {range:?}"));
//! }
//! for line in &lines {
//!     println!("{line}");
//! }
//! assert_eq!(
//!     lines,
//!     [
//!         "- multipart/mixed Some(89..164)",
//!         "1 text/plain Some(119..124)",
//!         "2 image/png Some(154..157)",
//!     ]
//! );
//! # Ok(())
//! # }
//! ```
//!
//! # File stability
//!
//! What mboxturbo does when the mbox or its index changes while it reads them:
//!
//! - **Locks refuse cooperating writers at open.** On Linux, Android, illumos and Apple targets,
//!   opening takes a shared open-file-description lock and a shared `flock` lock; on other Unix
//!   targets, such as FreeBSD, it takes the `flock` lock alone and reports
//!   [`LockState::Unsupported`]; on Windows the file is opened with the read-only share mode; on a
//!   target that is neither Unix nor Windows it is opened plainly and the state is
//!   [`LockState::Unsupported`]. A writer that already holds the file exclusively makes the open
//!   fail at once with [`MboxTurboError::MailboxLocked`]. The locks are held until the last owner
//!   of the mapping drops, and they bind only writers that ask for them.
//! - **Changes are detected, not prevented.** [`Mailbox::verify_unchanged`] and the checks before
//!   and after each batch in export and the Arrow stream return [`MboxTurboError::MailboxChanged`]
//!   when the length, modification time, change time, permissions or the file behind the path
//!   differ from what was opened. Unix compares all of these; Windows compares the length and the
//!   modification time.
//! - **A truncation or read error can still crash the process.** When a read reaches truncated or
//!   unreadable bytes before a check does, the process prints `mboxturbo: <path> was truncated or
//!   could not be read while it was being read; the process cannot continue` and dies by SIGBUS. On
//!   Unix a process-wide SIGBUS handler, installed at the first open, prints that line and forwards
//!   every other SIGBUS to the handler that was installed before it. On Unix other than Linux,
//!   Android and Apple the line names "the file mapped from descriptor N" instead of a path.
//! - **The index.** This crate replaces an index file only by renaming a new file over it, which is
//!   safe for a mailbox that has the old one mapped. Modifying either file in place is not safe,
//!   whichever one it is.
//! - **Borrows are the caller's contract.** The `&[u8]` slices and [`MboxMessage`] views a mailbox
//!   hands out are never checked; keeping the files unchanged while they live is the caller's
//!   promise to keep.
//!
//! If live mailboxes become a target, the upgrade path is to map a reflink or copy-on-write
//! clone of the file instead of the file itself.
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
mod index;
mod mailbox;
mod mapped_file;
pub mod message;
pub mod narrowing;
pub mod pipeline;
#[cfg(unix)]
mod sigbus;
pub mod sink;
mod structured;
mod width;

pub use columns::{Column, HeaderReading, UnknownColumn};
pub use error::{Corruption, MailboxChange, MboxTurboError};
pub use export::borrowed::Export;
pub use export::{CancelToken, Exporter, Progress};
pub use index::{BlockSize, Fingerprint, IndexBytes, MessageIndexView};
pub use mailbox::{
    BoundaryCheck, CrashMessage, DateRange, IndexOrigin, IndexPolicy, IndexSource, LockState,
    Mailbox, MailboxBuilder,
};
pub use mboxturbo_headers::{TrustSet, civil_from_days, days_from_civil, rfc3339, rfc3339_micros};
pub use message::{
    Address, Attachment, ContentDisposition, EmbeddedMessage, EntryAttachment, FileSpan, FromLine,
    HeaderBlock, HeaderField, MboxEntry, MboxMessage, MessageBody, MessageHeaders, MimePart,
    MimePartKind, MimeSection, MimeSectionError, Timestamp,
};
pub use narrowing::{DateBounds, Narrowed, Narrowing, Selection};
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
