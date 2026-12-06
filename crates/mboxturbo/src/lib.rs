//! Offset-indexed random access, parallel indexing and zero-copy parsing for large mbox files.
//!
//! [`Mailbox`] maps an mbox file read-only, finds every message boundary with a SIMD scan
//! split across threads, and hands out raw slices or lazily parsed [`MboxMessage`]s that borrow
//! straight from the mapping. An [`Index`] can be saved and reloaded; a [`Fingerprint`] ties
//! it to the exact mailbox it was built from.
//!
//! The mailbox file must not be modified or truncated while a [`Mailbox`] or any [`MboxMessage`]
//! taken from it is alive: the bytes are memory-mapped, not copied.
#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]
#![expect(
    clippy::multiple_crate_versions,
    reason = "build-time only: arrow's ahash compiles zerocopy-derive on syn 2 while thiserror 2 \
              uses syn 3"
)]

mod columns;
mod error;
mod export;
pub mod filter;
mod hint;
mod index;
mod mailbox;
mod mapping;
pub mod message;
pub mod pipeline;
pub mod sink;
mod structured;
mod width;

pub use columns::{Column, UnknownColumn};
pub use error::{Corruption, MboxTurboError, PredicateFault};
/// An export that borrows its [`Pipeline`] and [`Mailbox`] and commits through `&mut dyn
/// Exporter`, writing the same rows in the same order as [`Export`].
pub use export::borrowed::Export as BorrowedExport;
pub use export::{CancelToken, Export, Exporter, Progress};
pub use filter::{DateBounds, Filter, Narrowed, Narrowing, Predicate, Selection, VerdictMethod};
pub use index::{BlockSize, Fingerprint, Index, IndexBytes};
pub use mailbox::{
    BoundaryCheck, DateRange, IndexOrigin, IndexPolicy, IndexSource, Mailbox, MailboxBuilder,
    ParsedBatch,
};
pub use mboxturbo_headers::{TrustSet, civil_from_days, days_from_civil, rfc3339, rfc3339_micros};
pub use message::{Address, Attachment, MboxMessage, Timestamp};
pub use pipeline::{Compression, OwnedRecordBatchReader, Pipeline};
pub use sink::{
    CsvExporter, Destination, DestinationKind, DestinationSink, EmlExporter, ExportSummary,
    FormulaEscaping, IpcExporter, JsonlExporter, MboxExporter, Overwrite, ParquetExporter, Staged,
};
