pub(crate) mod borrowed;

#[expect(
    clippy::disallowed_types,
    reason = "shared cancellation: every clone of the token sees the same flag, across threads"
)]
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use arrow_array::RecordBatch;
use arrow_schema::SchemaRef;

use crate::error::MboxTurboError;
use crate::sink::{DestinationKind, Staged};

/// A flag that asks a running export to stop, shared between clones and threads.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
    #[expect(
        clippy::disallowed_types,
        reason = "shared cancellation: every clone of the token sees the same flag, across threads"
    )]
    flag: Arc<AtomicBool>,
}

impl CancelToken {
    /// Asks every export holding a clone of this token to stop after its current batch.
    pub fn cancel(&self) {
        self.flag.store(true, Ordering::Release);
    }

    /// Whether [`CancelToken::cancel`] has been called on this token or any clone.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.flag.load(Ordering::Acquire)
    }

    /// A token that has not been cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// How far an export has got, reported after each written batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Progress {
    /// Bytes written so far.
    pub bytes: u64,
    /// Messages written so far.
    pub messages: u64,
    /// Messages the selection yields in total.
    pub total: u64,
}

/// A format that writes batches into a staged destination.
///
/// The [`Export`](crate::Export) driver does everything else: it validates the selection, refuses
/// an existing target, stages the output, streams batches, reports progress, honours
/// cancellation and commits. Implementations only encode.
///
/// The driver calls [`accepts_destination_kind`](Self::accepts_destination_kind) first, then
/// [`begin`](Self::begin) once, [`write_batch`](Self::write_batch) once per batch in selection
/// order, and [`finish`](Self::finish) once if every batch was written.
pub trait Exporter: Send {
    /// Whether this format can be written to a destination of `kind`. Checked before anything
    /// is staged or extracted.
    fn accepts_destination_kind(&self, kind: DestinationKind) -> bool;

    /// Prepares to receive batches of `schema`, for example by writing a header.
    ///
    /// # Errors
    ///
    /// Any [`MboxTurboError`]; the driver discards the staged output and returns it.
    fn begin(&mut self, schema: &SchemaRef, staged: &mut Staged) -> Result<(), MboxTurboError>;

    /// Completes the output after the last batch, for example by writing a footer, and
    /// returns the bytes it added to the output.
    ///
    /// # Errors
    ///
    /// Any [`MboxTurboError`]; the driver discards the staged output and returns it.
    fn finish(&mut self, staged: &mut Staged) -> Result<u64, MboxTurboError>;

    /// Writes one batch and returns the bytes it added to the output.
    ///
    /// # Errors
    ///
    /// Any [`MboxTurboError`]; the driver discards the staged output and returns it.
    fn write_batch(
        &mut self,
        batch: &RecordBatch,
        staged: &mut Staged,
    ) -> Result<u64, MboxTurboError>;
}
