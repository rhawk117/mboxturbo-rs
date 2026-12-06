pub(crate) mod borrowed;

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use arrow_array::RecordBatch;
use arrow_schema::SchemaRef;

use crate::error::MboxTurboError;
use crate::mailbox::{Mailbox, Selection};
use crate::pipeline::{OwnedRecordBatchReader, Pipeline};
use crate::sink::{Destination, DestinationKind, ExportSummary, Overwrite, Staged};
use crate::width::widen;

/// A flag that asks a running export to stop, shared between clones and threads.
#[derive(Debug, Clone, Default)]
pub struct CancelToken {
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
/// The [`Export`] driver does everything else: it validates the selection, refuses an
/// existing target, stages the output, streams batches, reports progress, honours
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

type ProgressHook = Box<dyn FnMut(Progress) + Send>;

/// An export of a selection of a mailbox to a destination, run with [`Export::commit`].
///
/// The defaults are every message and [`Overwrite::Refuse`].
pub struct Export {
    cancel: Option<CancelToken>,
    destination: Destination,
    mailbox: Arc<Mailbox>,
    overwrite: Overwrite,
    pipeline: Arc<Pipeline>,
    progress: Option<ProgressHook>,
    selection: Selection,
}

impl fmt::Debug for Export {
    #[expect(
        clippy::renamed_function_params,
        reason = "the trait calls it `f`, a one-letter name the min_ident_chars lint bans"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Export")
            .field("destination", &self.destination)
            .field("overwrite", &self.overwrite)
            .field("selection", &self.selection)
            .finish_non_exhaustive()
    }
}

impl Export {
    /// Stops the export, within one batch, once `token` is cancelled.
    #[must_use]
    pub fn cancel_token(mut self, token: CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Runs the export through `exporter`.
    ///
    /// The selection is validated and the destination kind checked before anything is staged.
    /// On cancellation or any error the staged output is removed and nothing is left at the
    /// target or beside it.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::PositionOutOfRange`] for a bad selection,
    /// [`MboxTurboError::UnsupportedDestination`] when `exporter` does not accept the
    /// destination kind, [`MboxTurboError::TargetExists`] when the target exists and the
    /// policy is [`Overwrite::Refuse`], [`MboxTurboError::Cancelled`] when the token is
    /// cancelled, and whatever staging, extraction or the exporter fails with.
    pub fn commit(self, exporter: Box<dyn Exporter>) -> Result<ExportSummary, MboxTurboError> {
        let started = Instant::now();
        let reader = open_reader(&self.pipeline, &self.mailbox, self.selection)?;
        let kind = self.destination.kind();
        if !exporter.accepts_destination_kind(kind) {
            return Err(MboxTurboError::UnsupportedDestination {
                kind,
                target: self.destination.path(),
            });
        }
        let schema = self.pipeline.schema();
        let mut run = Run {
            bytes: 0,
            cancel: self.cancel,
            done: 0,
            exporter,
            progress: self.progress,
            reader,
            staged: self.destination.stage(self.overwrite)?,
        };
        run.exporter.begin(&schema, &mut run.staged)?;
        run.drain()?;
        let trailing = run.exporter.finish(&mut run.staged)?;
        run.bytes = run.bytes.saturating_add(trailing);
        let path = run.staged.commit()?;
        Ok(ExportSummary {
            bytes: run.bytes,
            elapsed: started.elapsed(),
            messages: run.done,
            path,
        })
    }

    /// An export of every message of `mailbox` through `pipeline` to `destination`.
    #[must_use]
    pub fn new(pipeline: Arc<Pipeline>, mailbox: Arc<Mailbox>, destination: Destination) -> Self {
        Self {
            cancel: None,
            destination,
            mailbox,
            overwrite: Overwrite::Refuse,
            pipeline,
            progress: None,
            selection: Selection::All,
        }
    }

    /// Calls `hook` after each written batch.
    #[must_use]
    pub fn on_progress<Hook>(mut self, hook: Hook) -> Self
    where
        Hook: FnMut(Progress) + Send + 'static,
    {
        self.progress = Some(Box::new(hook));
        self
    }

    /// What to do when the target already exists.
    #[must_use]
    pub const fn overwrite(mut self, overwrite: Overwrite) -> Self {
        self.overwrite = overwrite;
        self
    }

    /// Exports only the messages `selection` names, in its order.
    #[must_use]
    pub fn selection(mut self, selection: Selection) -> Self {
        self.selection = selection;
        self
    }
}

struct Run {
    bytes: u64,
    cancel: Option<CancelToken>,
    done: u64,
    exporter: Box<dyn Exporter>,
    progress: Option<ProgressHook>,
    reader: OwnedRecordBatchReader,
    staged: Staged,
}

impl Run {
    fn check_cancelled(&self) -> Result<(), MboxTurboError> {
        let cancelled = self.cancel.as_ref().is_some_and(CancelToken::is_cancelled);
        if cancelled {
            return Err(MboxTurboError::Cancelled {
                target: self.staged.target().map(ToOwned::to_owned),
                written: self.done,
            });
        }
        Ok(())
    }

    fn drain(&mut self) -> Result<(), MboxTurboError> {
        loop {
            self.check_cancelled()?;
            let Some(batch) = self.reader.next_batch() else {
                return Ok(());
            };
            self.write(&batch?)?;
        }
    }

    fn write(&mut self, batch: &RecordBatch) -> Result<(), MboxTurboError> {
        let written = self.exporter.write_batch(batch, &mut self.staged)?;
        self.bytes = self.bytes.saturating_add(written);
        self.done = self.done.saturating_add(widen(batch.num_rows()));
        if let Some(hook) = &mut self.progress {
            hook(Progress {
                bytes: self.bytes,
                messages: self.done,
                total: widen(self.reader.total()),
            });
        }
        Ok(())
    }
}

fn open_reader(
    pipeline: &Arc<Pipeline>,
    mailbox: &Arc<Mailbox>,
    selection: Selection,
) -> Result<OwnedRecordBatchReader, MboxTurboError> {
    OwnedRecordBatchReader::new(Arc::clone(pipeline), Arc::clone(mailbox), selection)
}
