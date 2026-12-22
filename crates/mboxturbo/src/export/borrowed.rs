use std::fmt;
use std::time::Instant;

use arrow_array::RecordBatch;

use super::{CancelToken, Exporter, Progress};
use crate::error::MboxTurboError;
use crate::mailbox::{Mailbox, Selection};
use crate::pipeline::{Extraction, Pipeline};
use crate::sink::{Destination, ExportSummary, Overwrite, Staged};
use crate::width::widen;

type ProgressHook<'run> = Box<dyn FnMut(Progress) + Send + 'run>;

/// An export of a selection of a mailbox to a destination, borrowing the pipeline and the
/// mailbox for the duration of [`Export::commit`].
///
/// The defaults are every message and [`Overwrite::Refuse`].
pub struct Export<'run> {
    cancel: Option<&'run CancelToken>,
    destination: Destination,
    mailbox: &'run Mailbox,
    overwrite: Overwrite,
    pipeline: &'run Pipeline,
    progress: Option<ProgressHook<'run>>,
    selection: Selection,
}

impl fmt::Debug for Export<'_> {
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

impl<'run> Export<'run> {
    /// Stops the export once `token` is cancelled, after the batches already running finish.
    #[must_use]
    pub const fn cancel_token(mut self, token: &'run CancelToken) -> Self {
        self.cancel = Some(token);
        self
    }

    /// Runs the export through `exporter`.
    ///
    /// The selection is validated and the destination kind checked before anything is staged.
    /// On cancellation or any error the staged output is removed and nothing is left at the
    /// target or beside it. Batches that were queued but not started when the export stopped
    /// are skipped, so a stop costs at most one running batch per pool thread.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::PositionOutOfRange`] for a bad selection,
    /// [`MboxTurboError::UnsupportedDestination`] when `exporter` does not accept the
    /// destination kind, [`MboxTurboError::TargetExists`] when the target exists and the
    /// policy is [`Overwrite::Refuse`], [`MboxTurboError::Cancelled`] when the token is
    /// cancelled, and whatever staging, extraction or the exporter fails with.
    pub fn commit(self, exporter: &mut dyn Exporter) -> Result<ExportSummary, MboxTurboError> {
        let started = Instant::now();
        let plan = self.selection.plan(self.mailbox.len())?;
        let kind = self.destination.kind();
        if !exporter.accepts_destination_kind(kind) {
            return Err(MboxTurboError::UnsupportedDestination {
                kind,
                target: self.destination.path(),
            });
        }
        let schema = self.pipeline.schema();
        let mut pending = PendingExport {
            bytes: 0,
            cancel: self.cancel,
            done: 0,
            exporter,
            progress: self.progress,
            staged: self.destination.stage(self.overwrite)?,
            total: widen(plan.total()),
        };
        pending.exporter.begin(&schema, &mut pending.staged)?;
        pending.fail_if_cancelled()?;
        let mut extraction = Extraction::new(self.mailbox, self.pipeline).planned(plan);
        if let Some(token) = self.cancel {
            extraction = extraction.cancel_token(token);
        }
        pending.extract(extraction)?;
        pending.commit_staged_output(started)
    }

    /// An export of every message of `mailbox` through `pipeline` to `destination`.
    #[must_use]
    pub fn new(mailbox: &'run Mailbox, pipeline: &'run Pipeline, destination: Destination) -> Self {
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
        Hook: FnMut(Progress) + Send + 'run,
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

    /// Exports only the messages `selection` names.
    /// Ranges keep their order; positions are yielded once each, in ascending mailbox order.
    #[must_use]
    pub fn selection(mut self, selection: Selection) -> Self {
        self.selection = selection;
        self
    }
}

struct PendingExport<'run> {
    bytes: u64,
    cancel: Option<&'run CancelToken>,
    done: u64,
    exporter: &'run mut dyn Exporter,
    progress: Option<ProgressHook<'run>>,
    staged: Staged,
    total: u64,
}

impl PendingExport<'_> {
    fn cancelled(&self) -> MboxTurboError {
        MboxTurboError::Cancelled {
            target: self.staged.target().map(ToOwned::to_owned),
            written: self.done,
        }
    }

    fn commit_staged_output(mut self, started: Instant) -> Result<ExportSummary, MboxTurboError> {
        self.fail_if_cancelled()?;
        let trailing = self.exporter.finish(&mut self.staged)?;
        self.bytes = self.bytes.saturating_add(trailing);
        let path = self.staged.commit()?;
        Ok(ExportSummary {
            bytes: self.bytes,
            elapsed: started.elapsed(),
            messages: self.done,
            path,
        })
    }

    fn extract(&mut self, extraction: Extraction<'_>) -> Result<(), MboxTurboError> {
        match extraction.execute(|batch| self.write_next_batch(&batch)) {
            Err(MboxTurboError::Cancelled { .. }) => Err(self.cancelled()),
            other => other,
        }
    }

    fn fail_if_cancelled(&self) -> Result<(), MboxTurboError> {
        if self.cancel.is_some_and(CancelToken::is_cancelled) {
            return Err(self.cancelled());
        }
        Ok(())
    }

    fn write_next_batch(&mut self, batch: &RecordBatch) -> Result<(), MboxTurboError> {
        self.fail_if_cancelled()?;
        let written = self.exporter.write_batch(batch, &mut self.staged)?;
        self.bytes = self.bytes.saturating_add(written);
        self.done = self.done.saturating_add(widen(batch.num_rows()));
        if let Some(hook) = &mut self.progress {
            hook(Progress {
                bytes: self.bytes,
                messages: self.done,
                total: self.total,
            });
        }
        Ok(())
    }
}
