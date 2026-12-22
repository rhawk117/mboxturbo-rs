#[expect(
    clippy::disallowed_types,
    reason = "detached execution: worker jobs and the Arrow C stream outlive the caller"
)]
use std::sync::Arc;

use arrow_array::{RecordBatch, RecordBatchReader};
use arrow_schema::{ArrowError, SchemaRef};

use super::Pipeline;
use super::stream::{BatchExtractionQueue, in_flight_window};
use crate::error::MboxTurboError;
use crate::mailbox::Mailbox;
use crate::mailbox::selection::{Plan, Selection};

/// Batches over a selection of a mailbox, extracted on all rayon threads and handed over in
/// selection order as soon as each is ready.
///
/// The reader owns its mailbox and pipeline, so it can outlive the caller that built it. That
/// is what the Arrow C stream needs, because the consumer drives it from outside Rust. A caller
/// that only exports should use the borrowed [`Export`](crate::Export) instead.
#[derive(Debug)]
pub struct OwnedRecordBatchReader {
    #[expect(
        clippy::disallowed_types,
        reason = "detached execution: worker jobs and the Arrow C stream outlive the caller"
    )]
    mailbox: Arc<Mailbox>,
    #[expect(
        clippy::disallowed_types,
        reason = "detached execution: worker jobs and the Arrow C stream outlive the caller"
    )]
    pipeline: Arc<Pipeline>,
    plan: Plan,
    stream: BatchExtractionQueue<Result<RecordBatch, MboxTurboError>>,
}

impl OwnedRecordBatchReader {
    #[expect(
        clippy::disallowed_types,
        reason = "detached execution: worker jobs and the Arrow C stream outlive the caller"
    )]
    fn fill(&mut self) {
        let in_flight = in_flight_window();
        while self.stream.in_flight() < in_flight {
            let runs = self
                .plan
                .take_prefetching(self.pipeline.batch_size, &self.mailbox);
            if runs.is_empty() {
                break;
            }
            let pipeline = Arc::clone(&self.pipeline);
            let mailbox = Arc::clone(&self.mailbox);
            self.stream
                .submit(move || pipeline.run_job(&mailbox, &runs));
        }
    }

    /// Streams batches over the messages `selection` names,
    /// extracting several batches in parallel at a time. Ranges keep their order; positions are
    /// yielded once each, in ascending mailbox order. [`Selection::All`] covers the
    /// whole mailbox.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::PositionOutOfRange`] naming the first position at or past the end of
    /// `mailbox`; no message is read in that case.
    #[expect(
        clippy::disallowed_types,
        reason = "detached execution: worker jobs and the Arrow C stream outlive the caller"
    )]
    pub fn new(
        mailbox: Arc<Mailbox>,
        pipeline: Arc<Pipeline>,
        selection: Selection,
    ) -> Result<Self, MboxTurboError> {
        Ok(Self {
            plan: selection.plan(mailbox.len())?,
            mailbox,
            pipeline,
            stream: BatchExtractionQueue::new(),
        })
    }

    /// The next batch in selection order, or `None` once every batch has been handed over. It
    /// blocks until that batch is extracted and leaves later ones extracting in the background.
    ///
    /// An error covers only the messages of its own batch: a further call returns the batch
    /// after it, so a caller that wants the selection or nothing stops at the first error.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::MailboxChanged`] when the mailbox file changed since it was opened, and
    /// [`MboxTurboError::Arrow`] when the columns cannot be assembled into a batch.
    ///
    /// # Panics
    ///
    /// Raises a panic of the job that extracted the batch again, on the calling thread.
    pub fn next_batch(&mut self) -> Option<Result<RecordBatch, MboxTurboError>> {
        self.fill();
        let batch = self.stream.next();
        self.fill();
        batch
    }

    /// The number of messages the selection yields in total, whatever has been read so far.
    #[must_use]
    pub const fn total(&self) -> usize {
        self.plan.total()
    }
}

impl Iterator for OwnedRecordBatchReader {
    type Item = Result<RecordBatch, ArrowError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_batch()
            .map(|batch| batch.map_err(|error| ArrowError::ExternalError(Box::new(error))))
    }
}

impl RecordBatchReader for OwnedRecordBatchReader {
    fn schema(&self) -> SchemaRef {
        self.pipeline.schema()
    }
}
