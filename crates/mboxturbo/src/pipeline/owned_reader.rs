#[expect(
    clippy::disallowed_types,
    reason = "detached execution: worker jobs and the Arrow C stream outlive the caller"
)]
use std::sync::Arc;

use arrow_array::{RecordBatch, RecordBatchReader};
use arrow_schema::{ArrowError, SchemaRef};

use super::Pipeline;
use super::stream::OrderedJobQueue;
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
    stream: OrderedJobQueue<Result<RecordBatch, MboxTurboError>>,
}

impl OwnedRecordBatchReader {
    #[expect(
        clippy::disallowed_types,
        reason = "detached execution: worker jobs and the Arrow C stream outlive the caller"
    )]
    fn fill(&mut self) {
        let in_flight = rayon::current_num_threads().saturating_mul(2);
        while self.stream.in_flight() < in_flight {
            let runs = self.plan.take(self.pipeline.batch_size);
            if runs.is_empty() {
                break;
            }
            for ahead in self.plan.peek(self.pipeline.batch_size) {
                self.mailbox.prefetch(ahead);
            }
            let pipeline = Arc::clone(&self.pipeline);
            let mailbox = Arc::clone(&self.mailbox);
            self.stream
                .submit(move || pipeline.run_job(&mailbox, &runs));
        }
    }

    /// Streams batches over the messages `selection` names, in the order it gives them,
    /// extracting several batches in parallel at a time. [`Selection::All`] covers the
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
        pipeline: Arc<Pipeline>,
        mailbox: Arc<Mailbox>,
        selection: Selection,
    ) -> Result<Self, MboxTurboError> {
        Ok(Self {
            plan: selection.plan(mailbox.len())?,
            mailbox,
            pipeline,
            stream: OrderedJobQueue::new(),
        })
    }

    pub(crate) fn next_batch(&mut self) -> Option<Result<RecordBatch, MboxTurboError>> {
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
