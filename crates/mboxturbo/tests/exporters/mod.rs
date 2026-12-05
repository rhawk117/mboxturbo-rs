//! Test exporters shared by the export integration tests.

#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]

use std::io;
use std::path::PathBuf;

use arrow_array::RecordBatch;
use arrow_schema::SchemaRef;
use mboxturbo::{DestinationKind, Exporter, MboxTurboError, Staged};

/// Delegates to another sink until `batches` have been written, then fails.
pub(crate) struct FailAfter {
    /// Batches still passed through before the sink fails.
    pub batches: usize,
    /// The sink every call is forwarded to.
    pub inner: Box<dyn Exporter>,
}

impl Exporter for FailAfter {
    fn accepts_destination_kind(&self, kind: DestinationKind) -> bool {
        self.inner.accepts_destination_kind(kind)
    }

    fn begin(&mut self, schema: &SchemaRef, staged: &mut Staged) -> Result<(), MboxTurboError> {
        self.inner.begin(schema, staged)
    }

    fn finish(&mut self, staged: &mut Staged) -> Result<u64, MboxTurboError> {
        self.inner.finish(staged)
    }

    fn write_batch(
        &mut self,
        batch: &RecordBatch,
        staged: &mut Staged,
    ) -> Result<u64, MboxTurboError> {
        if self.batches == 0 {
            return Err(MboxTurboError::Io {
                path: PathBuf::from("sink"),
                source: io::Error::other("injected sink failure"),
            });
        }
        self.batches = self.batches.saturating_sub(1);
        self.inner.write_batch(batch, staged)
    }
}
