//! Columnar extraction: parse only what the selected columns need, in parallel, into Arrow
//! record batches.
//!
//! The batches stream to a consumer. See [`Export`](crate::Export) and
//! [`ParquetExporter`](crate::ParquetExporter) for files.

mod builders;
mod owned_reader;
pub(crate) mod scoped;
mod stream;

use std::fmt::Debug;
use std::ops::Range;
#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "tests: the probe hook is shared with the test that observes it"
)]
use std::sync::Arc;

use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::{ArrowError, Schema, SchemaRef};
use builders::column_builder;
use mail_parser::{HeaderForm, HeaderName, MessageParser};
use mboxturbo_headers::TrustSet;
pub use owned_reader::OwnedRecordBatchReader;
pub use scoped::Extraction;

use crate::arrow_handle;
use crate::columns::Column;
use crate::error::MboxTurboError;
use crate::mailbox::Mailbox;
use crate::message::fields::{
    Mail, builtin_table_with_raw_received, contain_parser_panic, strip_separator,
};
use crate::message::record::{ColumnBuilder, Record};

/// Parquet page compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Compression {
    /// Snappy: cheaper to decode than Zstd, at the cost of larger files.
    Snappy,
    /// No compression.
    Uncompressed,
    /// Zstandard at level 1: a good ratio at close to Snappy speed.
    #[default]
    Zstd,
}

#[derive(Debug)]
enum Depth {
    Headers(MessageParser),
    Nothing,
    Whole(MessageParser),
}

/// A reusable extraction plan: which columns, how deep to parse, and how many rows per batch.
#[derive(Debug)]
pub struct Pipeline {
    batch_size: usize,
    columns: Box<[Column]>,
    depth: Depth,
    #[cfg(test)]
    #[expect(
        clippy::disallowed_types,
        reason = "tests: the probe hook is shared with the test that observes it"
    )]
    probe: Option<Arc<dyn Probe>>,
    schema: SchemaRef,
    trust: Option<TrustSet>,
}

#[cfg(test)]
pub(crate) trait Probe: Debug + Send + Sync {
    fn read(&self, _runs: &[Range<usize>]) {}

    fn started(&self, _runs: &[Range<usize>]) {}
}

impl Pipeline {
    fn assemble(
        &self,
        mailbox: &Mailbox,
        runs: &[Range<usize>],
    ) -> Result<RecordBatch, ArrowError> {
        let rows = runs.iter().map(Range::len).fold(0, usize::saturating_add);
        let mut builders: Vec<Box<dyn ColumnBuilder>> = self
            .columns
            .iter()
            .map(|column| column_builder(column, rows))
            .collect();
        for (position, span, raw) in runs.iter().flat_map(|run| mailbox.rows(run.clone())) {
            let parsed = self.parse(raw);
            let record = Record::new(position, span, raw)
                .with_mail(parsed.as_ref())
                .with_trust(self.trust.as_ref());
            for builder in &mut builders {
                builder.append(&record);
            }
        }
        let arrays = builders
            .iter_mut()
            .map(|builder| builder.finish())
            .collect::<Result<Vec<ArrayRef>, ArrowError>>()?;
        RecordBatch::try_new(self.schema(), arrays)
    }

    /// Extracts the messages at `positions` (clamped to those that exist) into one batch.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::Arrow`], naming the clamped positions, if the columns cannot be
    /// assembled into a batch; [`MboxTurboError::MailboxChanged`] if the mailbox file changed
    /// since it was opened, checked before the messages are read and again after.
    pub fn extract(
        &self,
        mailbox: &Mailbox,
        positions: Range<usize>,
    ) -> Result<RecordBatch, MboxTurboError> {
        let clamped = mailbox.clamped(positions);
        self.extract_runs(mailbox, &[clamped])
    }

    // The checks bracket every read of mapped bytes, so a batch assembled while the file
    // changed is never handed on.
    fn extract_runs(
        &self,
        mailbox: &Mailbox,
        runs: &[Range<usize>],
    ) -> Result<RecordBatch, MboxTurboError> {
        mailbox.verify_unchanged()?;
        let batch = self.assemble(mailbox, runs);
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            probe.read(runs);
        }
        mailbox.verify_unchanged()?;
        batch.map_err(|source| MboxTurboError::Arrow {
            positions: covering(runs),
            source,
        })
    }

    /// Plans extraction of `columns` in batches of `batch_size` rows (at least one).
    #[must_use]
    pub fn new(columns: Vec<Column>, batch_size: usize) -> Self {
        let fields: Vec<_> = columns.iter().map(Column::field).collect();
        Self {
            depth: depth_for(&columns),
            schema: arrow_handle::schema(Schema::new(fields)),
            columns: columns.into_boxed_slice(),
            batch_size: batch_size.max(1),
            #[cfg(test)]
            probe: None,
            trust: None,
        }
    }

    fn parse<'raw>(&self, raw: &'raw [u8]) -> Option<Mail<'raw>> {
        let message = strip_separator(raw);
        match &self.depth {
            Depth::Nothing => None,
            Depth::Headers(parser) => contain_parser_panic(|| parser.parse_headers(message)),
            Depth::Whole(parser) => contain_parser_panic(|| parser.parse(message)),
        }
    }

    fn run_job(
        &self,
        mailbox: &Mailbox,
        runs: &[Range<usize>],
    ) -> Result<RecordBatch, MboxTurboError> {
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            probe.started(runs);
        }
        self.extract_runs(mailbox, runs)
    }

    /// The Arrow schema of every batch this pipeline produces.
    #[must_use]
    pub fn schema(&self) -> SchemaRef {
        arrow_handle::share_schema(&self.schema)
    }

    /// Sets the trust set that decides the `trusted` flag of the `auth_results` and `arc_sets`
    /// columns and the `verdict_*` columns. Without one every flag and verdict is null.
    #[must_use]
    pub fn trust(mut self, trust: TrustSet) -> Self {
        self.trust = Some(trust);
        self
    }
}

fn covering(runs: &[Range<usize>]) -> Range<usize> {
    let start = runs.iter().map(|run| run.start).min().unwrap_or(0);
    let end = runs.iter().map(|run| run.end).max().unwrap_or(0);
    start..end
}

fn depth_for(columns: &[Column]) -> Depth {
    if columns.iter().any(Column::needs_body) {
        return Depth::Whole(builtin_table_with_raw_received(MessageParser::new()));
    }
    if !columns.iter().any(Column::needs_parsing) {
        return Depth::Nothing;
    }
    let ignoring_the_rest = MessageParser::new().unknown_headers(HeaderForm::Ignore);
    Depth::Headers(columns.iter().fold(ignoring_the_rest, |parser, column| {
        match header_form(column) {
            Some((name, form)) => parser.header(name, form),
            None => parser,
        }
    }))
}

fn header_form(column: &Column) -> Option<(HeaderName<'static>, HeaderForm)> {
    column.header_form()
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "tests: fixtures build Arrow handles and share probes through Arc"
)]
mod tests {
    use std::fs::OpenOptions;
    use std::io::{Seek as _, SeekFrom, Write as _, sink};
    use std::ops::Range;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc::{Receiver, channel};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use arrow_array::RecordBatch;
    use arrow_schema::{Field, Schema, SchemaRef};
    use mail_parser::{HeaderForm, HeaderName};
    use tempfile::NamedTempFile;

    use super::{Depth, OwnedRecordBatchReader, Pipeline, Probe, depth_for, header_form};
    use crate::columns::Column;
    use crate::error::MboxTurboError;
    use crate::export::Exporter;
    use crate::export::borrowed::Export;
    use crate::mailbox::{Mailbox, Selection};
    use crate::sink::{Destination, DestinationKind, Staged};
    use crate::test_open;
    use crate::width::widen;

    const MESSAGES: usize = 12;
    const STUCK: Duration = Duration::from_secs(60);

    #[derive(Debug)]
    struct Hold {
        gate: Mutex<Receiver<()>>,
        held_start: usize,
    }

    impl Probe for Hold {
        fn started(&self, runs: &[Range<usize>]) {
            if runs.first().map(|run| run.start) != Some(self.held_start) {
                return;
            }
            self.gate
                .lock()
                .expect("no job panics while holding the gate")
                .recv_timeout(STUCK)
                .expect("the test releases the held job after reading the first batch");
        }
    }

    #[derive(Debug, Default)]
    struct Started(AtomicUsize);

    impl Probe for Started {
        fn started(&self, _runs: &[Range<usize>]) {
            let _previous = self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    // The write lands after the batch read its messages and before the batch is handed on.
    #[derive(Debug)]
    struct WriteWhileRead {
        path: PathBuf,
    }

    impl Probe for WriteWhileRead {
        fn read(&self, _runs: &[Range<usize>]) {
            overwrite_last_body(&self.path);
        }
    }

    #[derive(Debug)]
    struct Discard;

    impl Exporter for Discard {
        fn accepts_destination_kind(&self, _kind: DestinationKind) -> bool {
            true
        }

        fn begin(
            &mut self,
            _schema: &SchemaRef,
            _staged: &mut Staged,
        ) -> Result<(), MboxTurboError> {
            Ok(())
        }

        fn finish(&mut self, _staged: &mut Staged) -> Result<u64, MboxTurboError> {
            Ok(0)
        }

        fn write_batch(
            &mut self,
            _batch: &RecordBatch,
            _staged: &mut Staged,
        ) -> Result<u64, MboxTurboError> {
            Ok(0)
        }
    }

    #[test]
    fn every_decoded_header_column_maps_to_its_header_and_decoding() {
        let table = [
            (Column::From, HeaderName::From, HeaderForm::Addresses),
            (Column::To, HeaderName::To, HeaderForm::Addresses),
            (Column::Cc, HeaderName::Cc, HeaderForm::Addresses),
            (Column::ReplyTo, HeaderName::ReplyTo, HeaderForm::Addresses),
            (Column::Subject, HeaderName::Subject, HeaderForm::Text),
            (
                Column::MessageId,
                HeaderName::MessageId,
                HeaderForm::MessageIds,
            ),
        ];
        for (column, name, form) in table {
            assert_eq!(
                header_form(&column),
                Some((name, form)),
                "{column:?} must read its own header with its own decoding"
            );
        }
    }

    #[test]
    fn columns_that_read_no_decoded_header_map_to_none() {
        assert!(header_form(&Column::Position).is_none(), "position is raw");
        assert!(
            header_form(&Column::Received).is_none(),
            "received stays raw"
        );
        for column in [Column::Date, Column::DateOffsetMinutes] {
            assert!(
                header_form(&column).is_none(),
                "{column:?} reads the raw bytes, so no Date decode"
            );
        }
    }

    #[test]
    fn raw_columns_need_no_parsing() {
        assert!(
            matches!(depth_for(&[Column::Position, Column::Size]), Depth::Nothing),
            "no message is parsed"
        );
        assert!(
            matches!(depth_for(&[Column::Raw]), Depth::Nothing),
            "raw alone parses no message"
        );
    }

    #[test]
    fn header_columns_parse_headers_only() {
        assert!(
            matches!(
                depth_for(&[Column::Position, Column::Subject]),
                Depth::Headers(_)
            ),
            "a header column parses headers"
        );
    }

    #[test]
    fn a_body_column_forces_a_whole_message_parse() {
        assert!(
            matches!(depth_for(&[Column::Subject, Column::Text]), Depth::Whole(_)),
            "a body column parses the body"
        );
    }

    #[test]
    fn a_batch_that_cannot_be_assembled_reports_the_clamped_positions() {
        let mut file = NamedTempFile::new().expect("temp file is created");
        file.write_all(b"From a@x Mon Jan  1 00:00:00 2024\nSubject: one\n\nfirst\n")
            .expect("fixture mbox is written");
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        let mut pipeline = Pipeline::new(vec![Column::Position], 1);
        pipeline.schema = Arc::new(Schema::new(Vec::<Field>::new()));
        let error = pipeline
            .extract(&mailbox, 0..99)
            .expect_err("one array cannot fill a zero-field schema");
        assert!(
            matches!(&error, MboxTurboError::Arrow { positions, .. } if *positions == (0..1)),
            "the error names the positions clamped to the one message that exists"
        );
    }

    // Only a batch that cannot be assembled fails a reader once `select` has succeeded, and
    // the public API cannot build one, so the schema is replaced here as in the test above.
    #[test]
    fn a_reader_error_reaches_the_export_caller_as_its_own_variant_and_positions() {
        let (_file, mailbox) = numbered_mailbox(3);
        let mut pipeline = Pipeline::new(vec![Column::Position], 2);
        pipeline.schema = Arc::new(Schema::new(Vec::<Field>::new()));
        let error = Export::new(&pipeline, &mailbox, Destination::Stream(Box::new(sink())))
            .selection(Selection::Positions(vec![1, 2]))
            .commit(&mut Discard)
            .expect_err("a batch that cannot be assembled fails the export");
        assert!(
            matches!(&error, MboxTurboError::Arrow { positions, .. } if *positions == (1..3)),
            "the driver returns the reader's error naming the selected positions: {error:?}"
        );
    }

    fn whole_reader(pipeline: &Arc<Pipeline>, mailbox: &Arc<Mailbox>) -> OwnedRecordBatchReader {
        OwnedRecordBatchReader::new(Arc::clone(pipeline), Arc::clone(mailbox), Selection::All)
            .expect("the whole mailbox is a valid selection")
    }

    fn numbered_mailbox(count: usize) -> (NamedTempFile, Arc<Mailbox>) {
        let mut file = NamedTempFile::new().expect("temp file is created");
        for index in 0..count {
            write!(
                file,
                "From x Mon Jan  1 00:00:00 2024\nSubject: s{index}\n\nb\n"
            )
            .expect("fixture mbox is written");
        }
        let mailbox = Arc::new(test_open::open(file.path()).expect("fixture mbox opens"));
        (file, mailbox)
    }

    #[test]
    fn a_reader_returns_the_first_batch_while_a_later_batch_of_its_window_is_unfinished() {
        let (_file, mailbox) = numbered_mailbox(20);
        let (release, gate) = channel::<()>();
        let mut pipeline = Pipeline::new(vec![Column::Position], 1);
        pipeline.probe = Some(Arc::new(Hold {
            gate: Mutex::new(gate),
            held_start: 1,
        }));
        let mut reader =
            OwnedRecordBatchReader::new(Arc::new(pipeline), Arc::clone(&mailbox), Selection::All)
                .expect("the whole mailbox is a valid selection");
        let first = reader
            .next()
            .expect("a first batch exists")
            .expect("it is assembled");
        assert_eq!(
            first.num_rows(),
            1,
            "the first batch is returned although the second is still held in its window"
        );
        release.send(()).expect("the held job is still waiting");
        let rest = reader.map(|batch| batch.expect("every batch is assembled").num_rows());
        assert_eq!(
            rest.sum::<usize>(),
            19,
            "the remaining batches arrive once the held one finishes"
        );
    }

    #[test]
    fn dropping_a_reader_stops_extraction_from_starting_on_its_queued_batches() {
        let (_file, mailbox) = numbered_mailbox(200);
        let started = Arc::new(Started::default());
        let probe: Arc<dyn Probe> = Arc::<Started>::clone(&started);
        let mut plan = Pipeline::new(vec![Column::Position], 1);
        plan.probe = Some(probe);
        let pipeline = Arc::new(plan);
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("test thread pool builds");
        let at_drop = pool.install(|| {
            let mut reader = whole_reader(&pipeline, &mailbox);
            let _first = reader
                .next()
                .expect("a first batch exists")
                .expect("it is assembled");
            drop(reader);
            started.0.load(Ordering::SeqCst)
        });
        let (done, finished) = channel::<()>();
        pool.spawn(move || done.send(()).expect("the test waits for the pool to drain"));
        finished
            .recv_timeout(STUCK)
            .expect("the pool drains its queue after the reader is dropped");
        assert_eq!(
            started.0.load(Ordering::SeqCst),
            at_drop,
            "no extraction job started after the reader was dropped"
        );
    }

    fn fixed_message(index: usize) -> String {
        format!("From x Mon Jan  1 00:00:00 2024\nSubject: s{index:02}\n\nb\n")
    }

    fn fixed_mailbox() -> (NamedTempFile, Arc<Mailbox>) {
        let mut file = NamedTempFile::new().expect("temp file is created");
        for index in 0..MESSAGES {
            file.write_all(fixed_message(index).as_bytes())
                .expect("fixture mbox is written");
        }
        let mailbox = Arc::new(test_open::open(file.path()).expect("fixture mbox opens"));
        // Coarse filesystem clocks would otherwise stamp the change in the same tick as the open.
        thread::sleep(Duration::from_millis(50));
        (file, mailbox)
    }

    // Same length, so no read can run past the end of the mapping.
    fn overwrite_last_body(path: &Path) {
        let body = MESSAGES
            .saturating_mul(fixed_message(0).len())
            .saturating_sub(2);
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .expect("fixture mbox opens for writing");
        let _position = file
            .seek(SeekFrom::Start(widen(body)))
            .expect("the body byte of the last message exists");
        file.write_all(b"c")
            .expect("the same-length write lands in place");
    }

    // One batch holds every message, so the only batch is the one read during the write and no
    // other batch can deliver its rows or fail first.
    fn one_batch_altered_while_read(file: &NamedTempFile) -> Pipeline {
        let mut pipeline = Pipeline::new(vec![Column::Position], MESSAGES);
        pipeline.probe = Some(Arc::new(WriteWhileRead {
            path: file.path().to_path_buf(),
        }));
        pipeline
    }

    #[test]
    fn an_export_refuses_the_batch_whose_messages_were_rewritten_while_it_was_read() {
        let (file, mailbox) = fixed_mailbox();
        let pipeline = one_batch_altered_while_read(&file);
        let mut delivered = 0_u64;
        let outcome = Export::new(&pipeline, &mailbox, Destination::Stream(Box::new(sink())))
            .on_progress(|progress| delivered = progress.messages)
            .commit(&mut Discard);
        assert!(
            matches!(outcome, Err(MboxTurboError::MailboxChanged { .. })),
            "a write landing while the batch is read fails the export: {outcome:?}"
        );
        assert_eq!(
            delivered, 0,
            "the batch read during the write never reaches the exporter"
        );
    }

    #[test]
    fn a_reader_refuses_the_batch_whose_messages_were_rewritten_while_it_was_read() {
        let (file, mailbox) = fixed_mailbox();
        let pipeline = Arc::new(one_batch_altered_while_read(&file));
        let mut reader = whole_reader(&pipeline, &mailbox);
        let outcome = reader.next_batch();
        assert!(
            matches!(outcome, Some(Err(MboxTurboError::MailboxChanged { .. }))),
            "the batch read during the write reaches the caller as an error, not as rows: \
             {outcome:?}"
        );
    }
}
