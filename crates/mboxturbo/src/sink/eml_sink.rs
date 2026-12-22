use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write as _};
use std::panic::resume_unwind;
use std::path::{Path, PathBuf};
use std::thread;

use arrow_array::cast::AsArray as _;
use arrow_array::types::{TimestampMicrosecondType, UInt64Type};
use arrow_array::{
    Array as _, LargeBinaryArray, RecordBatch, StringArray, TimestampMicrosecondArray, UInt64Array,
};
use arrow_schema::{ArrowError, SchemaRef};
use mboxturbo_headers::rfc3339;
use memchr::memmem;
use serde_json::{Value, json};

use crate::columns::Column;
use crate::error::MboxTurboError;
use crate::export::Exporter;
use crate::sink::encode::{column_index, optional_index};
use crate::sink::staging::{DestinationKind, DestinationSink, MANIFEST, Staged};
use crate::width::{narrow, widen};

const SINK: &str = "EML";
const NEWLINE: u8 = b'\n';
const QUOTE: u8 = b'>';
const FROM: &[u8] = b"From ";
const QUOTED_FROM: &[u8] = b">From ";
const MICROS_PER_SECOND: i64 = 1_000_000;
const MAX_WORKERS: usize = 8;
const MIN_FILES_PER_WORKER: usize = 64;

/// Writes each selected message to its own `.eml` file in a directory, plus a `manifest.jsonl`.
///
/// A file is named by the message's position, zero-padded to the digit width of the mailbox's
/// message count, so no file name derives from message content. It holds the stored bytes
/// without the `From ` separator line, with one `>` removed from each line matching `>+From `
/// (mboxrd). The manifest has one JSON object per message in selection order, mapping
/// `position` to `file`, `message_id` and `date` (RFC 3339 UTC); the last two are `null` when
/// the message has none or the export did not extract them. The export must extract
/// [`Column::Raw`] and [`Column::Position`]; [`Exporter::begin`] refuses a schema without them
/// with an [`MboxTurboError::UnsupportedColumn`] naming the column and the sink. Only directory
/// destinations are accepted.
#[derive(Debug)]
pub struct EmlExporter {
    manifest: Option<BufWriter<File>>,
    width: usize,
}

impl EmlExporter {
    fn file_name(&self, position: u64) -> String {
        format!("{position:0width$}.eml", width = self.width)
    }

    /// A sink for a mailbox of `message_count` messages, which sets the zero-pad width of the
    /// file names.
    #[must_use]
    pub fn new(message_count: usize) -> Self {
        Self {
            manifest: None,
            width: message_count.to_string().len(),
        }
    }

    fn write_entry(&mut self, entry: &Value, label: Option<&Path>) -> Result<(), MboxTurboError> {
        let Some(manifest) = self.manifest.as_mut() else {
            return Err(MboxTurboError::write_failure(
                label,
                io::Error::other("the manifest is not open: `begin` was not called"),
            ));
        };
        serde_json::to_writer(&mut *manifest, entry)
            .map_err(|source| MboxTurboError::write_failure(label, source.into()))?;
        manifest
            .write_all(&[NEWLINE])
            .map_err(|source| MboxTurboError::write_failure(label, source))
    }
}

impl Exporter for EmlExporter {
    fn accepts_destination_kind(&self, kind: DestinationKind) -> bool {
        kind == DestinationKind::Directory
    }

    fn begin(&mut self, schema: &SchemaRef, staged: &mut Staged) -> Result<(), MboxTurboError> {
        column_index(schema, &Column::Raw, SINK).map(drop)?;
        column_index(schema, &Column::Position, SINK).map(drop)?;
        let DestinationSink::Directory(directory) = staged.sink() else {
            // `accepts_destination_kind` refuses every other destination
            return Err(staged.unsupported());
        };
        let path = directory.join(MANIFEST);
        let file = File::create(&path).map_err(|source| MboxTurboError::io(&path, source))?;
        self.manifest = Some(BufWriter::new(file));
        Ok(())
    }

    fn finish(&mut self, staged: &mut Staged) -> Result<u64, MboxTurboError> {
        if let Some(mut manifest) = self.manifest.take() {
            let flushed = manifest.flush();
            flushed.map_err(|source| MboxTurboError::write_failure(staged.target(), source))?;
        }
        Ok(0)
    }

    fn write_batch(
        &mut self,
        batch: &RecordBatch,
        staged: &mut Staged,
    ) -> Result<u64, MboxTurboError> {
        let columns = Columns::new(batch)?;
        let label = staged.target().map(Path::to_path_buf);
        let DestinationSink::Directory(directory) = staged.sink() else {
            // `accepts_destination_kind` refuses every other destination
            return Err(staged.unsupported());
        };
        let mut files = Vec::with_capacity(batch.num_rows());
        for row in 0..batch.num_rows() {
            let (position, raw) = columns.message(row)?;
            let name = self.file_name(position);
            files.push(EmlFile {
                path: directory.join(&name),
                name,
                position,
                raw,
            });
        }
        let bytes = write_files(&files)?;
        for (row, file) in files.iter().enumerate() {
            self.write_entry(&columns.entry(row, file), label.as_deref())?;
        }
        Ok(bytes)
    }
}

type StoredMessage<'batch> = (u64, &'batch [u8]);

struct EmlFile<'batch> {
    name: String,
    path: PathBuf,
    position: u64,
    raw: &'batch [u8],
}

struct Columns<'batch> {
    dates: Option<&'batch TimestampMicrosecondArray>,
    ids: Option<&'batch StringArray>,
    positions: &'batch UInt64Array,
    raws: &'batch LargeBinaryArray,
}

impl<'batch> Columns<'batch> {
    fn entry(&self, row: usize, file: &EmlFile<'_>) -> Value {
        let message_id = self
            .ids
            .filter(|array| !array.is_null(row))
            .map(|array| array.value(row));
        let date = self
            .dates
            .filter(|array| !array.is_null(row))
            .map(|array| rfc3339(array.value(row).div_euclid(MICROS_PER_SECOND)));
        json!({
            "position": file.position,
            "file": file.name,
            "message_id": message_id,
            "date": date,
        })
    }

    fn message(&self, row: usize) -> Result<StoredMessage<'batch>, MboxTurboError> {
        if self.raws.is_null(row) || self.positions.is_null(row) {
            return Err(self.null_error(row));
        }
        Ok((self.positions.value(row), self.raws.value(row)))
    }

    fn new(batch: &'batch RecordBatch) -> Result<Self, MboxTurboError> {
        let schema = batch.schema();
        Ok(Self {
            dates: optional_index(&schema, &Column::Date).map(|index| {
                batch
                    .column(index)
                    .as_primitive::<TimestampMicrosecondType>()
            }),
            ids: optional_index(&schema, &Column::MessageId)
                .map(|index| batch.column(index).as_string::<i32>()),
            positions: batch
                .column(column_index(&schema, &Column::Position, SINK)?)
                .as_primitive::<UInt64Type>(),
            raws: batch
                .column(column_index(&schema, &Column::Raw, SINK)?)
                .as_binary::<i64>(),
        })
    }

    fn null_error(&self, row: usize) -> MboxTurboError {
        let start = if self.positions.is_null(row) {
            row
        } else {
            narrow(self.positions.value(row)).unwrap_or(row)
        };
        MboxTurboError::Arrow {
            positions: start..start.saturating_add(1),
            source: ArrowError::SchemaError(
                "the `raw` and `position` values of a message must not be null".into(),
            ),
        }
    }
}

fn unquote(raw: &[u8]) -> Cow<'_, [u8]> {
    // A message with no newline, or whose first line ends the bytes, has no body, so empty is
    // the right body; `end` indexes a byte of `raw`, so `get` is never out of range.
    let body = memchr::memchr(NEWLINE, raw).map_or(&[][..], |end| {
        raw.get(end.saturating_add(1)..).unwrap_or(&[])
    });
    if memmem::find(body, QUOTED_FROM).is_none() {
        return Cow::Borrowed(body);
    }
    let mut out = Vec::with_capacity(body.len());
    for line in body.split_inclusive(|byte| *byte == NEWLINE) {
        out.extend_from_slice(if is_quoted_from(line) {
            line.get(1..).unwrap_or(line)
        } else {
            line
        });
    }
    Cow::Owned(out)
}

fn is_quoted_from(line: &[u8]) -> bool {
    let quotes = line.iter().take_while(|byte| **byte == QUOTE).count();
    quotes > 0
        && line
            .get(quotes..)
            .is_some_and(|rest| rest.starts_with(FROM))
}

fn write_file(file: &EmlFile<'_>) -> Result<u64, MboxTurboError> {
    let eml = unquote(file.raw);
    fs::write(&file.path, &eml).map_err(|source| MboxTurboError::io(&file.path, source))?;
    Ok(widen(eml.len()))
}

fn write_files(files: &[EmlFile<'_>]) -> Result<u64, MboxTurboError> {
    let available = thread::available_parallelism().map_or(1, usize::from);
    let workers = available
        .min(MAX_WORKERS)
        .min(files.len().div_ceil(MIN_FILES_PER_WORKER))
        .max(1);
    let write_chunk = |chunk: &[EmlFile<'_>]| {
        chunk.iter().try_fold(0_u64, |total, file| {
            write_file(file).map(|bytes| total.saturating_add(bytes))
        })
    };
    if workers == 1 {
        return write_chunk(files);
    }
    thread::scope(|scope| {
        let handles: Vec<_> = files
            .chunks(files.len().div_ceil(workers))
            .map(|chunk| scope.spawn(move || write_chunk(chunk)))
            .collect();
        let mut total = Ok(0_u64);
        for handle in handles {
            let result = handle.join().unwrap_or_else(|panic| resume_unwind(panic));
            total = total.and_then(|sum: u64| result.map(|bytes| sum.saturating_add(bytes)));
        }
        total
    })
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "tests: fixtures build Arrow handles and share probes through Arc"
)]
mod tests {
    use std::sync::Arc;

    use arrow_array::{ArrayRef, LargeBinaryArray, RecordBatch, UInt64Array};
    use arrow_schema::{DataType, Field, Schema};

    use super::Columns;
    use crate::error::MboxTurboError;

    fn batch(second_raw: Option<&[u8]>, second_position: Option<u64>) -> RecordBatch {
        let schema = Arc::new(Schema::new(vec![
            Field::new("position", DataType::UInt64, true),
            Field::new("raw", DataType::LargeBinary, true),
        ]));
        let positions: ArrayRef = Arc::new(UInt64Array::from(vec![Some(5), second_position]));
        let raws: ArrayRef = Arc::new(LargeBinaryArray::from(vec![
            Some(&b"From a\n\nbody\n"[..]),
            second_raw,
        ]));
        RecordBatch::try_new(schema, vec![positions, raws]).expect("the batch is valid")
    }

    #[test]
    fn a_null_raw_value_names_the_mailbox_position_not_the_batch_row() {
        let batch = batch(None, Some(7));
        let columns = Columns::new(&batch).expect("both columns are present");
        let error = columns.message(1).expect_err("the raw value is null");
        assert!(
            matches!(&error, MboxTurboError::Arrow { positions, .. } if *positions == (7..8)),
            "the position 7, not the row 1, is named: {error:?}"
        );
    }

    #[test]
    fn a_null_position_falls_back_to_the_batch_row() {
        let batch = batch(Some(b"From b\n\nbody\n"), None);
        let columns = Columns::new(&batch).expect("both columns are present");
        let error = columns.message(1).expect_err("the position is null");
        assert!(
            matches!(&error, MboxTurboError::Arrow { positions, .. } if *positions == (1..2)),
            "the row is named when the position is unknown: {error:?}"
        );
    }
}
