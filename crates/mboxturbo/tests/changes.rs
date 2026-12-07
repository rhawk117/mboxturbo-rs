//! An export or an Arrow stream stops with `MailboxChanged` when the mailbox file changes
//! between two of its batches.
#![expect(
    clippy::disallowed_types,
    reason = "tests: the owned reader takes its pipeline and mailbox through Arc"
)]

#[cfg(test)]
mod changes {
    use std::fs::{self, OpenOptions};
    use std::io::{Seek as _, SeekFrom, Write as _, sink};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use arrow_schema::ArrowError;
    use mboxturbo::{
        Column, Destination, Export, JsonlExporter, Mailbox, MailboxChange, MboxTurboError,
        OwnedRecordBatchReader, Pipeline, Selection,
    };
    use tempfile::TempDir;

    const MESSAGES: usize = 12;
    const KEPT: usize = 6;

    #[derive(Clone, Copy, Debug)]
    enum Change {
        RewriteKeepingTheModificationTime,
        TruncateToTheFirstHalf,
    }

    struct Fixture {
        _directory: TempDir,
        mailbox: Arc<Mailbox>,
        path: PathBuf,
    }

    fn message(index: usize) -> String {
        format!("From x Mon Jan  1 00:00:00 2024\nSubject: s{index:02}\n\nb\n")
    }

    fn offset(messages: usize) -> u64 {
        let bytes = messages.saturating_mul(message(0).len());
        u64::try_from(bytes).expect("the fixture is far smaller than u64::MAX bytes")
    }

    #[expect(
        unsafe_code,
        reason = "the tests change the file on purpose; the library checks it before each read"
    )]
    fn fixture() -> Fixture {
        let directory = TempDir::new().expect("temporary directory is created");
        let path = directory.path().join("box.mbox");
        let contents: String = (0..MESSAGES).map(message).collect();
        fs::write(&path, contents).expect("fixture mbox is written");
        // SAFETY: every change lands on the one pool thread between two jobs, and each job
        // checks the file before it reads mapped bytes, so no read runs past a truncation.
        let mailbox = unsafe { Mailbox::open(&path) }.expect("fixture mbox opens");
        // Coarse filesystem clocks would otherwise stamp the change in the same tick as the open.
        thread::sleep(Duration::from_millis(50));
        Fixture {
            _directory: directory,
            mailbox: Arc::new(mailbox),
            path,
        }
    }

    fn apply(change: Change, path: &Path) {
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .expect("fixture mbox opens for writing");
        match change {
            Change::RewriteKeepingTheModificationTime => {
                let original = fs::metadata(path)
                    .and_then(|metadata| metadata.modified())
                    .expect("fixture mbox has a modification time");
                let _position = file
                    .seek(SeekFrom::Start(offset(MESSAGES).saturating_sub(2)))
                    .expect("the body byte of the last message exists");
                file.write_all(b"c")
                    .expect("the same-length write lands in place");
                file.set_modified(original)
                    .expect("the modification time is restored");
            },
            Change::TruncateToTheFirstHalf => file
                .set_len(offset(KEPT))
                .expect("the mbox is cut after its first half"),
        }
    }

    // One pool thread runs the driver, the change and every extraction job, so the change
    // never lands while a job reads, and a job that starts after it is refused before reading.
    fn one_thread() -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("test thread pool builds")
    }

    fn pipeline() -> Pipeline {
        Pipeline::new(vec![Column::Position], 1)
    }

    fn apply_once(pending: &mut Option<Change>, path: &Path) {
        if let Some(change) = pending.take() {
            apply(change, path);
        }
    }

    fn export_error(change: Change) -> MboxTurboError {
        let fixture = fixture();
        let pipeline = pipeline();
        let mut pending = Some(change);
        one_thread().install(|| {
            Export::new(
                &pipeline,
                &fixture.mailbox,
                Destination::Stream(Box::new(sink())),
            )
            .on_progress(|_progress| apply_once(&mut pending, &fixture.path))
            .commit(&mut JsonlExporter::new())
            .expect_err("a change after the first batch fails the export")
        })
    }

    fn stream_error(change: Change) -> MboxTurboError {
        let fixture = fixture();
        let pipeline = Arc::new(pipeline());
        let error = one_thread().install(|| {
            let mut reader =
                OwnedRecordBatchReader::new(pipeline, Arc::clone(&fixture.mailbox), Selection::All)
                    .expect("the whole mailbox is a valid selection");
            let _first = reader
                .next()
                .expect("a first batch exists")
                .expect("the first batch is read before any change");
            apply(change, &fixture.path);
            reader
                .find_map(Result::err)
                .expect("a change after the first batch fails a later batch")
        });
        let ArrowError::ExternalError(source) = error else {
            panic!("the stream wraps the library error as an external error: {error:?}");
        };
        *source
            .downcast::<MboxTurboError>()
            .expect("the external error is the library's own")
    }

    fn is_status_change(error: &MboxTurboError) -> bool {
        matches!(
            error,
            MboxTurboError::MailboxChanged {
                change: MailboxChange::StatusChanged,
                ..
            }
        )
    }

    fn is_length_change(error: &MboxTurboError) -> bool {
        matches!(
            error,
            MboxTurboError::MailboxChanged {
                change: MailboxChange::Length { .. },
                ..
            }
        )
    }

    #[cfg(unix)]
    #[test]
    fn an_export_stops_when_a_rewrite_with_the_modification_time_restored_lands_between_batches() {
        let error = export_error(Change::RewriteKeepingTheModificationTime);
        assert!(
            is_status_change(&error),
            "the change time moved, so the next batch is refused: {error:?}"
        );
    }

    #[test]
    fn an_export_stops_before_reading_a_range_truncated_between_batches() {
        let error = export_error(Change::TruncateToTheFirstHalf);
        assert!(
            is_length_change(&error),
            "the next batch is refused at its opening check: {error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_stream_stops_when_a_rewrite_with_the_modification_time_restored_lands_between_batches() {
        let error = stream_error(Change::RewriteKeepingTheModificationTime);
        assert!(
            is_status_change(&error),
            "the change time moved, so the next batch is refused: {error:?}"
        );
    }

    #[test]
    fn a_stream_stops_before_reading_a_range_truncated_between_batches() {
        let error = stream_error(Change::TruncateToTheFirstHalf);
        assert!(
            is_length_change(&error),
            "the next batch is refused at its opening check: {error:?}"
        );
    }
}
