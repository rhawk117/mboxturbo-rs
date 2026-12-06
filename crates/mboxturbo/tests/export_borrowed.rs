//! The borrowed export writes what the owned export writes, from `&Pipeline` and `&Mailbox`.

#[cfg(test)]
mod export_borrowed {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use mboxturbo::{
        BorrowedExport, CancelToken, Column, Destination, Export, ExportSummary, JsonlExporter,
        Mailbox, MboxTurboError, Pipeline, Progress, Selection,
    };

    const MESSAGES: usize = 9;
    const BATCH_SIZE: usize = 2;

    #[derive(Clone)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuffer {
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .map_err(|poisoned| io::Error::other(poisoned.to_string()))?
                .extend_from_slice(buf);
            Ok(buf.len())
        }
    }

    fn mailbox() -> (tempfile::TempDir, Mailbox, PathBuf) {
        let input = tempfile::tempdir().expect("input directory creates");
        let mut contents = String::new();
        for position in 0..MESSAGES {
            write!(
                contents,
                "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: message {position}\n\n\
                 body {position}\n\n"
            )
            .expect("a string accepts formatted text");
        }
        let path = input.path().join("inbox.mbox");
        fs::write(&path, contents).expect("fixture mbox is written");
        let mailbox = Mailbox::open(&path).expect("fixture mbox opens");
        (input, mailbox, path)
    }

    fn pipeline() -> Pipeline {
        Pipeline::new(vec![Column::Position, Column::Subject], BATCH_SIZE)
    }

    fn selection() -> Selection {
        Selection::Positions(vec![8, 1, 2, 3, 7, 0])
    }

    fn owned_export(path: &Path) -> (Vec<u8>, ExportSummary) {
        let output = Arc::new(Mutex::new(Vec::new()));
        let summary = Export::new(
            Arc::new(pipeline()),
            Arc::new(Mailbox::open(path).expect("fixture mbox reopens")),
            Destination::Stream(Box::new(SharedBuffer(Arc::clone(&output)))),
        )
        .selection(selection())
        .commit(Box::new(JsonlExporter::new()))
        .expect("the owned export succeeds");
        let written = output
            .lock()
            .expect("no export panics holding the buffer")
            .clone();
        (written, summary)
    }

    fn borrowed_export(mailbox: &Mailbox) -> (Vec<u8>, ExportSummary) {
        let output = Arc::new(Mutex::new(Vec::new()));
        let pipeline = pipeline();
        let summary = BorrowedExport::new(
            &pipeline,
            mailbox,
            Destination::Stream(Box::new(SharedBuffer(Arc::clone(&output)))),
        )
        .selection(selection())
        .commit(&mut JsonlExporter::new())
        .expect("the borrowed export succeeds");
        let written = output
            .lock()
            .expect("no export panics holding the buffer")
            .clone();
        (written, summary)
    }

    #[test]
    fn the_borrowed_export_writes_the_same_rows_in_the_same_order_as_the_owned_export() {
        let (_input, mailbox, path) = mailbox();
        let (owned, owned_summary) = owned_export(&path);
        let (borrowed, borrowed_summary) = borrowed_export(&mailbox);
        assert!(!borrowed.is_empty(), "the export wrote rows");
        assert_eq!(borrowed, owned, "same rows in the same order");
        assert_eq!(
            borrowed_summary.messages, owned_summary.messages,
            "same message count"
        );
        assert_eq!(
            borrowed_summary.bytes, owned_summary.bytes,
            "same byte count"
        );
    }

    #[test]
    fn a_progress_hook_may_borrow_a_local_and_sees_every_batch() {
        let (_input, mailbox, _path) = mailbox();
        let pipeline = pipeline();
        let mut seen: Vec<Progress> = Vec::new();
        let summary = BorrowedExport::new(
            &pipeline,
            &mailbox,
            Destination::Stream(Box::new(SharedBuffer(Arc::default()))),
        )
        .on_progress(|progress| seen.push(progress))
        .commit(&mut JsonlExporter::new())
        .expect("the export succeeds");
        assert_eq!(summary.messages, 9, "every message is written");
        let messages: Vec<u64> = seen.iter().map(|progress| progress.messages).collect();
        assert_eq!(
            messages,
            [2, 4, 6, 8, 9],
            "one report per batch, cumulative"
        );
        assert!(
            seen.iter().all(|progress| progress.total == 9),
            "every report carries the selection's total"
        );
    }

    #[test]
    fn a_cancelled_token_stops_the_borrowed_export_with_the_cancelled_variant() {
        let (_input, mailbox, _path) = mailbox();
        let pipeline = pipeline();
        let token = CancelToken::new();
        token.cancel();
        let error = BorrowedExport::new(
            &pipeline,
            &mailbox,
            Destination::Stream(Box::new(SharedBuffer(Arc::default()))),
        )
        .cancel_token(token)
        .commit(&mut JsonlExporter::new())
        .expect_err("a cancelled token stops the export");
        assert!(
            matches!(error, MboxTurboError::Cancelled { written: 0, .. }),
            "nothing was written before the stop: {error:?}"
        );
    }
}
