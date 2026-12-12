//! The export borrows `&Pipeline` and `&Mailbox` and runs a progress hook that borrows locals.
#![expect(
    clippy::disallowed_types,
    reason = "tests: fixtures hand Arc handles to the owned reader and build Arrow schemas"
)]

#[cfg(test)]
mod export_borrowed {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    use mboxturbo::{
        CancelToken, Column, Destination, Export, JsonlExporter, Mailbox, MboxTurboError, Pipeline,
        Progress,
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
        let mailbox = open_mailbox(&path).expect("fixture mbox opens");
        (input, mailbox, path)
    }

    fn pipeline() -> Pipeline {
        Pipeline::new(vec![Column::Position, Column::Subject], BATCH_SIZE)
    }

    #[test]
    fn a_progress_hook_may_borrow_a_local_and_sees_every_batch() {
        let (_input, mailbox, _path) = mailbox();
        let pipeline = pipeline();
        let mut seen: Vec<Progress> = Vec::new();
        let summary = Export::new(
            &mailbox,
            &pipeline,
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
        let error = Export::new(
            &mailbox,
            &pipeline,
            Destination::Stream(Box::new(SharedBuffer(Arc::default()))),
        )
        .cancel_token(&token)
        .commit(&mut JsonlExporter::new())
        .expect_err("a cancelled token stops the export");
        assert!(
            matches!(error, MboxTurboError::Cancelled { written: 0, .. }),
            "nothing was written before the stop: {error:?}"
        );
    }

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
    )]
    #[expect(
        clippy::result_large_err,
        reason = "the helper forwards the open error unchanged so tests can match its variants"
    )]
    fn open_mailbox(path: impl AsRef<Path>) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
        unsafe { Mailbox::open(path) }
    }
}
