//! The views of one message and the span they count from.

#[cfg(test)]
mod anatomy {
    use std::fs;
    use std::path::Path;

    use mboxturbo::{Mailbox, MboxTurboError};

    const MBOX: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nfirst\n\
    From b@example.com Tue Jan  2 00:00:00 2024\nSubject: two\n\nsecond body\n\
    From c@example.com Wed Jan  3 00:00:00 2024\nSubject: three\n\nthird\n";

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
    )]
    #[expect(
        clippy::result_large_err,
        reason = "the helper forwards the open error unchanged"
    )]
    fn open_mailbox(path: impl AsRef<Path>) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
        unsafe { Mailbox::open(path) }
    }

    fn fixture() -> (tempfile::TempDir, Mailbox) {
        let directory = tempfile::tempdir().expect("temp directory is created");
        let path = directory.path().join("anatomy.mbox");
        fs::write(&path, MBOX).expect("fixture mbox is written");
        let mailbox = open_mailbox(&path).expect("fixture mbox opens");
        (directory, mailbox)
    }

    #[test]
    fn the_span_bytes_equal_the_same_range_of_the_file_for_first_middle_and_last() {
        let (directory, mailbox) = fixture();
        let on_disk =
            fs::read(directory.path().join("anatomy.mbox")).expect("fixture mbox is read");
        for position in [0, 1, mailbox.len() - 1] {
            let span = mailbox
                .message(position)
                .expect("the position is inside the mailbox")
                .span();
            assert_eq!(
                Some(span.bytes()),
                on_disk.get(span.range()),
                "the span of message {position} is its range of the file on disk"
            );
        }
    }

    #[test]
    fn the_spans_of_neighbours_are_adjacent_and_cover_the_file() {
        let (_directory, mailbox) = fixture();
        let spans: Vec<_> = mailbox
            .messages()
            .map(|message| message.span().range())
            .collect();
        assert_eq!(spans.len(), 3, "the fixture holds three messages");
        assert_eq!(
            spans.first().map(|span| span.start),
            Some(0),
            "the first message starts at the file start"
        );
        for (previous, next) in spans.iter().zip(spans.iter().skip(1)) {
            assert_eq!(
                previous.end, next.start,
                "each message starts where the previous one ends"
            );
        }
        assert_eq!(
            spans.last().map(|span| span.end),
            Some(MBOX.len()),
            "the last message runs to the file end"
        );
    }

    #[test]
    fn a_span_stays_usable_after_its_message_is_dropped() {
        let (_directory, mailbox) = fixture();
        let message = mailbox.message(1).expect("the middle message exists");
        let span = message.span();
        drop(message);
        assert_eq!(
            span.bytes().get(..5),
            Some(b"From ".as_slice()),
            "the span still reads the message's bytes"
        );
        assert_eq!(
            span.range().len(),
            span.bytes().len(),
            "the span still knows its range"
        );
    }
}
