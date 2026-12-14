//! The views of one message and the span they count from.

#[cfg(test)]
mod anatomy {
    use std::fs;
    use std::path::Path;

    use mboxturbo::{Mailbox, MboxTurboError};

    const MBOX: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nfirst\n\
    From b@example.com Tue Jan  2 00:00:00 2024\nSubject: two\n\nsecond body\n\
    From c@example.com Wed Jan  3 00:00:00 2024\nSubject: three\n\nthird\n";

    const FOLDED_LF: &[u8] = b"From a Mon Jan  1\nSubject: one\n two\nTo: x\nTO: y\n\nbody\n";
    const FOLDED_CRLF: &[u8] =
        b"From a Mon Jan  1\r\nSubject: one\r\n two\r\nTo: x\r\nTO: y\r\n\r\nbody\r\n";

    struct Read {
        bytes: Vec<u8>,
        date: Option<String>,
        in_file: bool,
        sender: String,
    }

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

    fn from_line_of(mbox: &[u8]) -> Read {
        let directory = tempfile::tempdir().expect("temp directory is created");
        let path = directory.path().join("from.mbox");
        fs::write(&path, mbox).expect("fixture mbox is written");
        let mailbox = open_mailbox(&path).expect("fixture mbox opens");
        let line = mailbox
            .message(0)
            .expect("the fixture holds a message")
            .from_line()
            .expect("the fixture starts with From ");
        let span = line.span().expect("a stored message line has a span");
        let in_file = mbox.get(span.range()) == Some(span.bytes());
        Read {
            bytes: span.bytes().to_vec(),
            date: line.date().map(std::borrow::Cow::into_owned),
            in_file,
            sender: line.sender().into_owned(),
        }
    }

    #[test]
    fn an_unquoted_from_line_gives_its_sender_and_date_as_written() {
        let read = from_line_of(b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: x\n\nhi\n");
        assert_eq!(
            read.sender, "a@example.com",
            "the sender stops at the first space"
        );
        assert_eq!(
            read.date.as_deref(),
            Some("Mon Jan  1 00:00:00 2024"),
            "the date keeps its inner spacing and is not parsed"
        );
    }

    #[test]
    fn a_quoted_sender_with_spaces_quotes_and_a_colon_is_returned_whole() {
        let read = from_line_of(
            b"From \"jane \"the\" doe: x@example.com\" Tue Jun 11 10:00:00 2024\n\nhi\n",
        );
        assert_eq!(
            read.sender, "jane \"the\" doe: x@example.com",
            "the sender runs to the last double quote of the line"
        );
        assert_eq!(
            read.date.as_deref(),
            Some("Tue Jun 11 10:00:00 2024"),
            "the date follows the last quote"
        );
    }

    #[test]
    fn a_lone_opening_quote_is_read_as_an_unquoted_sender() {
        let read = from_line_of(b"From \"a@example.com Tue Jun 11\n\nhi\n");
        assert_eq!(
            read.sender, "\"a@example.com",
            "no closing quote means unquoted"
        );
        assert_eq!(
            read.date.as_deref(),
            Some("Tue Jun 11"),
            "the rest is the date"
        );
    }

    #[test]
    fn a_from_line_with_no_date_reports_a_sender_and_no_date() {
        let read = from_line_of(b"From a@example.com\nSubject: x\n\nhi\n");
        assert_eq!(read.sender, "a@example.com", "the sender is the whole text");
        assert_eq!(read.date, None, "nothing follows the sender");
        let padded = from_line_of(b"From a@example.com   \n\nhi\n");
        assert_eq!(
            padded.date, None,
            "a date that is only whitespace is no date"
        );
    }

    #[test]
    fn the_from_line_span_is_its_bytes_in_the_file_for_lf_and_crlf() {
        let lf = from_line_of(b"From a Mon Jan  1\nS: x\n\nhi\n");
        assert_eq!(
            lf.bytes, b"From a Mon Jan  1\n",
            "the LF span keeps the break"
        );
        assert!(lf.in_file, "the LF span indexes the same bytes in the file");
        assert_eq!(
            lf.date.as_deref(),
            Some("Mon Jan  1"),
            "LF is not in the date"
        );
        let crlf = from_line_of(b"From a Mon Jan  1\r\nS: x\r\n\r\nhi\r\n");
        assert_eq!(
            crlf.bytes, b"From a Mon Jan  1\r\n",
            "the CRLF span keeps both bytes"
        );
        assert!(
            crlf.in_file,
            "the CRLF span indexes the same bytes in the file"
        );
        assert_eq!(
            crlf.date.as_deref(),
            Some("Mon Jan  1"),
            "CRLF is not in the date"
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

    fn mailbox_of(mbox: &[u8]) -> (tempfile::TempDir, Mailbox) {
        let directory = tempfile::tempdir().expect("temp directory is created");
        let path = directory.path().join("block.mbox");
        fs::write(&path, mbox).expect("fixture mbox is written");
        let mailbox = open_mailbox(&path).expect("fixture mbox opens");
        (directory, mailbox)
    }

    fn field_bytes(mbox: &[u8]) -> Vec<(String, Vec<u8>)> {
        let (_directory, mailbox) = mailbox_of(mbox);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let block = message.header_block().expect("the fixture parses");
        block
            .fields()
            .map(|field| {
                let span = field.span().expect("a stored field has a span");
                assert_eq!(
                    mbox.get(span.range()),
                    Some(span.bytes()),
                    "the field span indexes the same bytes in the file"
                );
                (field.name().into_owned(), span.bytes().to_vec())
            })
            .collect()
    }

    #[test]
    fn each_field_span_covers_its_bytes_including_folds_for_lf_and_crlf() {
        assert_eq!(
            field_bytes(FOLDED_LF),
            [
                ("Subject".to_owned(), b"Subject: one\n two\n".to_vec()),
                ("To".to_owned(), b"To: x\n".to_vec()),
                ("TO".to_owned(), b"TO: y\n".to_vec()),
            ],
            "the folded field keeps both lines and every field keeps its break"
        );
        assert_eq!(
            field_bytes(FOLDED_CRLF),
            [
                ("Subject".to_owned(), b"Subject: one\r\n two\r\n".to_vec()),
                ("To".to_owned(), b"To: x\r\n".to_vec()),
                ("TO".to_owned(), b"TO: y\r\n".to_vec()),
            ],
            "CRLF fields keep both break bytes"
        );
    }

    #[test]
    fn a_lookup_ignores_case_and_agrees_with_the_header_methods() {
        let (_directory, mailbox) = mailbox_of(FOLDED_LF);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let block = message.header_block().expect("the fixture parses");
        let found: Vec<_> = block.get_all("tO").map(|field| field.value()).collect();
        assert_eq!(found, ["x", "y"], "a repeated field is found in file order");
        assert!(
            block
                .get_all("to")
                .map(|field| field.value())
                .eq(message.header_values("TO")),
            "both views give the same values for a repeated name"
        );
        assert_eq!(
            block.get("SUBJECT").map(|field| field.value()),
            message.header("subject"),
            "the first field wins and the fold is joined"
        );
        assert_eq!(
            block.get("subject").map(|field| field.value()).as_deref(),
            Some("one two"),
            "the folded value is unfolded"
        );
        assert!(
            block.get("absent").is_none(),
            "a missing name finds nothing"
        );
    }

    fn reassembled(mbox: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let (_directory, mailbox) = mailbox_of(mbox);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let line = message.from_line().expect("the fixture has a From line");
        let head = message
            .header_block()
            .and_then(|block| block.span())
            .map_or_else(Vec::new, |span| span.bytes().to_vec());
        let body = message
            .body_span()
            .map_or_else(Vec::new, |span| span.bytes().to_vec());
        let joined = [
            line.span().expect("the line has a span").bytes(),
            &head,
            &body,
        ]
        .concat();
        (joined, message.span().bytes().to_vec())
    }

    #[test]
    fn the_line_the_block_and_the_body_reassemble_the_message_exactly() {
        for mbox in [FOLDED_LF, FOLDED_CRLF] {
            let (joined, whole) = reassembled(mbox);
            assert_eq!(joined, whole, "no gap and no overlap between the three");
        }
    }

    #[test]
    fn a_whitespace_only_line_continues_the_headers() {
        let mbox = b"From a Mon Jan  1\nSubject: x\n  \nTo: y\n\nbody\n";
        let (joined, whole) = reassembled(mbox);
        assert_eq!(joined, whole, "the three views still tile the message");
        let (_directory, mailbox) = mailbox_of(mbox);
        let message = mailbox.message(0).expect("the fixture holds a message");
        assert_eq!(
            message.body_span().map(|span| span.bytes()),
            Some(b"body\n".as_slice()),
            "the body starts after the real blank line"
        );
        assert_eq!(
            message
                .header_block()
                .expect("the fixture parses")
                .get("to")
                .map(|field| field.value()),
            Some("y".into()),
            "the field after the whitespace-only line is still a header"
        );
    }

    #[test]
    fn a_message_without_a_body_has_no_body_span() {
        let mbox = b"From a Mon Jan  1\nSubject: x\n\n";
        let (_directory, mailbox) = mailbox_of(mbox);
        let message = mailbox.message(0).expect("the fixture holds a message");
        assert!(
            message.body_span().is_none(),
            "nothing follows the blank line"
        );
        let (joined, whole) = reassembled(mbox);
        assert_eq!(joined, whole, "the line and the block cover the message");
    }

    #[test]
    fn a_message_without_header_lines_has_no_fields_and_the_blank_line_as_its_block() {
        let (_directory, mailbox) = mailbox_of(b"From a Mon Jan  1\n\nbody\n");
        let message = mailbox.message(0).expect("the fixture holds a message");
        let block = message.header_block().expect("the parser finds a message");
        assert_eq!(block.fields().count(), 0, "there are no header lines");
        assert_eq!(
            block.span().map(|span| span.bytes()),
            Some(b"\n".as_slice()),
            "the block is the blank line alone"
        );
        assert_eq!(
            message.body_span().map(|span| span.bytes()),
            Some(b"body\n".as_slice()),
            "the body is everything after it"
        );
    }
}
