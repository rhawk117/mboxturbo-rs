//! The views of one message and the span they count from.

#[cfg(test)]
mod anatomy {
    use std::borrow::Cow;
    use std::fs;
    use std::path::Path;

    use mboxturbo::{
        ContentDisposition, FileSpan, Mailbox, MboxEntry, MboxMessage, MboxTurboError, MimePart,
        MimePartKind,
    };

    const MBOX: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nfirst\n\
    From b@example.com Tue Jan  2 00:00:00 2024\nSubject: two\n\nsecond body\n\
    From c@example.com Wed Jan  3 00:00:00 2024\nSubject: three\n\nthird\n";

    const FOLDED_LF: &[u8] = b"From a Mon Jan  1\nSubject: one\n two\nTo: x\nTO: y\n\nbody\n";
    const FOLDED_CRLF: &[u8] =
        b"From a Mon Jan  1\r\nSubject: one\r\n two\r\nTo: x\r\nTO: y\r\n\r\nbody\r\n";

    const NESTED: &str = "From a Mon Jan  1 00:00:00 2024\n\
Subject: s\n\
Content-Type: multipart/mixed; boundary=\"outer\"\n\
\n\
--outer\n\
Content-Type: multipart/alternative; boundary=\"alt\"\n\
\n\
--alt\n\
Content-Type: text/plain\n\
\n\
plain\n\
--alt\n\
Content-Type: text/html\n\
\n\
<p>html</p>\n\
--alt--\n\
--outer\n\
Content-Type: application/octet-stream\n\
Content-Disposition: attachment; filename=\"a.bin\"\n\
\n\
AAAA\n\
--outer\n\
Content-Type: message/rfc822\n\
\n\
Subject: inner\n\
Content-Type: multipart/mixed; boundary=\"in\"\n\
\n\
--in\n\
Content-Type: text/plain\n\
\n\
inner text\n\
--in\n\
Content-Type: text/plain\n\
\n\
inner two\n\
--in--\n\
--outer--\n";

    const ENCODED: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"outer\"\n\
\n\
--outer\n\
Content-Type: text/plain\n\
\n\
plain\n\
--outer\n\
Content-Type: message/rfc822\n\
Content-Transfer-Encoding: base64\n\
\n\
U3ViamVjdDogaW4KWC1BQjogMQpDb250ZW50LVR5cGU6IHRleHQvcGxhaW4KCnNlY3JldAo=\n\
--outer--\n";

    const NESTED_SPANS: [(&str, &str); 9] = [
        (
            "Subject: s\nContent-Type: multipart/mixed; boundary=\"outer\"\n\n",
            "--outer
Content-Type: multipart/alternative; boundary=\"alt\"

\
--alt
Content-Type: text/plain

plain
\
--alt
Content-Type: text/html

<p>html</p>
--alt--
\
--outer
Content-Type: application/octet-stream
\
Content-Disposition: attachment; filename=\"a.bin\"

AAAA
\
--outer
Content-Type: message/rfc822

\
Subject: inner
Content-Type: multipart/mixed; boundary=\"in\"

\
--in
Content-Type: text/plain

inner text
\
--in
Content-Type: text/plain

inner two
--in--
--outer--
",
        ),
        (
            "Content-Type: multipart/alternative; boundary=\"alt\"\n\n",
            "--alt
Content-Type: text/plain

plain
\
--alt
Content-Type: text/html

<p>html</p>
--alt--",
        ),
        ("Content-Type: text/plain\n\n", "plain"),
        ("Content-Type: text/html\n\n", "<p>html</p>"),
        (
            "Content-Type: application/octet-stream
\
Content-Disposition: attachment; filename=\"a.bin\"

",
            "AAAA",
        ),
        (
            "Content-Type: message/rfc822\n\n",
            "Subject: inner
Content-Type: multipart/mixed; boundary=\"in\"

\
--in
Content-Type: text/plain

inner text
\
--in
Content-Type: text/plain

inner two
--in--",
        ),
        (
            "Subject: inner\nContent-Type: multipart/mixed; boundary=\"in\"\n\n",
            "--in
Content-Type: text/plain

inner text
\
--in
Content-Type: text/plain

inner two
--in--",
        ),
        ("Content-Type: text/plain\n\n", "inner text"),
        ("Content-Type: text/plain\n\n", "inner two"),
    ];

    const ALTERNATIVE: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/alternative; boundary=\"alt\"\n\
\n\
--alt\n\
Content-Type: text/plain\n\
\n\
plain\n\
--alt\n\
Content-Type: text/html\n\
\n\
<p>html</p>\n\
--alt--\n";

    const RELATED: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/related; boundary=\"rel\"\n\
\n\
--rel\n\
Content-Type: text/html\n\
\n\
<img src=\"cid:logo\">\n\
--rel\n\
Content-Type: image/png\n\
Content-ID: <logo@example.com>\n\
\n\
PNG\n\
--rel--\n";

    const MIXED_CASE_TYPES: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"mix\"\n\
\n\
--mix\n\
Content-Type: Application/PDF\n\
Content-Disposition: attachment; filename=\"r.pdf\"\n\
\n\
data\n\
--mix\n\
Content-Type: IMAGE/Png\n\
Content-Disposition: attachment; filename=\"p.png\"\n\
\n\
data\n\
--mix--\n";

    const TYPE_WITHOUT_SUBTYPE: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: text\n\
\n\
body\n";

    const NO_CONTENT_TYPE: &str = "From a Mon Jan  1 00:00:00 2024\n\
Subject: plain\n\
\n\
body\n";

    const MIXED: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"mix\"\n\
\n\
--mix\n\
Content-Type: text/plain\n\
\n\
see attached\n\
--mix\n\
Content-Type: application/pdf\n\
Content-Disposition: attachment; filename=\"r.pdf\"\n\
Content-Transfer-Encoding: base64\n\
\n\
JVBERg==\n\
--mix--\n";

    const DISPOSITIONS: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"mix\"\n\
\n\
--mix\n\
Content-Type: application/pdf\n\
Content-Disposition: Attachment\n\
\n\
one\n\
--mix\n\
Content-Type: image/png\n\
Content-Disposition: INLINE\n\
\n\
two\n\
--mix\n\
Content-Type: image/png\n\
Content-Disposition: Form-DATA\n\
\n\
three\n\
--mix\n\
Content-Type: image/png\n\
\n\
four\n\
--mix--\n";

    const LATIN1: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: text/plain; charset=iso-8859-1\n\
Content-Transfer-Encoding: quoted-printable\n\
\n\
=E9t=E9\n";

    const CUT_SHORT: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"outer\"\n\
\n\
--outer\n\
Content-Type: text/plain\n\
--outer--\n";

    type AttachmentRow<'mail> = (
        Option<&'mail str>,
        Option<&'mail str>,
        Option<&'mail str>,
        Vec<u8>,
    );

    type InlineRow<'mail> = (
        Option<&'mail str>,
        Option<&'mail str>,
        Option<String>,
        Vec<u8>,
    );

    type SpanTexts = (Option<String>, Option<String>);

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
            date: line.date().map(Cow::into_owned),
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
        let (directory, mailbox) = fixture();
        let on_disk =
            fs::read(directory.path().join("anatomy.mbox")).expect("fixture mbox is read");
        let message = mailbox.message(1).expect("the middle message exists");
        let span = message.span();
        drop(message);
        assert_eq!(
            Some(span.bytes()),
            on_disk.get(span.range()),
            "the span still reads all of the message's bytes"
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
                (field.name().to_owned(), span.bytes().to_vec())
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
    fn a_whitespace_only_line_at_the_start_ends_the_block() {
        let (_directory, mailbox) = mailbox_of(b"From a Mon Jan  1\n  \nSubject: x\n\nbody\n");
        let message = mailbox.message(0).expect("the fixture holds a message");
        let block = message.header_block().expect("the parser finds a message");
        assert_eq!(
            block.span().map(|span| span.bytes()),
            Some(b"  \n".as_slice()),
            "the block is the whitespace-only line alone"
        );
        assert_eq!(block.fields().count(), 0, "the Subject line is body text");
    }

    #[test]
    fn a_whitespace_only_line_after_a_line_without_a_colon_ends_the_block() {
        let (_directory, mailbox) =
            mailbox_of(b"From a Mon Jan  1\nSubject: x\nnocolon\n  \nTo: y\n\nbody\n");
        let message = mailbox.message(0).expect("the fixture holds a message");
        let block = message.header_block().expect("the parser finds a message");
        assert_eq!(
            block.span().map(|span| span.bytes()),
            Some(b"Subject: x\nnocolon\n  \n".as_slice()),
            "the block stops after the whitespace-only line"
        );
        assert!(block.get("to").is_none(), "the To line is body text");
    }

    #[test]
    fn an_empty_header_block_has_no_span() {
        let mbox = b"From a Mon Jan  1\nContent-Type: multipart/mixed; boundary=b\n\n--b\n--b--\n";
        let (_directory, mailbox) = mailbox_of(mbox);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let empty = message
            .mime_parts()
            .nth(1)
            .expect("the multipart holds one empty part");
        assert!(
            empty.header_block().span().is_none(),
            "a part with no header lines and no blank line has an empty block"
        );
    }

    #[test]
    fn the_debug_text_of_a_part_holds_no_message_bytes() {
        let body = "x".repeat(10_000);
        let mbox = format!("From a Mon Jan  1\nSubject: secret-subject\n\n{body}\n");
        let (_directory, mailbox) = mailbox_of(mbox.as_bytes());
        let message = mailbox.message(0).expect("the fixture holds a message");
        let part = message
            .mime_parts()
            .next()
            .expect("the message has a root part");
        let text = format!(
            "{part:?} {:?} {:?} {:?}",
            part.header_block(),
            message.from_line(),
            message.span()
        );
        assert!(
            text.len() < 500,
            "the debug text stays short: {}",
            text.len()
        );
        assert!(
            !text.contains("secret-subject") && !text.contains("xxxx") && !text.contains("Mon Jan"),
            "no header or body bytes appear: {text}"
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

    fn crlf(text: &str) -> Vec<u8> {
        text.replace('\n', "\r\n").into_bytes()
    }

    fn with_message<T>(mbox: &[u8], read: impl FnOnce(&MboxMessage<'_>, &[u8]) -> T) -> T {
        let (directory, mailbox) = mailbox_of(mbox);
        let on_disk = fs::read(directory.path().join("block.mbox")).expect("fixture mbox is read");
        let message = mailbox.message(0).expect("the fixture holds a message");
        read(&message, &on_disk)
    }

    fn walk<'mail>(part: MimePart<'mail>, into: &mut Vec<MimePart<'mail>>) {
        into.push(part);
        for child in part.children() {
            walk(child, into);
        }
    }

    #[test]
    fn the_parts_come_in_document_order_with_each_part_once_and_embedded_parts_included() {
        for mbox in [NESTED.as_bytes().to_vec(), crlf(NESTED)] {
            let kinds = with_message(&mbox, |message, _| {
                message
                    .mime_parts()
                    .map(|part| part.kind())
                    .collect::<Vec<_>>()
            });
            assert_eq!(
                kinds,
                [
                    MimePartKind::Multipart,
                    MimePartKind::Multipart,
                    MimePartKind::Text,
                    MimePartKind::Html,
                    MimePartKind::Binary,
                    MimePartKind::Message,
                    MimePartKind::Multipart,
                    MimePartKind::Text,
                    MimePartKind::Text,
                ],
                "a container precedes its children and the embedded message's parts follow it"
            );
        }
    }

    #[test]
    fn walking_children_from_the_root_visits_the_parts_of_mime_parts_in_order() {
        with_message(NESTED.as_bytes(), |message, _| {
            let root = message
                .mime_parts()
                .next()
                .expect("the message has a root part");
            let mut walked = Vec::new();
            walk(root, &mut walked);
            assert!(
                walked.iter().copied().eq(message.mime_parts()),
                "the recursive walk and the flat walk agree on parts and order"
            );
        });
    }

    #[test]
    fn every_child_names_its_container_as_parent_and_the_root_has_none() {
        with_message(NESTED.as_bytes(), |message, _| {
            let parts: Vec<_> = message.mime_parts().collect();
            assert_eq!(
                parts.first().and_then(MimePart::parent),
                None,
                "the root has no parent"
            );
            let links: Vec<_> = parts
                .iter()
                .flat_map(|part| part.children().map(move |child| (*part, child)))
                .collect();
            assert!(
                links
                    .iter()
                    .all(|(part, child)| child.parent() == Some(*part)),
                "a child's parent is the part it was reached from"
            );
            assert_eq!(
                links.len(),
                parts.len() - 1,
                "every part but the root is some part's child"
            );
        });
    }

    #[test]
    fn the_root_of_an_embedded_message_has_the_message_part_as_parent() {
        with_message(NESTED.as_bytes(), |message, _| {
            let parts: Vec<_> = message.mime_parts().collect();
            let holder = parts[5];
            assert_eq!(
                holder.kind(),
                MimePartKind::Message,
                "the sixth part holds the message"
            );
            assert_eq!(
                holder.children().collect::<Vec<_>>(),
                [parts[6]],
                "an embedded message part has the inner root as its only child"
            );
            assert_eq!(
                parts[6].parent(),
                Some(holder),
                "the inner root points back at the holder"
            );
        });
    }

    #[test]
    fn parts_of_different_messages_are_not_equal() {
        let (_directory, mailbox) = fixture();
        let first = mailbox.message(0).expect("the first message exists");
        let second = mailbox.message(1).expect("the second message exists");
        let (one, two) = (first.mime_parts().next(), second.mime_parts().next());
        assert!(
            one.is_some() && two.is_some(),
            "both messages have a root part"
        );
        assert_ne!(
            one, two,
            "equal ids in different messages are different parts"
        );
        assert_eq!(
            one,
            first.mime_parts().next(),
            "the same part of one message is equal"
        );
    }

    fn span_texts(part: &MimePart<'_>, on_disk: &[u8]) -> SpanTexts {
        let (head, body) = (part.header_block().span(), part.body_span());
        for span in [head, body].into_iter().flatten() {
            assert_eq!(
                on_disk.get(span.range()),
                Some(span.bytes()),
                "a span indexes the same bytes in the file"
            );
        }
        let text = |span: Option<FileSpan<'_>>| {
            span.map(|found| String::from_utf8_lossy(found.bytes()).into_owned())
        };
        (text(head), text(body))
    }

    fn expected_spans(line_break: &str) -> Vec<SpanTexts> {
        NESTED_SPANS
            .iter()
            .map(|(head, body)| {
                (
                    Some(head.replace('\n', line_break)),
                    Some(body.replace('\n', line_break)),
                )
            })
            .collect()
    }

    #[test]
    fn every_part_span_is_its_literal_header_block_and_body_for_lf_and_crlf() {
        for (mbox, line_break) in [(NESTED.as_bytes().to_vec(), "\n"), (crlf(NESTED), "\r\n")] {
            let read = with_message(&mbox, |message, on_disk| {
                message
                    .mime_parts()
                    .map(|part| span_texts(&part, on_disk))
                    .collect::<Vec<_>>()
            });
            assert_eq!(
                read,
                expected_spans(line_break),
                "each header block ends with its blank line and each body stops before the line \
break that precedes the next boundary line"
            );
        }
    }

    fn rfc822_holder(encoding: &str, body: &str) -> String {
        format!(
            "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"outer\"\n\
\n\
--outer\n\
Content-Type: message/rfc822\n\
{encoding}\
\n\
{body}\n\
--outer--\n"
        )
    }

    #[test]
    fn an_embedded_message_the_parser_does_not_enter_has_no_children() {
        let base64 = "Content-Transfer-Encoding: base64\n";
        for (encoding, body, kind) in [
            ("", "no header block here", MimePartKind::Text),
            (base64, "", MimePartKind::Binary),
            (base64, "bm8gaGVhZGVyIGJsb2NrIGhlcmU=", MimePartKind::Binary),
        ] {
            let mbox = rfc822_holder(encoding, body);
            with_message(mbox.as_bytes(), |message, _| {
                let parts: Vec<_> = message.mime_parts().collect();
                assert_eq!(parts.len(), 2, "the root and the part that is not entered");
                let holder = parts[1];
                assert_eq!(
                    holder.kind(),
                    kind,
                    "{body:?} sent as {encoding:?} reads as {kind:?}"
                );
                assert_eq!(
                    holder.children().count(),
                    0,
                    "a part that is not entered has no children"
                );
                assert!(
                    holder.embedded_message().is_none(),
                    "a part that is not entered has no embedded message"
                );
            });
        }
    }

    #[test]
    fn an_empty_plain_embedded_message_is_entered_as_a_root_without_content() {
        let mbox = rfc822_holder("", "");
        with_message(mbox.as_bytes(), |message, _| {
            let parts: Vec<_> = message.mime_parts().collect();
            assert_eq!(parts.len(), 3, "the root, the holder and the empty root");
            assert_eq!(
                parts[1].kind(),
                MimePartKind::Message,
                "the parser enters an empty plain message"
            );
            assert_eq!(
                parts[1].children().collect::<Vec<_>>(),
                [parts[2]],
                "the empty root is the only child"
            );
            assert!(
                parts[1].embedded_message().is_some(),
                "an entered part has an embedded message"
            );
        });
    }

    fn encoded_parts(read: impl FnOnce(&[MimePart<'_>])) {
        with_message(ENCODED.as_bytes(), |message, _| {
            let parts: Vec<_> = message.mime_parts().collect();
            assert_eq!(
                parts.len(),
                4,
                "root, text, the message part and the decoded message's root"
            );
            assert_eq!(
                parts[2].kind(),
                MimePartKind::Message,
                "the third part holds the message"
            );
            read(&parts);
        });
    }

    #[test]
    fn the_part_holding_a_base64_message_has_both_spans() {
        encoded_parts(|parts| {
            assert!(
                parts[2].header_block().span().is_some(),
                "the holder has a header span"
            );
            assert!(parts[2].body_span().is_some(), "the holder has a body span");
        });
    }

    #[test]
    fn parts_inside_a_base64_message_have_neither_span_but_are_readable() {
        encoded_parts(|parts| {
            assert_eq!(
                parts[3].parent(),
                Some(parts[2]),
                "the decoded root is inside the holder"
            );
            assert!(
                parts[3].header_block().span().is_none(),
                "decoded bytes have no header span"
            );
            assert!(
                parts[3].body_span().is_none(),
                "decoded bytes have no body span"
            );
            assert_eq!(
                parts[3]
                    .header_block()
                    .get("subject")
                    .map(|field| field.value()),
                Some("in".into()),
                "the decoded part is still readable"
            );
        });
    }

    #[test]
    fn a_single_part_message_has_one_part_whose_spans_equal_the_messages() {
        let mbox = b"From a Mon Jan  1\nSubject: x\n\nbody\n";
        with_message(mbox, |message, _| {
            let parts: Vec<_> = message.mime_parts().collect();
            assert_eq!(
                parts.len(),
                1,
                "a message without MIME structure is one part"
            );
            assert_eq!(parts[0].kind(), MimePartKind::Text, "the root is text");
            assert_eq!(parts[0].parent(), None, "the root has no parent");
            assert_eq!(
                parts[0].children().count(),
                0,
                "a text part has no children"
            );
            assert_eq!(
                parts[0].header_block().span().map(|span| span.range()),
                message
                    .header_block()
                    .and_then(|block| block.span())
                    .map(|span| span.range()),
                "the root's header span is the message's"
            );
            assert_eq!(
                parts[0].body_span().map(|span| span.range()),
                message.body_span().map(|span| span.range()),
                "the root's body is the message's"
            );
        });
    }

    #[test]
    fn the_last_field_of_a_block_cut_short_by_a_boundary_ends_one_line_break_past_the_block() {
        for (mbox, line_break) in [(CUT_SHORT.as_bytes().to_vec(), 1), (crlf(CUT_SHORT), 2)] {
            with_message(&mbox, |message, _| {
                let part = message.mime_parts().nth(1).expect("the text part exists");
                let block_end = part
                    .header_block()
                    .span()
                    .expect("the block is stored")
                    .range()
                    .end;
                let field_end = part
                    .header_block()
                    .get("content-type")
                    .and_then(|field| field.span())
                    .expect("the field is stored")
                    .range()
                    .end;
                assert_eq!(
                    field_end,
                    block_end + line_break,
                    "the field includes the line break that the block leaves to the boundary line"
                );
            });
        }
    }

    fn parts_and_entry<T>(
        text: &str,
        read: impl FnOnce(Vec<MimePart<'_>>, &MboxMessage<'_>) -> T,
    ) -> T {
        with_message(text.as_bytes(), |message, _| {
            read(message.mime_parts().collect(), message)
        })
    }

    fn attachment_rows<'mail>(parts: &[MimePart<'mail>]) -> Vec<AttachmentRow<'mail>> {
        let attachments = parts.iter().filter(|part| part.is_attachment());
        attachments
            .map(|part| {
                let data = part.data().into_owned();
                (
                    part.filename(),
                    part.media_type(),
                    part.media_subtype(),
                    data,
                )
            })
            .collect()
    }

    fn listed_attachments<'mail>(message: &'mail MboxMessage<'_>) -> Vec<AttachmentRow<'mail>> {
        message
            .attachments()
            .map(|found| {
                let data = found.data.into_owned();
                (found.filename, found.media_type, found.media_subtype, data)
            })
            .collect()
    }

    fn inline_rows<'mail>(parts: &[MimePart<'mail>]) -> Vec<InlineRow<'mail>> {
        let inline = parts.iter().filter(|part| part.in_inline_parts());
        inline
            .map(|part| {
                let data = part.data().into_owned();
                (
                    part.filename(),
                    part.content_id(),
                    part.content_type(),
                    data,
                )
            })
            .collect()
    }

    fn listed_inline(entry: &MboxEntry) -> Vec<InlineRow<'_>> {
        entry
            .inline_parts()
            .map(|found| {
                let data = found.data().into_owned();
                let full_type = found.content_type().map(str::to_owned);
                (found.filename(), found.content_id(), full_type, data)
            })
            .collect()
    }

    #[test]
    fn attachment_and_inline_answers_match_the_message_lists_for_alternative_related_and_mixed() {
        for (text, attachments, inline) in [
            (ALTERNATIVE, 0, 0),
            (RELATED, 1, 0),
            (MIXED, 1, 0),
            (DISPOSITIONS, 1, 3),
        ] {
            parts_and_entry(text, |parts, message| {
                let entry = message.to_entry();
                let marked_attachments = attachment_rows(&parts);
                assert_eq!(
                    marked_attachments.len(),
                    attachments,
                    "{text:?} attachment count"
                );
                assert_eq!(
                    marked_attachments,
                    listed_attachments(message),
                    "is_attachment selects the attachments"
                );
                let marked_inline = inline_rows(&parts);
                assert_eq!(marked_inline.len(), inline, "{text:?} inline count");
                assert_eq!(
                    marked_inline,
                    listed_inline(&entry),
                    "in_inline_parts selects the inline parts"
                );
            });
        }
    }

    #[test]
    fn content_type_equals_the_attachment_content_type_in_lower_case() {
        for text in [MIXED, MIXED_CASE_TYPES] {
            parts_and_entry(text, |parts, message| {
                let types: Vec<_> = parts
                    .iter()
                    .filter(|part| part.is_attachment())
                    .map(MimePart::content_type)
                    .collect();
                let listed: Vec<_> = message
                    .attachments()
                    .map(|found| found.content_type())
                    .collect();
                assert_eq!(types, listed, "{text:?} content types of the attachments");
            });
        }
        parts_and_entry(MIXED_CASE_TYPES, |parts, _| {
            assert_eq!(
                parts[1].content_type().as_deref(),
                Some("application/pdf"),
                "the type is lower case"
            );
        });
    }

    #[test]
    fn content_type_without_a_subtype_is_the_top_level_type_alone() {
        parts_and_entry(TYPE_WITHOUT_SUBTYPE, |parts, _| {
            assert_eq!(parts[0].content_type().as_deref(), Some("text"));
        });
    }

    #[test]
    fn content_type_without_the_header_is_none() {
        parts_and_entry(NO_CONTENT_TYPE, |parts, _| {
            assert_eq!(parts[0].content_type(), None);
        });
    }

    #[test]
    fn data_borrows_a_seven_bit_body_and_owns_a_decoded_base64_one() {
        parts_and_entry(MIXED, |parts, _| {
            let plain = parts[1].data();
            assert!(
                matches!(plain, Cow::Borrowed(_)),
                "a body with no transfer encoding borrows from the file"
            );
            assert_eq!(&*plain, b"see attached", "the body is the stored bytes");
            let pdf = parts[2].data();
            assert!(
                matches!(pdf, Cow::Owned(_)),
                "a base64 body is decoded into new bytes"
            );
            assert_eq!(&*pdf, b"%PDF", "base64 JVBERg== decodes to %PDF");
        });
    }

    #[test]
    fn text_of_an_iso_8859_1_part_decodes_its_non_ascii_character() {
        parts_and_entry(LATIN1, |parts, _| {
            let text = parts[0].text().expect("a text part has text");
            assert_eq!(
                text.trim_end(),
                "\u{e9}t\u{e9}",
                "quoted-printable =E9 in iso-8859-1 is e with an acute accent"
            );
        });
    }

    #[test]
    fn text_is_none_for_a_binary_part_and_for_a_multipart() {
        parts_and_entry(MIXED, |parts, _| {
            assert_eq!(
                parts[0].kind(),
                MimePartKind::Multipart,
                "the root is a multipart"
            );
            assert_eq!(parts[0].text(), None, "a multipart has no text");
            assert_eq!(parts[2].kind(), MimePartKind::Binary, "the pdf is binary");
            assert_eq!(parts[2].text(), None, "a binary part has no text");
            assert!(parts[1].text().is_some(), "a text part has text");
        });
    }

    #[test]
    fn disposition_reads_each_value_in_any_case_and_is_none_without_the_header() {
        parts_and_entry(DISPOSITIONS, |parts, _| {
            let found: Vec<_> = parts.iter().map(MimePart::disposition).collect();
            assert_eq!(
                found,
                [
                    None,
                    Some(ContentDisposition::Attachment),
                    Some(ContentDisposition::Inline),
                    Some(ContentDisposition::Other("form-data")),
                    None,
                ],
                "the multipart and the last part have no header, the others are read in any case"
            );
        });
    }

    #[test]
    fn in_inline_parts_is_the_inline_parts_rule_and_not_the_disposition_header() {
        parts_and_entry(DISPOSITIONS, |parts, _| {
            let found: Vec<_> = parts.iter().map(MimePart::in_inline_parts).collect();
            assert_eq!(
                found,
                [false, false, true, true, true],
                "a part that is neither a multipart, text nor an attachment is inline whatever its \
header says"
            );
        });
    }

    #[test]
    fn content_id_is_given_without_angle_brackets() {
        parts_and_entry(RELATED, |parts, _| {
            assert_eq!(
                parts[2].content_id(),
                Some("logo@example.com"),
                "the parser removes the brackets of <logo@example.com>"
            );
            assert_eq!(
                parts[1].content_id(),
                None,
                "a part without the header has none"
            );
        });
    }
}
