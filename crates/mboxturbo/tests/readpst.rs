//! The shape of a readpst message, and how the pinned mail-parser reads its embedded message.

#[cfg(test)]
mod readpst {
    use std::borrow::Cow;
    use std::fs;
    use std::path::Path;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use mail_parser::{Message, MessageParser, MessageRef, PartKind};
    use mboxturbo::{
        EmbeddedMessage, FileSpan, Mailbox, MboxMessage, MboxTurboError, MimePart, MimePartKind,
    };

    const OUTER_BOUNDARY: &str = "--boundary-LibPST-iamunique-1804289383_-_-";
    const INNER_BOUNDARY: &str = "--boundary-LibPST-iamunique-846930886_-_-";
    const FROM_WITH_COLONS: &str = ">From \"bob@example.com\" Tue Jun 11 10:00:00 2024";
    const FROM_WITHOUT_COLON: &str = ">From \"bob@example.com\" Tue Jun 11 2024";
    const BOGUS_NAME: &str = ">From \"bob@example.com\" Tue Jun 11 10";

    const EMBEDDED_NAMES: [&str; 6] = [
        "From",
        "Subject",
        "To",
        "Date",
        "MIME-Version",
        "Content-Type",
    ];

    const VARIANTS: [(&str, &str); 2] = [
        (FROM_WITH_COLONS, "Tue Jun 11 10:00:00 2024"),
        (FROM_WITHOUT_COLON, "Tue Jun 11 2024"),
    ];

    const NESTED: &str = "From jane Tue Jun 11 2024\nFrom: Jane <jane@example.com>\n\
Subject: Outer\nContent-Type: multipart/mixed; boundary=\"out\"\n\n--out\n\
Content-Type: message/rfc822\n\n>From \"bob@example.com\" Tue Jun 11 2024\n\
From: Bob <bob@example.com>\nSubject: Middle\nContent-Type: multipart/mixed; boundary=\"mid\"\n\n\
--mid\nContent-Type: message/rfc822\n\n>From \"carol@example.com\" Wed Jun 12 2024\n\
From: Carol <carol@example.com>\nSubject: Innermost\n\ninnermost text\n\n--mid--\n\n--out--\n";

    fn attachment(boundary: &str) -> String {
        format!(
            "\n--{boundary}\nContent-Type: application/rtf\nContent-Transfer-Encoding: base64\n\
Content-Disposition: attachment; \n        filename*=utf-8''rtf-body.rtf;\n        \
filename=\"rtf-body.rtf\"\n\ne1xydGYxfQ==\n\n"
        )
    }

    fn embedded(from_line: &str) -> String {
        let boundary = INNER_BOUNDARY;
        format!(
            "{from_line}\nFrom: Bob <bob@example.com>\nSubject: Inner subject\n\
To: jane@example.com\nDate: Tue, 11 Jun 2024 10:00:00 +0000\n\
MIME-Version: 1.0\nContent-Type: multipart/mixed;\n\tboundary=\"{boundary}\"\n\n\
\n--{boundary}\nContent-Type: text/plain\n\ninner text\n{}\n--{boundary}--\n",
            attachment(boundary)
        )
    }

    fn fixture(from_line: &str) -> String {
        let boundary = OUTER_BOUNDARY;
        format!(
            "From \"jane@example.com\" Tue Jun 11 10:00:00 2024\n\
From: Jane <jane@example.com>\nSubject: Outer subject\nTo: bob@example.com\n\
Date: Tue, 11 Jun 2024 10:00:00 +0000\nStatus: RO\n\
X-libpst-forensic-sender: /O=EXAMPLE/OU=US/CN=RECIPIENTS/CN=JANE\n\
X-libpst-forensic-bcc: carol@example.com\n\
MIME-Version: 1.0\nContent-Type: multipart/mixed;\n\tboundary=\"{boundary}\"\n\n\
\n--{boundary}\nContent-Type: text/plain\n\nouter text\n{}\
\n--{boundary}\nContent-Type: message/rfc822\n\n{}\n--{boundary}--\n\n",
            attachment(boundary),
            embedded(from_line)
        )
    }

    fn embedded_of<'bytes>(outer: &'bytes Message<'bytes>) -> MessageRef<'bytes> {
        outer
            .parts()
            .find_map(|part| {
                let PartKind::Message(message) = part.kind() else {
                    return None;
                };
                Some(message)
            })
            .expect("the fixture holds an embedded message part")
    }

    fn first_header_of(from_line: &str) -> (String, Option<String>) {
        let bytes = fixture(from_line).into_bytes();
        let outer = MessageParser::default()
            .parse(&bytes)
            .expect("the fixture parses as a message");
        let embedded = embedded_of(&outer);
        let headers = embedded.headers();
        let first = headers
            .iter()
            .next()
            .expect("the embedded message has headers");
        let value = first.value().as_text().map(str::to_owned);
        (first.name().as_str().to_owned(), value)
    }

    #[test]
    fn the_fixture_is_one_message_in_a_mailbox() {
        let directory = tempfile::tempdir().expect("a temporary directory is created");
        let path = directory.path().join("readpst.mbox");
        fs::write(&path, fixture(FROM_WITH_COLONS)).expect("the fixture is written");
        let mailbox = open_mailbox(&path).expect("the fixture mbox opens");
        assert_eq!(
            mailbox.len(),
            1,
            "the quoted >From line must not split the embedded message into a second mbox message"
        );
    }

    #[test]
    fn the_embedded_message_keeps_its_own_subject_sender_and_date() {
        let bytes = fixture(FROM_WITH_COLONS).into_bytes();
        let outer = MessageParser::default()
            .parse(&bytes)
            .expect("the fixture parses as a message");
        let message = embedded_of(&outer);
        assert_eq!(
            message.subject(),
            Some("Inner subject"),
            "mail-parser 1.0.1 gives the embedded message its own subject, not the outer one"
        );
        let sender = message
            .from()
            .and_then(|from| from.first())
            .and_then(|mailbox| mailbox.address());
        assert_eq!(
            sender,
            Some("bob@example.com"),
            "mail-parser 1.0.1 gives the embedded message its own sender"
        );
        assert_eq!(
            message.date().map(|date| date.to_rfc3339()),
            Some("2024-06-11T10:00:00Z".to_owned()),
            "mail-parser 1.0.1 gives the embedded message its own date"
        );
    }

    #[test]
    fn the_embedded_message_keeps_its_own_parts() {
        let bytes = fixture(FROM_WITH_COLONS).into_bytes();
        let outer = MessageParser::default()
            .parse(&bytes)
            .expect("the fixture parses as a message");
        let message = embedded_of(&outer);
        assert_eq!(
            message.parts().count(),
            3,
            "mail-parser 1.0.1 yields the root, the text and the rtf attachment of the embedded \
             message"
        );
        let names: Vec<_> = message
            .attachments()
            .map(|part| part.attachment_name())
            .collect();
        assert_eq!(
            names,
            [Some("rtf-body.rtf")],
            "the embedded message's own attachment is rtf-body.rtf, not the outer one's"
        );
    }

    #[test]
    fn a_quoted_from_line_with_colons_becomes_one_bogus_first_header() {
        assert_eq!(
            first_header_of(FROM_WITH_COLONS),
            (BOGUS_NAME.to_owned(), Some("00:00 2024".to_owned())),
            "mail-parser 1.0.1 reads the >From line as one header split at its first colon; \
             if this changed, the first header of the embedded message is no longer that one"
        );
    }

    #[test]
    fn a_quoted_from_line_without_a_colon_leaves_no_header() {
        assert_eq!(
            first_header_of(FROM_WITHOUT_COLON).0,
            "From",
            "mail-parser 1.0.1 skips a colon-free >From line; if a header now appears for it, \
             the first header is no longer From"
        );
    }

    fn mailbox_of(text: &str) -> (tempfile::TempDir, Mailbox) {
        let directory = tempfile::tempdir().expect("a temporary directory is created");
        let path = directory.path().join("readpst.mbox");
        fs::write(&path, text).expect("the fixture is written");
        let mailbox = open_mailbox(&path).expect("the fixture mbox opens");
        (directory, mailbox)
    }

    fn only_message(mailbox: &Mailbox) -> MboxMessage<'_> {
        mailbox.message(0).expect("the fixture holds one message")
    }

    fn embedded_in<'message>(message: &'message MboxMessage<'_>) -> EmbeddedMessage<'message> {
        message
            .mime_parts()
            .find_map(|part| part.embedded_message())
            .expect("the fixture holds an embedded message")
    }

    fn encoded_fixture(from_line: &str) -> String {
        let encoded = STANDARD.encode(embedded(from_line).as_bytes());
        format!(
            "From \"jane@example.com\" Tue Jun 11 10:00:00 2024\nFrom: Jane <jane@example.com>\n\
Subject: Outer subject\nContent-Type: multipart/mixed; boundary=\"out\"\n\n--out\n\
Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\n{encoded}\n--out--\n"
        )
    }

    fn names_of(block: &mboxturbo::HeaderBlock<'_>) -> Vec<String> {
        block
            .fields()
            .map(|field| field.name().into_owned())
            .collect()
    }

    #[test]
    fn both_readpst_variants_report_the_sender_and_date_of_the_from_line() {
        for (line, date) in VARIANTS {
            let (_directory, mailbox) = mailbox_of(&fixture(line));
            let message = only_message(&mailbox);
            let from_line = embedded_in(&message)
                .from_line()
                .expect("the embedded message starts with a >From line");
            assert_eq!(
                from_line.sender(),
                "bob@example.com",
                "the quoted sender of {line:?} is read without its quotes"
            );
            assert_eq!(
                from_line.date().as_deref(),
                Some(date),
                "the date of {line:?} is the text as written"
            );
        }
    }

    #[test]
    fn the_header_block_starts_at_the_first_real_header_right_after_the_from_line() {
        for (line, _) in VARIANTS {
            let (_directory, mailbox) = mailbox_of(&fixture(line));
            let message = only_message(&mailbox);
            let embedded = embedded_in(&message);
            let block = embedded.header_block();
            let first = block.fields().next().expect("the block has fields");
            assert_eq!(
                (first.name().into_owned(), first.value().into_owned()),
                ("From".to_owned(), "Bob <bob@example.com>".to_owned()),
                "the first field of {line:?} is the real From header, not the >From line"
            );
            let line_span = embedded.from_line().and_then(|from| from.span());
            assert_eq!(
                block.span().map(|span| span.range().start),
                line_span.map(|span| span.range().end),
                "the block begins where the >From line of {line:?} ends"
            );
        }
    }

    fn three_spans<'file>(
        embedded: &EmbeddedMessage<'file>,
    ) -> (FileSpan<'file>, FileSpan<'file>, FileSpan<'file>) {
        let root = embedded
            .mime_parts()
            .next()
            .expect("the message has a root");
        let (Some(from_span), Some(block_span), Some(body_span)) = (
            embedded.from_line().and_then(|line| line.span()),
            embedded.header_block().span(),
            root.body_span(),
        ) else {
            panic!("all three spans have a place in the file");
        };
        (from_span, block_span, body_span)
    }

    #[test]
    fn the_from_line_the_block_and_the_body_cover_the_embedded_bytes_in_the_file() {
        for (line, _) in VARIANTS {
            let text = fixture(line);
            let (_directory, mailbox) = mailbox_of(&text);
            let message = only_message(&mailbox);
            let (from_span, block_span, body_span) = three_spans(&embedded_in(&message));
            assert!(
                from_span.range().end == block_span.range().start
                    && block_span.range().end == body_span.range().start,
                "the three spans of {line:?} follow one another with no gap"
            );
            let range = from_span.range().start..body_span.range().end;
            assert!(
                embedded(line).as_bytes().starts_with(&message.raw()[range]),
                "the three spans of {line:?} are the embedded bytes as stored"
            );
        }
    }

    #[test]
    fn no_part_lists_a_field_whose_name_starts_with_a_quote_marker() {
        for (line, _) in VARIANTS {
            let (_directory, mailbox) = mailbox_of(&fixture(line));
            let message = only_message(&mailbox);
            let embedded = embedded_in(&message);
            for part in message.mime_parts().chain(embedded.mime_parts()) {
                let block = part.header_block();
                assert!(
                    names_of(&block).iter().all(|name| !name.starts_with('>')),
                    "no field of {line:?} is called like the >From line"
                );
                assert!(
                    block.get(BOGUS_NAME).is_none() && block.get_all(BOGUS_NAME).next().is_none(),
                    "a lookup of the bogus name finds nothing for {line:?}"
                );
            }
        }
    }

    #[test]
    fn the_root_part_of_the_embedded_message_agrees_with_the_embedded_message() {
        let (_directory, mailbox) = mailbox_of(&fixture(FROM_WITH_COLONS));
        let message = only_message(&mailbox);
        let embedded = embedded_in(&message);
        let root = embedded
            .mime_parts()
            .next()
            .expect("the message has a root");
        assert_eq!(
            names_of(&root.header_block()),
            names_of(&embedded.header_block()),
            "both views of the embedded header block list the same fields"
        );
        assert_eq!(
            root.header_block().span().map(|span| span.range()),
            embedded.header_block().span().map(|span| span.range()),
            "both views of the embedded header block start at the same byte"
        );
    }

    #[test]
    fn an_embedded_message_without_the_line_has_no_from_line_and_all_its_headers() {
        let text = fixture(FROM_WITH_COLONS).replace(&format!("{FROM_WITH_COLONS}\n"), "");
        let (_directory, mailbox) = mailbox_of(&text);
        let message = only_message(&mailbox);
        let embedded = embedded_in(&message);
        assert!(
            embedded.from_line().is_none(),
            "an embedded message that starts with a header has no From line"
        );
        assert_eq!(
            names_of(&embedded.header_block()),
            EMBEDDED_NAMES,
            "every header of the embedded message is listed"
        );
        let start = text
            .find("From: Bob")
            .expect("the fixture holds the embedded From");
        assert_eq!(
            embedded
                .header_block()
                .span()
                .map(|span| span.range().start),
            Some(start),
            "the block starts at the first byte of the embedded message"
        );
    }

    #[test]
    fn a_from_header_with_a_space_before_its_colon_is_not_taken_for_a_from_line() {
        let (_directory, mailbox) = mailbox_of(&encoded_fixture("From : bob@example.com"));
        let message = only_message(&mailbox);
        let embedded = embedded_in(&message);
        assert!(
            embedded.from_line().is_none(),
            "only a line starting with >From  is the mbox line; From : is a legal obsolete header"
        );
        let values: Vec<_> = embedded
            .header_block()
            .get_all("from")
            .map(|field| field.value().into_owned())
            .collect();
        assert_eq!(
            values,
            ["bob@example.com", "Bob <bob@example.com>"],
            "the obsolete From header stays in the block next to the real one"
        );
    }

    #[test]
    fn crlf_line_breaks_are_kept_in_the_from_line_and_the_block_still_starts_after_it() {
        for (line, date) in VARIANTS {
            let text = fixture(line).replace('\n', "\r\n");
            let (_directory, mailbox) = mailbox_of(&text);
            let message = only_message(&mailbox);
            let embedded = embedded_in(&message);
            let from_line = embedded.from_line().expect("the >From line is found");
            assert_eq!(
                from_line.date().as_deref(),
                Some(date),
                "the date of {line:?} loses its CRLF"
            );
            let span = from_line.span().expect("a stored line has a span");
            assert!(
                span.bytes().ends_with(b"\r\n"),
                "the span of the CRLF line keeps its break"
            );
            assert_eq!(
                names_of(&embedded.header_block())
                    .first()
                    .map(String::as_str),
                Some("From"),
                "the CRLF block starts at the real From header"
            );
        }
    }

    #[test]
    fn a_base64_embedded_message_reports_its_from_line_without_a_span() {
        for (line, date) in VARIANTS {
            let (_directory, mailbox) = mailbox_of(&encoded_fixture(line));
            let message = only_message(&mailbox);
            let embedded = embedded_in(&message);
            let from_line = embedded
                .from_line()
                .expect("the decoded message has a line");
            assert_eq!(
                (
                    from_line.sender().into_owned(),
                    from_line.date().map(Cow::into_owned)
                ),
                ("bob@example.com".to_owned(), Some(date.to_owned())),
                "sender and date of {line:?} are read from the decoded bytes"
            );
            assert!(
                from_line.span().is_none() && embedded.header_block().span().is_none(),
                "decoded bytes have no place in the file"
            );
        }
    }

    #[test]
    fn a_base64_embedded_message_keeps_the_from_line_in_the_attachment_data() {
        for (line, _) in VARIANTS {
            let (_directory, mailbox) = mailbox_of(&encoded_fixture(line));
            let message = only_message(&mailbox);
            let holder = message
                .mime_parts()
                .find(|part| part.kind() == MimePartKind::Message)
                .expect("the fixture holds a message part");
            let expected = embedded(line);
            assert_eq!(
                holder.data().as_ref(),
                expected.as_bytes(),
                "the holding part data is the whole decoded embedded message, >From line included"
            );
            assert!(
                message
                    .attachments()
                    .any(|attachment| attachment.data.as_ref() == expected.as_bytes()),
                "the attachment is the whole decoded embedded message, >From line included"
            );
        }
    }

    #[test]
    fn the_data_and_body_span_of_the_holding_part_keep_the_from_line() {
        let (_directory, mailbox) = mailbox_of(&fixture(FROM_WITH_COLONS));
        let message = only_message(&mailbox);
        let holder = message
            .mime_parts()
            .find(|part| part.kind() == MimePartKind::Message)
            .expect("the fixture holds a message part");
        let expected = embedded(FROM_WITH_COLONS);
        assert_eq!(
            holder.data().as_ref(),
            expected.as_bytes(),
            "the exported bytes are the whole embedded message, >From line included; its own final \
line break stays because the parser drops only the one before the closing boundary"
        );
        assert!(
            holder
                .body_span()
                .is_some_and(|span| span.bytes().starts_with(FROM_WITH_COLONS.as_bytes())),
            "the body of the holding part begins with the >From line"
        );
    }

    #[test]
    fn the_embedded_parts_are_the_tail_of_the_message_parts_they_cover() {
        let (_directory, mailbox) = mailbox_of(&fixture(FROM_WITH_COLONS));
        let message = only_message(&mailbox);
        let all: Vec<MimePart<'_>> = message.mime_parts().collect();
        let own: Vec<MimePart<'_>> = embedded_in(&message).mime_parts().collect();
        assert_eq!(own.len(), 3, "the root, the text and the rtf attachment");
        let first = all.len() - own.len();
        assert_eq!(
            all[first..],
            own[..],
            "the embedded walk equals the matching end of the message walk"
        );
        assert_eq!(
            all[first - 1].kind(),
            MimePartKind::Message,
            "the part before them is the one holding the message"
        );
    }

    fn innermost_of<'message>(middle: &EmbeddedMessage<'message>) -> EmbeddedMessage<'message> {
        middle
            .mime_parts()
            .find_map(|part| part.embedded_message())
            .expect("the middle message holds a message")
    }

    #[test]
    fn a_message_embedded_in_an_embedded_message_has_its_own_line_and_parts() {
        let (_directory, mailbox) = mailbox_of(NESTED);
        let message = only_message(&mailbox);
        let middle = embedded_in(&message);
        assert_eq!(
            middle.from_line().map(|line| line.sender().into_owned()),
            Some("bob@example.com".to_owned()),
            "the middle message has its own line"
        );
        let innermost = innermost_of(&middle);
        assert_eq!(
            innermost.from_line().map(|line| line.sender().into_owned()),
            Some("carol@example.com".to_owned()),
            "the innermost message has its own line"
        );
        assert_eq!(
            names_of(&innermost.header_block()),
            ["From", "Subject"],
            "the innermost block lists its real headers only"
        );
    }

    #[test]
    fn the_walk_of_a_message_embedded_deeper_is_a_tail_of_every_walk_above_it() {
        let (_directory, mailbox) = mailbox_of(NESTED);
        let message = only_message(&mailbox);
        let middle = embedded_in(&message);
        let innermost = innermost_of(&middle);
        assert_eq!(
            middle.mime_parts().count(),
            3,
            "the middle walk holds its root, the part holding the innermost message and that \
             message's root"
        );
        let all: Vec<_> = message.mime_parts().collect();
        let inner_parts: Vec<_> = innermost.mime_parts().collect();
        assert_eq!(
            all[all.len() - inner_parts.len()..],
            inner_parts[..],
            "the innermost walk is the tail of the whole walk"
        );
    }

    #[test]
    fn only_a_message_part_has_an_embedded_message() {
        let (_directory, mailbox) = mailbox_of(&fixture(FROM_WITH_COLONS));
        let message = only_message(&mailbox);
        let embedded = embedded_in(&message);
        for part in message.mime_parts().chain(embedded.mime_parts()) {
            assert_eq!(
                part.embedded_message().is_some(),
                part.kind() == MimePartKind::Message,
                "a {:?} part has an embedded message only when it is a message part",
                part.kind()
            );
        }
        let text = message
            .mime_parts()
            .find(|part| part.kind() == MimePartKind::Text)
            .expect("the fixture holds a text part");
        assert!(
            text.embedded_message().is_none(),
            "a text part holds no message"
        );
    }

    #[test]
    fn the_outermost_header_block_still_equals_the_header_values_of_the_message() {
        let (_directory, mailbox) = mailbox_of(&fixture(FROM_WITH_COLONS));
        let message = only_message(&mailbox);
        let block = message.header_block().expect("the fixture parses");
        for field in block.fields() {
            let name = field.name();
            let expected: Vec<_> = message.header_values(&name).collect();
            let seen: Vec<_> = block.get_all(&name).map(|found| found.value()).collect();
            assert_eq!(
                seen, expected,
                "the block agrees with header_values for {name}"
            );
        }
        assert!(
            message.from_line().is_some() && block.fields().count() == 9,
            "the outer block keeps all its nine fields"
        );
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
}
