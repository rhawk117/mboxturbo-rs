//! The shape of a readpst message, and how the pinned mail-parser reads its embedded message.

#[cfg(test)]
mod readpst {
    use std::fs;
    use std::path::Path;

    use mail_parser::{Message, MessageParser, MessageRef, PartKind};
    use mboxturbo::{Mailbox, MboxTurboError};

    const OUTER_BOUNDARY: &str = "--boundary-LibPST-iamunique-1804289383_-_-";
    const INNER_BOUNDARY: &str = "--boundary-LibPST-iamunique-846930886_-_-";
    const FROM_WITH_COLONS: &str = ">From \"bob@example.com\" Tue Jun 11 10:00:00 2024";
    const FROM_WITHOUT_COLON: &str = ">From \"bob@example.com\" Tue Jun 11 2024";
    const BOGUS_NAME: &str = ">From \"bob@example.com\" Tue Jun 11 10";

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
