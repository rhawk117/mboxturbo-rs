//! `MboxEntry`: an owned message that agrees with the borrowed one and outlives its mailbox.

mod fragments;

#[cfg(test)]
mod entry {
    use std::borrow::Cow;
    use std::collections::hash_map::DefaultHasher;
    use std::fs;
    use std::hash::{Hash as _, Hasher as _};
    use std::path::Path;

    use mboxturbo::message::{Address, EntryAttachment, MboxEntry};
    use mboxturbo::{Mailbox, MboxMessage, MboxTurboError};
    use proptest::prelude::*;
    use tempfile::TempDir;

    use crate::fragments::hostile_fragments;

    const NAMES: [&str; 8] = [
        "subject",
        "SUBJECT",
        "From",
        "received",
        "x.trace",
        "Message-ID",
        "date",
        "Content-Type",
    ];

    const MESSAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Received: from a\n by b\nSubject: kept\nReply-To: Ann <ann@example.com>, bob@example.com\n\
received: from c\nTo: Cy <cy@example.com>\nDate: Mon, 01 Jan 2024 12:00:00 +1300\n\nbody\n";

    const TEXT_ONLY: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Subject: t\nContent-Type: text/plain\n\nplain & simple\n";

    const HTML_ONLY: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Subject: h\nContent-Type: text/html\n\n<p>hello</p>\n";

    const ALTERNATIVE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/alternative; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nplain\n\
--B\nContent-Type: text/html\n\n<p>rich</p>\n--B--\n";

    const ATTACHMENTS: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nhi\n\
--B\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\
Content-Disposition: attachment; filename=\"a.bin\"\n\nAAEC\n\
--B\nContent-Type: text/plain\nContent-Transfer-Encoding: quoted-printable\n\
Content-Disposition: attachment; filename=\"q.txt\"\n\ncaf=C3=A9 ok\n\
--B\nContent-Type: application/pdf\nContent-ID: <logo@example.com>\n\
Content-Disposition: inline; filename=\"l.pdf\"\n\nraw\n--B--\n";

    const NESTED: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nhi\n\
--B\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=\"n.eml\"\n\n\
Subject: n\n\nhi\n--B--\n";

    const NESTED_BASE64: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nhi\n\
--B\nContent-Type: message/rfc822\nContent-Transfer-Encoding: base64\n\
Content-Disposition: attachment; filename=\"n.eml\"\n\nU3ViamVjdDogbgoKaGkK\n--B--\n";

    const INLINE_IMAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nhi\n\
--B\nContent-Type: image/png\nContent-ID: <pic@example.com>\nContent-Transfer-Encoding: base64\n\
Content-Disposition: inline; filename=\"p.png\"\n\nAAEC\n\
--B\nContent-Type: application/pdf\n\
Content-Disposition: attachment; filename=\"a.pdf\"\n\nraw\n--B--\n";

    const NESTED_INLINE_IMAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nhi\n\
--B\nContent-Type: message/rfc822\nContent-Disposition: attachment; filename=\"n.eml\"\n\n\
Subject: n\nContent-Type: multipart/mixed; boundary=\"C\"\n\n--C\nContent-Type: text/plain\n\nin\n\
--C\nContent-Type: image/png\nContent-Disposition: inline\n\
Content-Transfer-Encoding: base64\n\nAAEC\n\
--C--\n--B--\n";

    type EmailAndName = (Option<String>, Option<String>);

    type Reported = (Option<String>, Option<String>, Vec<u8>);

    fn open(contents: &[u8]) -> (TempDir, Mailbox) {
        let directory =
            tempfile::tempdir().expect("a temporary directory can be created for the fixture mbox");
        let path = directory.path().join("entry.mbox");
        fs::write(&path, contents).expect("the fixture bytes are written to the mbox");
        let mailbox = open_mailbox(&path).expect("the fixture mbox opens");
        (directory, mailbox)
    }

    fn first_entry(contents: &[u8]) -> MboxEntry {
        let (_directory, mailbox) = open(contents);
        mailbox
            .message(0)
            .expect("the fixture mbox holds a message at position 0")
            .to_entry()
    }

    fn hash_of(entry: &MboxEntry) -> u64 {
        let mut hasher = DefaultHasher::new();
        entry.hash(&mut hasher);
        hasher.finish()
    }

    fn addresses_of<'message>(
        addresses: impl Iterator<Item = Address<'message>>,
    ) -> Vec<EmailAndName> {
        addresses
            .map(|address| {
                (
                    address.email.map(str::to_owned),
                    address.name.map(str::to_owned),
                )
            })
            .collect()
    }

    fn reported_by_entry(entry: &MboxEntry) -> Vec<Reported> {
        entry
            .attachments()
            .map(|attachment| {
                (
                    attachment.filename().map(str::to_owned),
                    attachment.content_type().map(str::to_owned),
                    attachment.data().into_owned(),
                )
            })
            .collect()
    }

    fn reported_by_message(message: &MboxMessage<'_>) -> Vec<Reported> {
        message
            .attachments()
            .map(|attachment| {
                (
                    attachment.filename.map(str::to_owned),
                    attachment.content_type(),
                    attachment.data.into_owned(),
                )
            })
            .collect()
    }

    fn only_attachment(entry: &MboxEntry) -> EntryAttachment<'_> {
        let mut attachments = entry.attachments();
        let attachment = attachments.next().expect("the fixture holds an attachment");
        assert!(
            attachments.next().is_none(),
            "the fixture holds only one attachment"
        );
        attachment
    }

    fn independent_non_text_leaf_count(raw: &[u8]) -> Option<usize> {
        let stripped = if raw.starts_with(b"From ") {
            raw.splitn(2, |byte| *byte == b'\n').nth(1)?
        } else {
            raw
        };
        let parsed = mail_parser::MessageParser::new().parse(stripped)?;
        Some(
            parsed
                .root()
                .parts()
                .filter(|part| !part.is_multipart() && (part.is_attachment() || !part.is_text()))
                .count(),
        )
    }

    fn entry_agrees_with(message: &MboxMessage<'_>) -> Result<(), TestCaseError> {
        let entry = message.to_entry();
        let headers = entry.headers();
        prop_assert_eq!(headers.subject(), message.subject(), "same subject");
        prop_assert_eq!(
            headers.message_id(),
            message.message_id(),
            "same message id"
        );
        prop_assert_eq!(headers.date(), message.date(), "same date");
        prop_assert_eq!(
            addresses_of(headers.from()),
            addresses_of(message.from()),
            "same From addresses"
        );
        prop_assert_eq!(
            addresses_of(headers.to()),
            addresses_of(message.to()),
            "same To addresses"
        );
        prop_assert_eq!(
            addresses_of(headers.cc()),
            addresses_of(message.cc()),
            "same Cc addresses"
        );
        Ok(())
    }

    fn lookup_agrees_with(message: &MboxMessage<'_>) -> Result<(), TestCaseError> {
        let entry = message.to_entry();
        for name in NAMES {
            let first = message.header(name);
            prop_assert_eq!(
                entry.headers().get(name),
                first.as_deref(),
                "same first value for {}",
                name
            );
            prop_assert!(
                entry.headers().get_all(name).eq(message
                    .header_values(name)
                    .collect::<Vec<_>>()
                    .iter()
                    .map(AsRef::as_ref)),
                "same values in the same order for {}",
                name
            );
        }
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn envelope_and_addresses_equal_the_messages_on_any_input(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                entry_agrees_with(&message)?;
            }
        }

        #[test]
        fn header_lookup_in_any_case_equals_the_messages_on_any_input(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                lookup_agrees_with(&message)?;
            }
        }

        #[test]
        fn fields_list_every_header_the_message_reports_in_file_order(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                let entry = message.to_entry();
                let mut names: Vec<&str> = entry.headers().fields().map(|(name, _)| name).collect();
                names.sort_by_key(|name| name.to_ascii_lowercase());
                names.dedup_by_key(|name| name.to_ascii_lowercase());
                for name in names {
                    let listed: Vec<&str> = entry
                        .headers()
                        .fields()
                        .filter(|(written, _)| written.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value)
                        .collect();
                    let reported: Vec<String> = message
                        .header_values(name)
                        .map(Cow::into_owned)
                        .collect();
                    prop_assert_eq!(
                        listed,
                        reported,
                        "the listed values of {} are the message's, in order, none missing",
                        name
                    );
                }
            }
        }

        #[test]
        fn bodies_and_the_parse_flag_equal_the_messages_on_any_input(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                let entry = message.to_entry();
                prop_assert_eq!(entry.body().is_parsed(), message.parse(), "same parse flag");
                prop_assert!(
                    entry.body().text_bodies().eq(message.text_bodies()),
                    "same text bodies in the same order"
                );
                prop_assert!(
                    entry.body().html_bodies().eq(message.html_bodies()),
                    "same HTML bodies in the same order"
                );
            }
        }

        #[test]
        fn attachments_equal_the_messages_on_any_input(contents in hostile_fragments()) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                let entry = message.to_entry();
                prop_assert_eq!(
                    reported_by_entry(&entry),
                    reported_by_message(&message),
                    "same names, types, bytes and order"
                );
            }
        }

        #[test]
        fn every_non_text_leaf_is_in_the_attachments_or_the_inline_parts_exactly_once(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                let entry = message.to_entry();
                if let Some(expected) = independent_non_text_leaf_count(message.raw()) {
                    prop_assert_eq!(
                        entry.attachments().chain(entry.inline_parts()).count(),
                        expected,
                        "the two lists hold the parser's non-text leaves, each once"
                    );
                }
            }
        }

        #[test]
        fn the_raw_bytes_of_an_entry_are_the_messages_on_any_input(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                let entry = message.to_entry();
                prop_assert_eq!(entry.raw_bytes(), message.raw(), "same raw bytes");
                prop_assert_eq!(entry.position(), position, "same position");
            }
        }
    }

    fn bodies_agree(contents: &[u8]) {
        let (_directory, mailbox) = open(contents);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let entry = message.to_entry();
        assert!(entry.body().is_parsed(), "the fixture parses");
        assert!(
            entry.body().text_bodies().eq(message.text_bodies()),
            "same text bodies"
        );
        assert!(
            entry.body().html_bodies().eq(message.html_bodies()),
            "same HTML bodies"
        );
    }

    #[test]
    fn text_only_html_only_and_alternative_bodies_equal_the_messages() {
        for contents in [TEXT_ONLY, HTML_ONLY, ALTERNATIVE] {
            bodies_agree(contents);
        }
    }

    #[test]
    fn a_body_in_one_version_is_borrowed_there_and_converted_in_the_other() {
        let text_only = first_entry(TEXT_ONLY);
        assert!(
            text_only
                .body()
                .text_bodies()
                .all(|body| matches!(body, Cow::Borrowed(_))),
            "a text part is read as stored"
        );
        assert!(
            text_only.body().html_bodies().count() == 1
                && text_only
                    .body()
                    .html_bodies()
                    .all(|body| matches!(body, Cow::Owned(_))),
            "a text part is converted to HTML on each read"
        );
    }

    #[test]
    fn an_html_only_body_is_converted_and_a_two_version_body_is_read_as_stored() {
        let html_only = first_entry(HTML_ONLY);
        assert!(
            html_only
                .body()
                .text_bodies()
                .all(|body| matches!(body, Cow::Owned(_))),
            "an HTML part is converted to text on each read"
        );
        let both = first_entry(ALTERNATIVE);
        assert!(
            both.body()
                .text_bodies()
                .chain(both.body().html_bodies())
                .all(|body| matches!(body, Cow::Borrowed(_))),
            "each version of a two-version message is read as stored"
        );
    }

    fn message_with(header: &str, body: &[u8]) -> Vec<u8> {
        let mut contents =
            format!("From a@example.com Mon Jan  1 00:00:00 2024\n{header}\n\n").into_bytes();
        contents.extend_from_slice(body);
        contents.push(b'\n');
        contents
    }

    fn sender_of(from: &str) -> Vec<EmailAndName> {
        let entry = first_entry(&message_with(&format!("From: {from}"), b"hi"));
        addresses_of(entry.headers().from())
    }

    fn text_of(content_type: &str, body: &[u8]) -> String {
        let contents = message_with(&format!("Content-Type: {content_type}"), body);
        let text: String = first_entry(&contents).body().text_bodies().collect();
        text.trim_end().to_owned()
    }

    #[test]
    fn a_quoted_local_part_without_brackets_stays_in_the_address() {
        assert_eq!(
            sender_of(r#""john doe"@example.org"#),
            [(Some(r#""john doe"@example.org"#.to_owned()), None)],
            "mail-parser 1.0.1 read the quoted local part as a display name"
        );
    }

    #[test]
    fn a_quoted_local_part_keeps_its_backslashes() {
        assert_eq!(
            sender_of(r#"J <"a\\b"@example.org>"#),
            [(
                Some(r#""a\\b"@example.org"#.to_owned()),
                Some("J".to_owned())
            )],
            "mail-parser 1.0.1 dropped a backslash of the quoted pair"
        );
    }

    #[test]
    fn converted_html_keeps_the_space_after_an_inline_element() {
        assert_eq!(
            text_of("text/html", b"<b>Hi</b> there"),
            "Hi there",
            "mail-parser 1.0.1 joined the two words"
        );
    }

    #[test]
    fn converted_html_leaves_out_an_attribute_that_holds_an_angle_bracket() {
        assert_eq!(
            text_of("text/html", b"<a title=\"a > b\">link</a>"),
            "link",
            "mail-parser 1.0.1 ended the tag at the quoted bracket"
        );
    }

    #[test]
    fn converted_html_puts_each_block_on_its_own_line() {
        assert_eq!(
            text_of("text/html", b"<div>one</div><div>two</div>"),
            "one\ntwo",
            "mail-parser 1.0.1 joined the text of adjacent blocks"
        );
    }

    #[test]
    fn converted_html_separates_table_cells_with_a_space() {
        assert_eq!(
            text_of(
                "text/html",
                b"<table><tr><td>a</td><td>b</td></tr><tr><td>c</td><td>d</td></tr></table>"
            ),
            "a b\nc d",
            "mail-parser 1.0.1 joined the cells of a table"
        );
    }

    #[test]
    fn converted_html_ignores_line_breaks_inside_a_style_element() {
        assert_eq!(
            text_of("text/html", b"one<style>\na{}\n<br></style>two"),
            "onetwo",
            "mail-parser 1.0.1 wrote the line break of the hidden element"
        );
    }

    #[test]
    fn consecutive_iso_2022_jp_escapes_decode_without_a_replacement_character() {
        assert_eq!(
            text_of("text/plain; charset=iso-2022-jp", b"\x1b(B\x1b$B$3$s\x1b(B"),
            "\u{3053}\u{3093}",
            "mail-parser 1.0.1 decoded the superseded escape to U+FFFD"
        );
    }

    #[test]
    fn an_entry_still_answers_after_its_mailbox_is_dropped() {
        let (directory, mailbox) = open(MESSAGE);
        let entry = mailbox
            .message(0)
            .expect("the fixture holds a message")
            .to_entry();
        drop(mailbox);
        drop(directory);
        assert_eq!(entry.position(), 0, "the position is kept");
        assert_eq!(
            entry.raw_bytes(),
            MESSAGE,
            "the raw bytes include the separator line"
        );
        assert_eq!(
            entry.headers().subject(),
            Some("kept"),
            "the subject is kept"
        );
    }

    #[test]
    fn base64_quoted_printable_and_unencoded_attachments_are_decoded_on_read() {
        let entry = first_entry(ATTACHMENTS);
        let data: Vec<Cow<'_, [u8]>> = entry.attachments().map(|found| found.data()).collect();
        assert_eq!(
            data,
            [
                Cow::Borrowed(&[0_u8, 1, 2][..]),
                Cow::Borrowed("caf\u{e9} ok".as_bytes()),
                Cow::Borrowed(&b"raw"[..]),
            ],
            "each attachment is decoded by its own transfer encoding"
        );
        assert!(
            matches!(data.last(), Some(Cow::Borrowed(_))),
            "an unencoded attachment is borrowed from the entry"
        );
    }

    #[test]
    fn an_attachment_reports_its_names_content_id_and_inline_flag() {
        let entry = first_entry(ATTACHMENTS);
        let found: Vec<_> = entry
            .attachments()
            .map(|attachment| {
                (
                    attachment.filename(),
                    attachment.content_type(),
                    attachment.content_id(),
                    attachment.is_inline(),
                )
            })
            .collect();
        assert_eq!(
            found,
            [
                (Some("a.bin"), Some("application/octet-stream"), None, false),
                (Some("q.txt"), Some("text/plain"), None, false),
                (
                    Some("l.pdf"),
                    Some("application/pdf"),
                    Some("logo@example.com"),
                    true
                ),
            ],
            "names, media type, content id without brackets and the inline flag"
        );
    }

    #[test]
    fn a_nested_message_attachment_is_its_bytes_as_written() {
        let entry = first_entry(NESTED);
        assert_eq!(
            only_attachment(&entry).data(),
            Cow::Borrowed(&b"Subject: n\n\nhi"[..]),
            "a plain nested message is a range of the entry's bytes"
        );
        assert_eq!(
            only_attachment(&entry).content_type(),
            Some("message/rfc822"),
            "the nested part keeps its media type"
        );
    }

    #[test]
    fn a_base64_nested_message_attachment_is_its_decoded_bytes() {
        let entry = first_entry(NESTED_BASE64);
        let (_directory, mailbox) = open(NESTED_BASE64);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let attachment = only_attachment(&entry);
        assert_eq!(
            attachment.data().as_ref(),
            b"Subject: n\n\nhi\n",
            "the nested message is the decoded text"
        );
        assert_eq!(
            reported_by_entry(&entry),
            reported_by_message(&message),
            "the entry reports what the message reports"
        );
    }

    #[test]
    fn an_inline_image_is_an_inline_part_and_not_an_attachment() {
        let entry = first_entry(INLINE_IMAGE);
        let inline: Vec<_> = entry
            .inline_parts()
            .map(|found| (found.filename(), found.content_id(), found.is_inline()))
            .collect();
        assert_eq!(
            inline,
            [(Some("p.png"), Some("pic@example.com"), true)],
            "the inline image is listed with its names"
        );
        let attached: Vec<_> = entry.attachments().map(|found| found.filename()).collect();
        assert_eq!(attached, [Some("a.pdf")], "the image is not an attachment");
    }

    #[test]
    fn an_encoded_inline_image_is_decoded_on_each_read() {
        let entry = first_entry(INLINE_IMAGE);
        let data = entry
            .inline_parts()
            .next()
            .expect("the fixture holds an inline image")
            .data();
        assert_eq!(data.as_ref(), [0_u8, 1, 2], "base64 is decoded on read");
        assert!(matches!(data, Cow::Owned(_)), "a read decodes each time");
    }

    #[test]
    fn the_parts_of_a_nested_message_are_not_listed_as_inline_parts() {
        let entry = first_entry(NESTED_INLINE_IMAGE);
        assert_eq!(
            entry.inline_parts().count(),
            0,
            "the image inside the nested message is part of that message"
        );
        assert_eq!(
            entry.attachments().count(),
            1,
            "the nested message is one attachment"
        );
    }

    #[test]
    fn an_attachment_is_readable_after_its_mailbox_is_dropped() {
        let (directory, mailbox) = open(ATTACHMENTS);
        let entry = mailbox
            .message(0)
            .expect("the fixture holds a message")
            .to_entry();
        drop(mailbox);
        drop(directory);
        assert_eq!(
            entry.attachments().count(),
            3,
            "the attachments are kept with the entry"
        );
        assert_eq!(
            entry
                .attachments()
                .next()
                .map(|found| found.data().into_owned()),
            Some(vec![0, 1, 2]),
            "the data is decoded from the entry's own bytes"
        );
    }

    #[test]
    fn an_entry_without_attachments_lists_none() {
        assert_eq!(
            first_entry(TEXT_ONLY).attachments().count(),
            0,
            "a plain text message has no attachment"
        );
    }

    #[test]
    fn fields_keep_file_order_repeats_names_as_written_and_unfolded_values() {
        let entry = first_entry(MESSAGE);
        let fields: Vec<(&str, &str)> = entry.headers().fields().collect();
        assert_eq!(
            fields,
            [
                ("Received", "from a by b"),
                ("Subject", "kept"),
                ("Reply-To", "Ann <ann@example.com>, bob@example.com"),
                ("received", "from c"),
                ("To", "Cy <cy@example.com>"),
                ("Date", "Mon, 01 Jan 2024 12:00:00 +1300"),
            ],
            "every header appears once, in file order, with its own spelling"
        );
    }

    #[test]
    fn get_all_finds_repeated_headers_in_any_case() {
        let entry = first_entry(MESSAGE);
        let values: Vec<&str> = entry.headers().get_all("RECEIVED").collect();
        assert_eq!(
            values,
            ["from a by b", "from c"],
            "both Received lines, in order"
        );
    }

    #[test]
    fn reply_to_addresses_are_available() {
        let entry = first_entry(MESSAGE);
        assert_eq!(
            addresses_of(entry.headers().reply_to()),
            [
                (Some("ann@example.com".to_owned()), Some("Ann".to_owned())),
                (Some("bob@example.com".to_owned()), None),
            ],
            "both Reply-To mailboxes are listed"
        );
    }

    #[test]
    fn entries_with_the_same_raw_bytes_are_equal_and_hash_alike_at_different_positions() {
        let mut twice = MESSAGE.to_vec();
        twice.extend_from_slice(MESSAGE);
        let (_directory, mailbox) = open(&twice);
        let first = mailbox.message(0).expect("first message exists").to_entry();
        let second = mailbox
            .message(1)
            .expect("second message exists")
            .to_entry();
        assert_ne!(
            first.position(),
            second.position(),
            "the copies sit at different positions"
        );
        assert_eq!(first, second, "equality ignores the position");
        assert_eq!(
            hash_of(&first),
            hash_of(&second),
            "the hash ignores the position"
        );
    }

    #[test]
    fn entries_with_different_raw_bytes_differ() {
        let other = first_entry(b"From a\nSubject: kept\n\nother\n");
        let entry = first_entry(b"From a\nSubject: kept\n\nbody\n");
        assert_ne!(
            entry, other,
            "the same headers over another body are another entry"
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
