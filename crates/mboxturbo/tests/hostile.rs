//! Hostile and malformed messages: every accessor must answer without panicking.

mod fragments;

#[cfg(test)]
mod hostile {
    use std::fs;
    use std::hint::black_box;
    use std::path::Path;

    use mboxturbo::{Mailbox, MboxEntry, MboxMessage, MboxTurboError};
    use proptest::prelude::*;
    use rayon::prelude::*;
    use tempfile::TempDir;

    use crate::fragments::hostile_fragments;

    fn open(contents: &[u8]) -> (TempDir, Mailbox) {
        let directory =
            tempfile::tempdir().expect("a temporary directory can be created for the fixture mbox");
        let path = directory.path().join("hostile.mbox");
        fs::write(&path, contents).expect("the hostile bytes are written to the fixture mbox");
        let mailbox = open_mailbox(&path)
            .expect("the hostile mbox opens, since malformed messages are not an open error");
        (directory, mailbox)
    }

    fn exercise(message: &MboxMessage<'_>) {
        let _envelope = black_box((message.subject(), message.message_id(), message.date()));
        let _headers = black_box((
            message.header("received"),
            message.header_values("x.trace").count(),
        ));
        let _addresses = black_box(
            message
                .from()
                .chain(message.to())
                .chain(message.cc())
                .count(),
        );
        let _bodies = black_box(message.text_bodies().chain(message.html_bodies()).count());
        for attachment in message.attachments() {
            let _attachment =
                black_box((attachment.data.len(), attachment.content_type().is_some()));
        }
        let _raw = black_box(message.raw());
    }

    fn only_message(mailbox: &Mailbox) -> MboxMessage<'_> {
        mailbox
            .message(0)
            .expect("the fixture mbox holds a message at position 0")
    }

    #[test]
    fn a_received_header_whose_folded_line_is_blank_still_parses() {
        for contents in [
            &b"From a\nSubject: s\nReceived:\n\t"[..],
            b"From a\nSubject: s\nReceived: from x;\n\t",
        ] {
            let (_directory, mailbox) = open(contents);
            let message = only_message(&mailbox);
            assert_eq!(
                message.subject(),
                Some("s"),
                "mail-parser 0.11.2 panicked here"
            );
            exercise(&message);
        }
    }

    #[test]
    fn a_nested_message_without_headers_is_one_attachment_holding_its_body() {
        let (_directory, mailbox) =
            open(b"From a\nContent-Type: message/rfc822\n\nno headers here\n");
        let message = only_message(&mailbox);
        exercise(&message);
        let attachments: Vec<Vec<u8>> = message
            .attachments()
            .map(|attachment| attachment.data.to_vec())
            .collect();
        assert_eq!(
            attachments,
            [b"no headers here
"
            .to_vec()],
            "the header-less nested message is one attachment holding its body bytes"
        );
    }

    #[test]
    fn zones_past_twelve_hours_keep_their_offset_and_instant() {
        let (_directory, mailbox) =
            open(b"From a\nDate: Mon, 01 Jan 2024 12:00:00 +1300 (NZDT)\nSubject: s\n\nbody\n");
        let message = only_message(&mailbox);
        assert_eq!(
            message
                .date()
                .map(|stamp| (stamp.unix_seconds, stamp.offset_minutes)),
            Some((1_704_063_600_i64, 780_i32)),
            "12:00 at +1300 is 23:00 UTC the day before"
        );
    }

    #[test]
    fn header_names_with_dots_are_found() {
        let (_directory, mailbox) = open(b"From a\nX.Trace: route\nSubject: s\n\nbody\n");
        let message = only_message(&mailbox);
        assert_eq!(
            message.header("x.trace").as_deref(),
            Some("route"),
            "a header name containing a dot is matched case-insensitively"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn every_accessor_answers_on_any_input(contents in hostile_fragments()) {
            let (_directory, mailbox) = open(&contents);
            for position in 0..mailbox.len() {
                let message = mailbox.message(position).expect("a position below len() is indexed");
                exercise(&message);
                let before = message.subject().map(str::to_owned);
                let parsed = message.parse();
                prop_assert_eq!(
                    message.subject(),
                    before.as_deref(),
                    "a full parse leaves the subject unchanged (parse() is true if a MIME part was \
                     found, false if none was found or a parser panic was contained: {})",
                    parsed
                );
            }
        }

        #[test]
        fn entries_made_in_parallel_flag_exactly_the_unparsed_positions(
            contents in hostile_fragments()
        ) {
            let (_directory, mailbox) = open(&contents);
            let entries: Vec<MboxEntry> = (0..mailbox.len())
                .into_par_iter()
                .map(|position| {
                    mailbox
                        .message(position)
                        .expect("a position below len() is indexed")
                        .to_entry()
                })
                .collect();
            prop_assert_eq!(entries.len(), mailbox.len(), "one entry per message");
            let positions: Vec<usize> = entries.iter().map(MboxEntry::position).collect();
            prop_assert_eq!(
                positions,
                (0..mailbox.len()).collect::<Vec<_>>(),
                "entries come back in position order"
            );
            let unparsed: Vec<usize> = entries
                .iter()
                .filter(|entry| !entry.body().is_parsed())
                .map(MboxEntry::position)
                .collect();
            let failed: Vec<usize> = (0..mailbox.len())
                .filter(|&position| {
                    !mailbox
                        .message(position)
                        .expect("a position below len() is indexed")
                        .parse()
                })
                .collect();
            prop_assert_eq!(
                unparsed,
                failed,
                "the unparsed entries are exactly the messages whose parse is false"
            );
        }
    }

    #[test]
    fn a_bare_separator_line_makes_an_unparsed_entry() {
        let (_directory, mailbox) = open(b"From a\nSubject: s\n\nbody\nFrom b\n");
        let parsed: Vec<bool> = (0..mailbox.len())
            .map(|position| {
                mailbox
                    .message(position)
                    .expect("a position below len() is indexed")
                    .to_entry()
                    .body()
                    .is_parsed()
            })
            .collect();
        assert_eq!(
            parsed,
            [true, false],
            "a headed message parses and a bare separator line does not, so the flag is not vacuous"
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
