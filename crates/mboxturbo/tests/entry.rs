//! `MboxEntry`: an owned message that agrees with the borrowed one and outlives its mailbox.

mod fragments;

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::Path;

use mboxturbo::message::MboxEntry;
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

fn addresses_of<'a>(
    addresses: impl Iterator<Item = mboxturbo::message::Address<'a>>,
) -> Vec<(Option<String>, Option<String>)> {
    addresses
        .map(|address| {
            (
                address.email.map(str::to_owned),
                address.name.map(str::to_owned),
            )
        })
        .collect()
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
    fn envelope_and_addresses_equal_the_messages_on_any_input(contents in hostile_fragments()) {
        let (_directory, mailbox) = open(&contents);
        for position in 0..mailbox.len() {
            let message = mailbox.message(position).expect("a position below len() is indexed");
            entry_agrees_with(&message)?;
        }
    }

    #[test]
    fn header_lookup_in_any_case_equals_the_messages_on_any_input(contents in hostile_fragments()) {
        let (_directory, mailbox) = open(&contents);
        for position in 0..mailbox.len() {
            let message = mailbox.message(position).expect("a position below len() is indexed");
            lookup_agrees_with(&message)?;
        }
    }

    #[test]
    fn fields_list_every_header_the_message_reports_in_file_order(contents in hostile_fragments()) {
        let (_directory, mailbox) = open(&contents);
        for position in 0..mailbox.len() {
            let message = mailbox.message(position).expect("a position below len() is indexed");
            let entry = message.to_entry();
            for (name, value) in entry.headers().fields() {
                prop_assert!(
                    message.header_values(name).any(|found| found == value),
                    "the listed value of {} is one the message reports",
                    name
                );
            }
        }
    }

    #[test]
    fn the_raw_bytes_of_an_entry_are_the_messages_on_any_input(contents in hostile_fragments()) {
        let (_directory, mailbox) = open(&contents);
        for position in 0..mailbox.len() {
            let message = mailbox.message(position).expect("a position below len() is indexed");
            let entry = message.to_entry();
            prop_assert_eq!(entry.raw_bytes(), message.raw(), "same raw bytes");
            prop_assert_eq!(entry.position(), position, "same position");
        }
    }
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
    let first = mailbox.message(0).expect("first message").to_entry();
    let second = mailbox.message(1).expect("second message").to_entry();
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
