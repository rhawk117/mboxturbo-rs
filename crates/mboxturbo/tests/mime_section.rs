//! IMAP section numbers: what a walk prints, what parses back, and what the lookup finds.

#[cfg(test)]
mod mime_section {
    use std::fs;
    use std::hint::black_box;
    use std::iter::repeat_with;
    use std::path::Path;
    use std::sync::{Mutex, PoisonError};
    use std::time::Instant;

    use mboxturbo::{Mailbox, MboxMessage, MboxTurboError, MimeSection, MimeSectionError};
    use proptest::prelude::*;

    const RFC_TREE: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"one\"\n\
\n\
--one\n\
Content-Type: text/plain\n\
\n\
one\n\
--one\n\
Content-Type: application/octet-stream\n\
\n\
two\n\
--one\n\
Content-Type: message/rfc822\n\
\n\
Subject: three\n\
Content-Type: multipart/mixed; boundary=\"three\"\n\
\n\
--three\n\
Content-Type: text/plain\n\
\n\
three one\n\
--three\n\
Content-Type: application/octet-stream\n\
\n\
three two\n\
--three--\n\
--one\n\
Content-Type: multipart/mixed; boundary=\"four\"\n\
\n\
--four\n\
Content-Type: image/gif\n\
\n\
GIF\n\
--four\n\
Content-Type: message/rfc822\n\
\n\
Subject: four two\n\
Content-Type: multipart/mixed; boundary=\"inner\"\n\
\n\
--inner\n\
Content-Type: text/plain\n\
\n\
four two one\n\
--inner\n\
Content-Type: multipart/alternative; boundary=\"alt\"\n\
\n\
--alt\n\
Content-Type: text/plain\n\
\n\
plain\n\
--alt\n\
Content-Type: text/richtext\n\
\n\
rich\n\
--alt--\n\
--inner--\n\
--four--\n\
--one--\n";

    const SINGLE_PART: &str = "From a Mon Jan  1 00:00:00 2024\nContent-Type: text/plain\n\nhi\n";

    const EMBEDDED_SINGLE_PART: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: multipart/mixed; boundary=\"one\"\n\
\n\
--one\n\
Content-Type: text/plain\n\
\n\
one\n\
--one\n\
Content-Type: application/octet-stream\n\
\n\
two\n\
--one\n\
Content-Type: message/rfc822\n\
\n\
Subject: three\n\
Content-Type: text/plain\n\
\n\
inner\n\
--one--\n";

    const OUTERMOST_MESSAGE: &str = "From a Mon Jan  1 00:00:00 2024\n\
Content-Type: message/rfc822\n\
\n\
Subject: inner\n\
Content-Type: text/plain\n\
\n\
inner\n";

    const FLAT_CHILD: &str = "--B\nContent-Type: text/plain\n\nx\n";
    const WRAPPED_CHILD: &str = "--B\nContent-Type: multipart/mixed; boundary=\"C\"\n\n\
--C\nContent-Type: text/plain\n\nx\n--C--\n";
    const LARGE_ROOT: &str =
        "From a Mon Jan  1 00:00:00 2024\nContent-Type: multipart/mixed; boundary=\"B\"\n\n";
    const LARGE_CHILDREN: usize = 9_990;
    const LARGE_WRAPPED_CHILDREN: usize = 4_990;
    const SMALL_CHILDREN: usize = 100;
    const SMALL_WRAPPED_CHILDREN: usize = 50;
    const SAMPLE_STEP: usize = 97;
    const MAX_RATIO: u128 = 8;
    const RUNS: usize = 15;

    /// Timings share the machine, so one test at a time runs its measurements.
    static TIMING: Mutex<()> = Mutex::new(());

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
    )]
    #[expect(
        clippy::result_large_err,
        reason = "the helper forwards the open error unchanged"
    )]
    fn open_mailbox(path: &Path) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
        unsafe { Mailbox::open(path) }
    }

    fn mailbox_of(mbox: &str) -> (tempfile::TempDir, Mailbox) {
        let directory = tempfile::tempdir().expect("temp directory is created");
        let path = directory.path().join("sections.mbox");
        fs::write(&path, mbox).expect("fixture mbox is written");
        let mailbox = open_mailbox(&path).expect("fixture mbox opens");
        (directory, mailbox)
    }

    fn large(child: &str, children: usize) -> String {
        format!("{LARGE_ROOT}{}--B--\n", child.repeat(children))
    }

    fn numbered(message: &MboxMessage<'_>) -> Vec<(Option<String>, String)> {
        message
            .mime_parts()
            .map(|part| {
                let media = format!(
                    "{}/{}",
                    part.media_type().unwrap_or("text"),
                    part.media_subtype().unwrap_or("plain")
                );
                (part.section().map(|section| section.to_string()), media)
            })
            .collect()
    }

    fn expected(rows: &[(Option<&str>, &str)]) -> Vec<(Option<String>, String)> {
        rows.iter()
            .map(|(section, media)| (section.map(str::to_owned), (*media).to_owned()))
            .collect()
    }

    fn numbering_of(mbox: &str) -> Vec<(Option<String>, String)> {
        let (_directory, mailbox) = mailbox_of(mbox);
        let message = mailbox.message(0).expect("the fixture holds a message");
        numbered(&message)
    }

    fn assert_round_trip(mbox: &str, every: usize) -> usize {
        let (_directory, mailbox) = mailbox_of(mbox);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let numbered: Vec<_> = message
            .mime_parts()
            .step_by(every)
            .filter_map(|part| part.section().map(|section| (part, section)))
            .collect();
        for (part, section) in &numbered {
            let parsed: MimeSection = section
                .to_string()
                .parse()
                .expect("a printed section parses");
            assert_eq!(&parsed, section, "printing and parsing keep the section");
            assert_eq!(
                message.mime_part(&parsed).as_ref(),
                Some(part),
                "the lookup of {section} finds the part that printed it"
            );
        }
        numbered.len()
    }

    #[test]
    fn the_rfc_3501_example_tree_is_numbered_as_the_rfc_shows() {
        assert_eq!(
            numbering_of(RFC_TREE),
            expected(&[
                (None, "multipart/mixed"),
                (Some("1"), "text/plain"),
                (Some("2"), "application/octet-stream"),
                (Some("3"), "message/rfc822"),
                (None, "multipart/mixed"),
                (Some("3.1"), "text/plain"),
                (Some("3.2"), "application/octet-stream"),
                (Some("4"), "multipart/mixed"),
                (Some("4.1"), "image/gif"),
                (Some("4.2"), "message/rfc822"),
                (None, "multipart/mixed"),
                (Some("4.2.1"), "text/plain"),
                (Some("4.2.2"), "multipart/alternative"),
                (Some("4.2.2.1"), "text/plain"),
                (Some("4.2.2.2"), "text/richtext"),
            ]),
            "RFC 3501 section 6.4.5 shows these numbers for this tree"
        );
    }

    #[test]
    fn a_single_part_message_is_section_1() {
        assert_eq!(
            numbering_of(SINGLE_PART),
            expected(&[(Some("1"), "text/plain")]),
            "a root that is not a multipart is part 1"
        );
    }

    #[test]
    fn an_embedded_single_part_message_is_numbered_from_its_holder() {
        assert_eq!(
            numbering_of(EMBEDDED_SINGLE_PART),
            expected(&[
                (None, "multipart/mixed"),
                (Some("1"), "text/plain"),
                (Some("2"), "application/octet-stream"),
                (Some("3"), "message/rfc822"),
                (Some("3.1"), "text/plain"),
            ]),
            "the root of an embedded single-part message is the holder's number then 1"
        );
    }

    #[test]
    fn an_outermost_message_part_is_1_and_its_root_is_1_1() {
        assert_eq!(
            numbering_of(OUTERMOST_MESSAGE),
            expected(&[(Some("1"), "message/rfc822"), (Some("1.1"), "text/plain")]),
            "the outermost root is 1 and the message it holds is 1.1"
        );
    }

    #[test]
    fn every_section_of_the_example_trees_parses_back_to_its_part() {
        for (name, mbox, parts) in [
            ("the RFC tree", RFC_TREE, 12),
            ("a single part", SINGLE_PART, 1),
            ("an embedded single part", EMBEDDED_SINGLE_PART, 4),
            ("an outermost message", OUTERMOST_MESSAGE, 2),
        ] {
            assert_eq!(
                assert_round_trip(mbox, 1),
                parts,
                "every numbered part of {name} is found again"
            );
        }
    }

    #[test]
    fn sections_of_a_message_with_almost_10000_parts_find_their_parts() {
        for (child, children, parts) in [
            (FLAT_CHILD, LARGE_CHILDREN, LARGE_CHILDREN + 1),
            (
                WRAPPED_CHILD,
                LARGE_WRAPPED_CHILDREN,
                2 * LARGE_WRAPPED_CHILDREN + 1,
            ),
        ] {
            let mbox = large(child, children);
            let (_directory, mailbox) = mailbox_of(&mbox);
            let message = mailbox.message(0).expect("the fixture holds a message");
            assert_eq!(
                message.mime_parts().count(),
                parts,
                "the parser keeps every part, so the check is not on a truncated tree"
            );
            assert!(
                assert_round_trip(&mbox, SAMPLE_STEP).saturating_mul(2 * SAMPLE_STEP) > parts,
                "the sampled sections are found"
            );
        }
    }

    #[test]
    fn a_number_the_message_lacks_finds_no_part() {
        let (_directory, mailbox) = mailbox_of(RFC_TREE);
        let message = mailbox.message(0).expect("the fixture holds a message");
        for text in [
            "5",
            "1.1",
            "3.3",
            "3.1.1",
            "4.3",
            "4.2.2.3",
            "4.2.3",
            "4294967295",
        ] {
            let section: MimeSection = text.parse().expect("the text is well formed");
            assert_eq!(
                message.mime_part(&section),
                None,
                "{text} names no part of the RFC tree"
            );
        }
    }

    #[test]
    fn a_number_below_a_leaf_of_a_single_part_message_finds_no_part() {
        let (_directory, mailbox) = mailbox_of(SINGLE_PART);
        let message = mailbox.message(0).expect("the fixture holds a message");
        let one: MimeSection = "1".parse().expect("1 is well formed");
        let below: MimeSection = "1.1".parse().expect("1.1 is well formed");
        assert!(message.mime_part(&one).is_some(), "1 is the only part");
        assert_eq!(
            message.mime_part(&below),
            None,
            "a text part has no children"
        );
    }

    #[test]
    fn malformed_numbers_are_refused_by_what_is_wrong_with_them() {
        let cases: [(&str, MimeSectionError); 11] = [
            ("", MimeSectionError::Empty),
            ("1..2", MimeSectionError::EmptyNumber { range: 2..2 }),
            (".1", MimeSectionError::EmptyNumber { range: 0..0 }),
            ("1.", MimeSectionError::EmptyNumber { range: 2..2 }),
            ("1.HEADER", MimeSectionError::NotDigits { range: 2..8 }),
            ("+1", MimeSectionError::NotDigits { range: 0..2 }),
            ("1.2a", MimeSectionError::NotDigits { range: 2..4 }),
            ("1.0", MimeSectionError::Zero { range: 2..3 }),
            ("1.01", MimeSectionError::LeadingZero { range: 2..4 }),
            ("00", MimeSectionError::LeadingZero { range: 0..2 }),
            ("1.4294967296", MimeSectionError::TooLarge { range: 2..12 }),
        ];
        for (text, error) in cases {
            assert_eq!(
                text.parse::<MimeSection>(),
                Err(error),
                "{text:?} is refused for its own reason, at the number that is wrong"
            );
        }
    }

    #[test]
    fn the_largest_number_that_fits_in_32_bits_parses() {
        let section: MimeSection = "4294967295.1".parse().expect("u32::MAX is a number");
        assert_eq!(
            section.to_string(),
            "4294967295.1",
            "the number is kept whole"
        );
    }

    fn measured(mbox: &str) -> (u128, u128) {
        let (_directory, mailbox) = mailbox_of(mbox);
        let mut parts = 0;
        let best = repeat_with(|| {
            let message = mailbox.message(0).expect("the fixture holds a message");
            assert!(
                message.parse(),
                "the fixture parses before the timer starts"
            );
            let started = Instant::now();
            parts = black_box(&message)
                .mime_parts()
                .filter_map(|part| black_box(part.section()))
                .count();
            started.elapsed()
        })
        .take(RUNS)
        .min()
        .expect("at least one run is made");
        let nanos = best.as_nanos().max(1);
        (
            nanos,
            u128::try_from(parts).expect("a part count fits in 128 bits"),
        )
    }

    fn assert_cost_per_part_is_flat(small: &str, large_mbox: &str, shape: &str) {
        let _guard = TIMING.lock().unwrap_or_else(PoisonError::into_inner);
        let (small_nanos, small_parts) = measured(small);
        let (large_nanos, large_parts) = measured(large_mbox);
        let large_cost = large_nanos.saturating_mul(small_parts);
        let small_cost = small_nanos.saturating_mul(large_parts);
        assert!(
            large_cost < small_cost.saturating_mul(MAX_RATIO),
            "numbering {shape} is superlinear: {small_parts} parts took {small_nanos} ns but \
             {large_parts} parts took {large_nanos} ns, more than \
             {MAX_RATIO} times as much per part"
        );
    }

    #[test]
    fn numbering_a_wide_message_costs_the_same_per_part_at_10000_parts_as_at_100() {
        assert_cost_per_part_is_flat(
            &large(FLAT_CHILD, SMALL_CHILDREN),
            &large(FLAT_CHILD, LARGE_CHILDREN),
            "one flat multipart",
        );
    }

    #[test]
    fn numbering_a_message_of_single_child_multiparts_costs_the_same_per_part_at_10000_as_at_100() {
        assert_cost_per_part_is_flat(
            &large(WRAPPED_CHILD, SMALL_WRAPPED_CHILDREN),
            &large(WRAPPED_CHILD, LARGE_WRAPPED_CHILDREN),
            "a multipart of single-child multiparts",
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn a_printed_list_of_nonzero_numbers_parses_to_itself(
            numbers in prop::collection::vec(1_u32..=u32::MAX, 1..=64)
        ) {
            let text = numbers
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(".");
            let parsed = text.parse::<MimeSection>().map(|section| section.to_string());
            prop_assert_eq!(parsed, Ok(text), "printing a parsed section gives its text back");
        }
    }
}
