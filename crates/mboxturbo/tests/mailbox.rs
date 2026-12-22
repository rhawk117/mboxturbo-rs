//! End-to-end behaviour of `Mailbox` and `MboxMessage` against a small hand-written mbox.
#![expect(
    clippy::disallowed_types,
    reason = "tests: fixtures hand Arc handles to the owned reader and build Arrow schemas"
)]

#[cfg(test)]
mod mailbox {
    use std::borrow::Cow;
    use std::fmt::Write as _;
    use std::ops::Range;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, SystemTime};
    use std::{fs, thread};

    use arrow_array::cast::AsArray as _;
    use arrow_array::types::UInt64Type;
    #[cfg(unix)]
    use mboxturbo::IndexSource;
    use mboxturbo::{
        BoundaryCheck, Column, Corruption, DateBounds, IndexOrigin, IndexPolicy, Mailbox,
        MailboxBuilder, MboxMessage, MboxTurboError, OwnedRecordBatchReader, Pipeline, Selection,
    };
    use rayon::prelude::*;
    use tempfile::TempDir;

    const PLAIN: &str = "From jane@example.com Mon Jan  1 00:00:00 2024\n\
From: Jane Doe <jane@example.com>\n\
To: a@example.org, B <b@example.org>\n\
Cc: c@example.org\n\
Subject: =?utf-8?q?caf=C3=A9?=\n\
Date: Mon, 01 Jan 2024 00:00:00 -0500\n\
Message-ID: <one@example.com>\n\
Received: from mx1.example.com\n\tby mail.example.org; Mon, 1 Jan 2024\n\
Received: from mx2.example.com by mx1.example.com\n\
\n\
first body\n\
>From the escaped line\n\
\n";

    const MULTIPART: &str = "From bob@example.com Tue Jan  2 00:00:00 2024\n\
From: bob@example.com\n\
Subject: report\n\
MIME-Version: 1.0\n\
Content-Type: multipart/mixed; boundary=\"B\"\n\
\n\
--B\n\
Content-Type: text/html\n\
\n\
<p>hello</p>\n\
--B\n\
Content-Type: application/octet-stream; name=\"x.bin\"\n\
Content-Disposition: attachment; filename=\"x.bin\"\n\
Content-Transfer-Encoding: base64\n\
\n\
AAEC\n\
--B--\n\
\n";

    const BARE: &str = "From nobody Wed Jan  3 00:00:00 2024\nSubject: third\n\nbody\n";

    const HEADERS: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
From: A <a@example.com>\nSubject: one line\nReceived: from a.example\n\tby b.example\n\
X-Bad: bad\xe9\n\nbody\n";

    /// Offset of a byte in the first payload block of a freshly built sidecar.
    const FIRST_PAYLOAD_BYTE: usize = 72;

    /// 2024-01-01T00:00:00Z in unix seconds.
    const MIDNIGHT: i64 = 1_704_067_200;

    struct Fixture {
        _directory: TempDir,
        index: PathBuf,
        mbox: PathBuf,
    }

    impl Fixture {
        fn append(&self, message: &str) {
            let mut contents = fs::read(&self.mbox).expect("fixture mbox is readable");
            contents.extend_from_slice(message.as_bytes());
            fs::write(&self.mbox, contents).expect("fixture mbox is rewritten with the append");
        }

        fn cached(&self) -> Mailbox {
            open_cached(&self.mbox, &self.index).expect("fixture mbox opens with a cache")
        }

        fn headers() -> Self {
            Self::holding(HEADERS)
        }

        fn holding(contents: &[u8]) -> Self {
            let directory = tempfile::tempdir().expect("temporary directory is created");
            let mbox = directory.path().join("inbox.mbox");
            let index = directory.path().join("inbox.mbxidx");
            fs::write(&mbox, contents).expect("fixture mbox is written");
            Self {
                _directory: directory,
                mbox,
                index,
            }
        }

        fn mailbox(&self) -> Mailbox {
            open_mailbox(&self.mbox).expect("fixture mbox opens")
        }

        fn new() -> Self {
            Self::holding([PLAIN, MULTIPART, BARE].concat().as_bytes())
        }
    }

    /// Restores a directory's write permission when dropped.
    #[cfg(unix)]
    struct Restore<'dir>(&'dir Path);

    #[cfg(unix)]
    impl Drop for Restore<'_> {
        fn drop(&mut self) {
            use std::os::unix::fs::PermissionsExt as _;

            fs::set_permissions(self.0, fs::Permissions::from_mode(0o755))
                .expect("directory permissions are restored");
        }
    }

    fn message_at(mailbox: &Mailbox, position: usize) -> MboxMessage<'_> {
        mailbox
            .message(position)
            .expect("fixture message exists at that position")
    }

    fn dated_mailbox(dates: &[Option<&str>]) -> (TempDir, Arc<Mailbox>) {
        let mut contents = String::new();
        for (number, date) in dates.iter().enumerate() {
            contents.push_str("From a@example.com Mon Jan  1 00:00:00 24\n");
            if let Some(value) = date {
                writeln!(contents, "Date: {value}").expect("writing to a string cannot fail");
            }
            writeln!(contents, "Subject: {number}\n\nb\n")
                .expect("writing to a string cannot fail");
        }
        let directory = tempfile::tempdir().expect("temporary directory is created");
        let mbox = directory.path().join("ranged.mbox");
        fs::write(&mbox, contents).expect("fixture mbox is written");
        let mailbox = open_mailbox(&mbox).expect("fixture mbox opens");
        (directory, Arc::new(mailbox))
    }

    fn mixed() -> (TempDir, Arc<Mailbox>) {
        dated_mailbox(&[
            Some("Sun, 31 Dec 2023 23:59:59 +0000"),
            Some("Mon, 01 Jan 2024 00:00:00 +0000"),
            Some("Mon, 01 Jan 2024 00:00:01 +0000"),
            None,
            Some("not a date at all"),
        ])
    }

    #[test]
    fn an_escaped_from_line_does_not_start_a_message() {
        let mailbox = Fixture::new().mailbox();
        assert_eq!(mailbox.len(), 3, "three separators, one escaped body line");
    }

    #[test]
    fn a_message_reports_the_position_it_was_looked_up_at() {
        let mailbox = Fixture::new().mailbox();
        for position in [0, 1, mailbox.len() - 1] {
            assert_eq!(
                message_at(&mailbox, position).position(),
                position,
                "the first, middle and last messages report their lookup position"
            );
        }
    }

    #[test]
    fn the_first_message_is_returned_byte_exact() {
        let mailbox = Fixture::new().mailbox();
        assert_eq!(
            mailbox.raw(0),
            Some(PLAIN.as_bytes()),
            "first message is byte-exact"
        );
    }

    #[test]
    fn the_last_message_runs_to_eof() {
        let mailbox = Fixture::new().mailbox();
        assert_eq!(
            mailbox.raw(2),
            Some(BARE.as_bytes()),
            "last message runs to EOF"
        );
    }

    #[test]
    fn a_position_past_the_end_has_no_raw_message() {
        let mailbox = Fixture::new().mailbox();
        assert_eq!(mailbox.raw(3), None, "only positions 0..3 exist");
    }

    #[test]
    fn sequential_and_parallel_iteration_agree() {
        let mailbox = Fixture::new().mailbox();
        let sequential: Vec<&[u8]> = mailbox.iter().collect();
        let parallel: Vec<&[u8]> = mailbox.par_iter().collect();
        assert_eq!(sequential.len(), 3, "iteration visits every message");
        assert_eq!(sequential, parallel, "same messages in the same order");
    }

    #[test]
    fn iteration_is_double_ended() {
        let mailbox = Fixture::new().mailbox();
        assert_eq!(
            mailbox.iter().next_back(),
            Some(BARE.as_bytes()),
            "the back of the iterator is the last message"
        );
    }

    fn placed(message: &MboxMessage<'_>) -> (usize, Range<usize>) {
        (message.position(), message.span().range())
    }

    #[test]
    fn walking_forwards_backwards_and_from_both_ends_matches_asking_for_each_position() {
        let mailbox = Fixture::new().mailbox();
        let asked: Vec<_> = (0..mailbox.len())
            .map(|position| placed(&message_at(&mailbox, position)))
            .collect();
        let forwards: Vec<_> = mailbox.messages().map(|message| placed(&message)).collect();
        let mut backwards: Vec<_> = mailbox
            .messages()
            .rev()
            .map(|message| placed(&message))
            .collect();
        backwards.reverse();
        let mut ends = mailbox.messages();
        let first = ends.next().map(|message| placed(&message));
        let last = ends.next_back().map(|message| placed(&message));
        let middle = ends.next().map(|message| placed(&message));
        assert_eq!(
            forwards, asked,
            "a forward walk matches a lookup per position"
        );
        assert_eq!(
            backwards, asked,
            "a backward walk matches a lookup per position"
        );
        assert_eq!(
            [first, last, middle],
            [0, asked.len() - 1, 1].map(|position| asked.get(position).cloned()),
            "taking from both ends yields each message once, at its own position"
        );
    }

    #[test]
    fn a_walk_over_a_boundary_moved_in_place_loses_no_message() {
        let (fixture, rewritten, _saved) = moved_in_place();
        let reference = Fixture::holding(&rewritten).mailbox();
        let mailbox = fixture.cached();
        let expected: Vec<_> = reference
            .messages()
            .map(|message| (placed(&message), message.span().bytes().to_vec()))
            .collect();
        let walked: Vec<_> = mailbox
            .messages()
            .map(|message| (placed(&message), message.span().bytes().to_vec()))
            .collect();
        assert_eq!(
            walked, expected,
            "the walk rebuilds the damaged block and answers as an unsaved index does"
        );
    }

    #[test]
    fn an_encoded_word_subject_is_decoded() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        assert_eq!(
            message.subject(),
            Some("caf\u{e9}"),
            "RFC 2047 q-encoding is decoded"
        );
    }

    #[test]
    fn the_message_id_has_its_angle_brackets_stripped() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        assert_eq!(
            message.message_id(),
            Some("one@example.com"),
            "brackets stripped"
        );
    }

    #[test]
    fn the_from_header_is_not_confused_with_the_mbox_separator() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        assert_eq!(
            message.header("from").as_deref(),
            Some("Jane Doe <jane@example.com>"),
            "the From: header, not the mbox separator"
        );
    }

    #[test]
    fn the_from_address_keeps_its_display_name() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        let from: Vec<_> = message
            .from()
            .map(|address| (address.name, address.email))
            .collect();
        assert_eq!(
            from,
            vec![(Some("Jane Doe"), Some("jane@example.com"))],
            "display name kept"
        );
    }

    #[test]
    fn every_to_address_is_listed() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        let to: Vec<_> = message.to().filter_map(|address| address.email).collect();
        assert_eq!(
            to,
            vec!["a@example.org", "b@example.org"],
            "every To: address"
        );
    }

    #[test]
    fn the_cc_address_is_parsed() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        let cc: Vec<_> = message.cc().filter_map(|address| address.email).collect();
        assert_eq!(cc, vec!["c@example.org"], "the single Cc: address");
    }

    #[test]
    fn every_received_header_is_returned_in_file_order_unfolded() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        let received: Vec<_> = message.header_values("RECEIVED").collect();
        assert_eq!(
            received,
            vec![
                "from mx1.example.com\tby mail.example.org; Mon, 1 Jan 2024",
                "from mx2.example.com by mx1.example.com",
            ],
            "first value first, continuation line joined"
        );
    }

    #[test]
    fn the_date_resolves_to_utc_and_keeps_its_offset() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 0);
        assert_eq!(
            message
                .date()
                .map(|stamp| (stamp.unix_seconds, stamp.offset_minutes)),
            Some((1_704_085_200_i64, -300_i32)),
            "midnight at -0500 is 05:00 UTC"
        );
    }

    #[test]
    fn an_epoch_date_reads_as_zero_and_a_missing_date_as_none() {
        const EPOCH: &str = "From a@example.com Thu Jan  1 00:00:00 1970\n\
Date: Thu, 1 Jan 1970 00:00:00 +0000\n\
Subject: epoch\n\n\
body\n\n";
        const UNDATED: &str =
            "From b@example.com Thu Jan  1 00:00:01 1970\nSubject: undated\n\nbody\n";
        let directory = tempfile::tempdir().expect("temporary directory is created");
        let mbox = directory.path().join("dated.mbox");
        fs::write(&mbox, [EPOCH, UNDATED].concat()).expect("fixture mbox is written");
        let mailbox = open_mailbox(&mbox).expect("fixture mbox opens");
        assert_eq!(
            mailbox.date(0),
            Some(0),
            "a Date of exactly the epoch is a real date, not a missing one"
        );
        assert_eq!(
            mailbox.date(1),
            None,
            "a message with no Date header has no date"
        );
    }

    #[test]
    fn a_date_range_includes_since_and_excludes_until_at_the_exact_second() {
        let (_directory, mailbox) = mixed();
        let range = mailbox.date_range(DateBounds::new(Some(MIDNIGHT), Some(MIDNIGHT + 1)));
        assert_eq!(
            range.positions,
            vec![1],
            "only the message dated exactly since"
        );
        assert_eq!(
            range.undated, 2,
            "a missing and an unparsable Date are undated"
        );
        let wider = mailbox.date_range(DateBounds::new(Some(MIDNIGHT - 1), Some(MIDNIGHT + 2)));
        assert_eq!(
            wider.positions,
            vec![0, 1, 2],
            "one second wider on both sides"
        );
        let next = mailbox.date_range(DateBounds::new(Some(MIDNIGHT + 1), Some(MIDNIGHT + 2)));
        assert_eq!(
            next.positions,
            vec![2],
            "until is exclusive of the next second"
        );
    }

    #[test]
    fn an_open_bound_leaves_that_side_unlimited() {
        let (_directory, mailbox) = mixed();
        assert_eq!(
            mailbox
                .date_range(DateBounds::new(Some(MIDNIGHT), None))
                .positions,
            vec![1, 2],
            "since alone"
        );
        assert_eq!(
            mailbox
                .date_range(DateBounds::new(None, Some(MIDNIGHT)))
                .positions,
            vec![0],
            "until alone"
        );
        let unbounded = mailbox.date_range(DateBounds::new(None, None));
        assert_eq!(
            unbounded.positions,
            vec![0, 1, 2, 3, 4],
            "no bound keeps every message, undated included"
        );
        assert_eq!(unbounded.undated, 2, "undated is still reported");
    }

    #[test]
    fn since_at_or_past_until_selects_nothing() {
        let (_directory, mailbox) = mixed();
        for until in [MIDNIGHT, MIDNIGHT - 1] {
            let range = mailbox.date_range(DateBounds::new(Some(MIDNIGHT), Some(until)));
            assert!(range.positions.is_empty(), "since {MIDNIGHT} until {until}");
            assert_eq!(range.undated, 2, "undated is reported for an empty range");
        }
    }

    #[test]
    fn an_all_undated_mailbox_is_excluded_by_any_bound() {
        let (_directory, mailbox) = dated_mailbox(&[None, Some("nonsense"), None]);
        for (since, until) in [
            (Some(0), None),
            (None, Some(MIDNIGHT)),
            (Some(0), Some(MIDNIGHT)),
        ] {
            let range = mailbox.date_range(DateBounds::new(since, until));
            assert!(range.positions.is_empty(), "bounds {since:?}..{until:?}");
            assert_eq!(range.undated, 3, "bounds {since:?}..{until:?}");
        }
        let unbounded = mailbox.date_range(DateBounds::new(None, None));
        assert_eq!(unbounded.positions, vec![0, 1, 2], "no bound returns all");
        assert_eq!(unbounded.undated, 3, "all three are undated");
    }

    #[test]
    fn a_date_range_selects_exactly_its_messages_through_the_pipeline() {
        let (_directory, mailbox) = mixed();
        let range = mailbox.date_range(DateBounds::new(Some(MIDNIGHT - 1), Some(MIDNIGHT + 1)));
        assert_eq!(range.positions, vec![0, 1], "the range under test");
        let pipeline = Arc::new(Pipeline::new(vec![Column::Position, Column::Subject], 10));
        let batch = OwnedRecordBatchReader::new(
            Arc::clone(&mailbox),
            Arc::clone(&pipeline),
            Selection::from(range),
        )
        .expect("the positions are inside the mailbox")
        .next()
        .expect("one batch covers the selection")
        .expect("the batch is assembled");
        let positions = batch
            .column(0)
            .as_primitive::<UInt64Type>()
            .values()
            .to_vec();
        assert_eq!(
            positions,
            vec![0, 1],
            "the reader visits the ranged positions"
        );
        let subjects = batch.column(1).as_string::<i32>();
        assert_eq!(
            (subjects.value(0), subjects.value(1)),
            ("0", "1"),
            "the rows are the ranged messages"
        );
    }

    #[test]
    fn a_multipart_message_has_one_attachment() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 1);
        assert_eq!(
            message.attachments().count(),
            1,
            "only the octet-stream part is an attachment"
        );
    }

    #[test]
    fn an_attachment_keeps_its_filename() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 1);
        let filenames: Vec<_> = message
            .attachments()
            .map(|attachment| attachment.filename)
            .collect();
        assert_eq!(
            filenames,
            vec![Some("x.bin")],
            "filename from Content-Disposition"
        );
    }

    #[test]
    fn an_attachment_reports_its_media_type() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 1);
        let types: Vec<_> = message
            .attachments()
            .map(|attachment| attachment.content_type())
            .collect();
        assert_eq!(
            types,
            vec![Some("application/octet-stream".to_owned())],
            "media type of the attachment part"
        );
    }

    #[test]
    fn an_attachment_body_is_base64_decoded() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 1);
        let data: Vec<Vec<u8>> = message
            .attachments()
            .map(|attachment| attachment.data.to_vec())
            .collect();
        assert_eq!(data, vec![vec![0_u8, 1, 2]], "AAEC decodes to three bytes");
    }

    #[test]
    fn an_html_part_is_listed_as_an_html_body() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 1);
        let html: Vec<_> = message.html_bodies().collect();
        assert_eq!(
            html.len(),
            1,
            "the multipart message has one text/html part"
        );
        assert!(
            html[0].contains("<p>hello</p>"),
            "the html body holds the part's markup"
        );
    }

    #[test]
    fn a_message_at_a_position_reports_its_subject() {
        let mailbox = Fixture::new().mailbox();
        let message = message_at(&mailbox, 2);
        assert_eq!(
            message.subject(),
            Some("third"),
            "the message reads through the mailbox mapping"
        );
    }

    #[test]
    fn entries_made_in_parallel_keep_mailbox_order() {
        let mailbox = Fixture::new().mailbox();
        let subjects: Vec<_> = (0..mailbox.len())
            .into_par_iter()
            .map(|position| message_at(&mailbox, position).to_entry())
            .map(|entry| entry.headers().subject().map(str::to_owned))
            .collect();
        assert_eq!(subjects.len(), 3, "one entry per message");
        assert_eq!(
            subjects[1..],
            [Some("report".to_owned()), Some("third".to_owned())],
            "entries follow mailbox order"
        );
    }

    #[test]
    fn an_empty_file_is_an_empty_mailbox() {
        let fixture = Fixture::new();
        fs::write(&fixture.mbox, b"").expect("fixture mbox is truncated");
        let mailbox = fixture.mailbox();
        assert!(mailbox.is_empty(), "no messages");
        assert_eq!(mailbox.iter().count(), 0, "nothing to iterate");
    }

    #[test]
    fn a_missing_cache_is_built_and_written() {
        let fixture = Fixture::new();
        let mailbox = fixture.cached();
        let written = fs::read(&fixture.index).expect("cache file is written");
        assert_eq!(mailbox.len(), 3, "the cache build indexes every message");
        assert!(!written.is_empty(), "the cache file has content");
    }

    #[test]
    fn a_valid_cache_is_reused_with_the_same_index() {
        let fixture = Fixture::new();
        let first = fixture.cached();
        let second = fixture.cached();
        assert_eq!(first.len(), 3, "the cache build indexes every message");
        assert_eq!(first.message_index(), second.message_index(), "same index");
    }

    #[cfg(unix)]
    #[test]
    fn a_valid_cache_is_not_rewritten() {
        use std::os::unix::fs::MetadataExt as _;

        let fixture = Fixture::new();
        let _first = fixture.cached();
        let inode = fs::metadata(&fixture.index)
            .expect("cache file is written")
            .ino();
        let _second = fixture.cached();
        assert_eq!(
            fs::metadata(&fixture.index)
                .expect("cache file is still present")
                .ino(),
            inode,
            "a save renames a new temp file over the cache, so an unchanged inode means no rewrite"
        );
    }

    #[test]
    fn a_stale_cache_is_rebuilt_and_rewritten() {
        let fixture = Fixture::new();
        let built = fixture.cached();
        assert_eq!(built.len(), 3, "initial cache indexes the fixture messages");
        let before = fs::read(&fixture.index).expect("cache file is written");
        fixture.append(BARE);
        let mailbox = fixture.cached();
        assert_eq!(mailbox.len(), 4, "new message indexed");
        assert_ne!(
            fs::read(&fixture.index).expect("cache file is still readable"),
            before,
            "the stale cache file was rewritten"
        );
        let reloaded = fixture.cached();
        assert_eq!(
            reloaded.message_index(),
            mailbox.message_index(),
            "rewritten cache matches"
        );
    }

    /// A mailbox of 120 messages, about 24 KiB, so that the middle lies outside the 4 KiB head
    /// and tail the fingerprint samples.
    fn long_mailbox() -> String {
        let mut contents = String::new();
        for number in 0_u32..120 {
            let body = "x".repeat(150);
            write!(
                contents,
                "From a@x Mon Jan  1 00:00:00 2024\nSubject: {number:04}\n\n{body}\n"
            )
            .expect("writing to a string cannot fail");
        }
        contents
    }

    /// Overwrites `mbox` with `contents` and sets its modification time back to `modified`.
    fn rewrite_in_place(mbox: &Path, contents: &[u8], modified: SystemTime) {
        fs::write(mbox, contents).expect("the mailbox is rewritten in place");
        fs::OpenOptions::new()
            .write(true)
            .open(mbox)
            .and_then(|file| file.set_modified(modified))
            .expect("the modification time is restored");
    }

    /// Review finding MV-1: a mailbox rewritten in place with the length, the modification time
    /// and the first and last 4 KiB unchanged keeps its fingerprint, so its saved index loads.
    /// Returns the fixture, the rewritten bytes and the index file as saved before the rewrite.
    fn moved_in_place() -> (Fixture, Vec<u8>, Vec<u8>) {
        let original = long_mailbox();
        let marker = original
            .match_indices("From a@x")
            .nth(60)
            .map(|(offset, _)| offset)
            .expect("the fixture holds more than sixty messages");
        let earlier = marker.saturating_sub(50);
        let mut rewritten = original.clone().into_bytes();
        rewritten[marker..][..4].copy_from_slice(b"Xrom");
        rewritten[earlier..][..6].copy_from_slice(b"\nFrom ");
        let fixture = Fixture::holding(original.as_bytes());
        assert_eq!(
            fixture.cached().len(),
            120,
            "the saved index holds every message"
        );
        let saved = fs::read(&fixture.index).expect("the saved index reads back");
        let modified = fs::metadata(&fixture.mbox)
            .and_then(|metadata| metadata.modified())
            .expect("the modification time is readable");
        rewrite_in_place(&fixture.mbox, &rewritten, modified);
        (fixture, rewritten, saved)
    }

    #[test]
    fn a_boundary_moved_in_place_under_an_unchanged_fingerprint_is_found_by_position() {
        let (fixture, rewritten, _saved) = moved_in_place();
        let reference = Fixture::holding(&rewritten).mailbox();
        let mailbox = fixture.cached();
        assert_eq!(
            mailbox.index_origin(),
            IndexOrigin::Loaded,
            "the unchanged fingerprint lets the stale index load"
        );
        let positions = 0..=reference.len();
        assert_eq!(
            positions
                .clone()
                .map(|position| mailbox.raw(position))
                .collect::<Vec<_>>(),
            positions
                .map(|position| reference.raw(position))
                .collect::<Vec<_>>(),
            "every position answers as a mailbox with no saved index does"
        );
    }

    #[test]
    fn a_boundary_moved_in_place_under_an_unchanged_fingerprint_is_found_by_iteration() {
        let (fixture, rewritten, _saved) = moved_in_place();
        let reference = Fixture::holding(&rewritten).mailbox();
        let mailbox = fixture.cached();
        assert_eq!(
            mailbox.iter().collect::<Vec<_>>(),
            reference.iter().collect::<Vec<_>>(),
            "iteration answers as a mailbox with no saved index does"
        );
    }

    #[test]
    fn a_boundary_moved_in_place_under_an_unchanged_fingerprint_is_found_by_reverse_iteration() {
        let (fixture, rewritten, _saved) = moved_in_place();
        let reference = Fixture::holding(&rewritten).mailbox();
        let mailbox = fixture.cached();
        assert_eq!(
            mailbox.iter().rev().collect::<Vec<_>>(),
            reference.iter().rev().collect::<Vec<_>>(),
            "a backward walk checks the start it does not share with the row after it"
        );
    }

    #[test]
    fn a_boundary_moved_in_place_under_an_unchanged_fingerprint_is_found_by_parallel_iteration() {
        let (fixture, rewritten, _saved) = moved_in_place();
        let reference = Fixture::holding(&rewritten).mailbox();
        let mailbox = fixture.cached();
        assert_eq!(
            mailbox.par_iter().collect::<Vec<_>>(),
            reference.iter().collect::<Vec<_>>(),
            "each parallel split checks the first start it crosses"
        );
    }

    #[test]
    fn a_boundary_moved_in_place_under_an_unchanged_fingerprint_rewrites_the_index() {
        let (fixture, _rewritten, saved) = moved_in_place();
        let mailbox = fixture.cached();
        assert_eq!(
            mailbox.iter().count(),
            120,
            "one separator moved, so the message count is unchanged"
        );
        assert_ne!(
            fs::read(&fixture.index).expect("the index file is still readable"),
            saved,
            "the mismatch rewrote the saved index"
        );
    }

    #[test]
    fn a_trusting_builder_serves_the_stored_spans_and_leaves_the_index_unrewritten() {
        let (fixture, rewritten, saved) = moved_in_place();
        let reference = Fixture::holding(&rewritten).mailbox();
        let mailbox = open_with(
            &MailboxBuilder::new()
                .index(IndexPolicy::Path(fixture.index.clone()))
                .boundary_check(BoundaryCheck::Trusted),
            &fixture.mbox,
        )
        .expect("the fixture opens with trusted boundaries");
        assert_eq!(mailbox.iter().count(), 120, "the stored spans are served");
        assert_ne!(
            mailbox.iter().collect::<Vec<_>>(),
            reference.iter().collect::<Vec<_>>(),
            "the stale spans are not corrected"
        );
        assert_eq!(
            fs::read(&fixture.index).expect("the index file is still readable"),
            saved,
            "no mismatch was seen, so the saved index is untouched"
        );
    }

    #[test]
    fn a_verifying_builder_checks_boundaries_as_the_default_does() {
        let (fixture, rewritten, saved) = moved_in_place();
        let reference = Fixture::holding(&rewritten).mailbox();
        let mailbox = open_with(
            &MailboxBuilder::new()
                .index(IndexPolicy::Path(fixture.index.clone()))
                .boundary_check(BoundaryCheck::Verified),
            &fixture.mbox,
        )
        .expect("the fixture opens with verified boundaries");
        assert_eq!(
            mailbox.iter().collect::<Vec<_>>(),
            reference.iter().collect::<Vec<_>>(),
            "iteration answers as a mailbox with no saved index does"
        );
        assert_ne!(
            fs::read(&fixture.index).expect("the index file is still readable"),
            saved,
            "the mismatch rewrote the saved index"
        );
    }

    fn sidecar_of(fixture: &Fixture) -> PathBuf {
        let mut name = fixture.mbox.clone().into_os_string();
        name.push(".mbxidx");
        PathBuf::from(name)
    }

    #[test]
    fn a_sidecar_open_reports_rebuilt_then_loaded() {
        let fixture = Fixture::new();
        assert_eq!(
            fixture.mailbox().index_origin(),
            IndexOrigin::Rebuilt,
            "no sidecar exists yet"
        );
        assert_eq!(
            fixture.mailbox().index_origin(),
            IndexOrigin::Loaded,
            "the sidecar written by the first open is intact"
        );
    }

    #[test]
    fn a_stale_sidecar_reports_rebuilt() {
        let fixture = Fixture::new();
        drop(fixture.mailbox());
        fixture.append(BARE);
        let mailbox = fixture.mailbox();
        assert_eq!(
            mailbox.len(),
            4,
            "the open still succeeds and sees the append"
        );
        assert_eq!(
            mailbox.index_origin(),
            IndexOrigin::Rebuilt,
            "stale sidecar"
        );
    }

    #[test]
    fn a_corrupt_sidecar_reports_rebuilt() {
        let fixture = Fixture::new();
        drop(fixture.mailbox());
        let sidecar = sidecar_of(&fixture);
        let mut damaged = fs::read(&sidecar).expect("sidecar is written");
        damaged[60] ^= 0xFF;
        fs::write(&sidecar, &damaged).expect("sidecar is damaged");
        let mailbox = fixture.mailbox();
        assert_eq!(mailbox.len(), 3, "the open still succeeds");
        assert_eq!(
            mailbox.index_origin(),
            IndexOrigin::Rebuilt,
            "corrupt sidecar"
        );
    }

    #[test]
    fn an_explicit_index_path_reports_rebuilt_then_loaded() {
        let fixture = Fixture::new();
        assert_eq!(
            fixture.cached().index_origin(),
            IndexOrigin::Rebuilt,
            "missing index file"
        );
        assert_eq!(
            fixture.cached().index_origin(),
            IndexOrigin::Loaded,
            "intact index file"
        );
        fixture.append(BARE);
        assert_eq!(
            fixture.cached().index_origin(),
            IndexOrigin::Rebuilt,
            "stale index file"
        );
    }

    #[test]
    fn the_memory_policy_reports_rebuilt() {
        let fixture = Fixture::new();
        let mailbox = open_with(
            &MailboxBuilder::new().index(IndexPolicy::Memory),
            &fixture.mbox,
        )
        .expect("fixture mbox opens in memory");
        assert_eq!(mailbox.index_origin(), IndexOrigin::Rebuilt, "memory index");
    }

    #[test]
    fn a_version_three_cache_is_rebuilt_once_and_rewritten_as_version_four() {
        let fixture = Fixture::new();
        let _built = fixture.cached();
        let mut old = fs::read(&fixture.index).expect("cache file is written");
        assert_eq!(
            old[8..12],
            4_u32.to_le_bytes(),
            "a fresh cache is version 4"
        );
        old[8..12].copy_from_slice(&3_u32.to_le_bytes());
        fs::write(&fixture.index, &old).expect("cache file is aged to version 3");
        let rebuilt = fixture.cached();
        assert_eq!(rebuilt.len(), 3, "the version-3 cache is rebuilt on open");
        let after = fs::read(&fixture.index).expect("cache file is rewritten");
        assert_eq!(
            after[8..12],
            4_u32.to_le_bytes(),
            "the rewrite reads version 4"
        );
    }

    #[test]
    fn a_corrupt_cache_is_reported_as_a_checksum_failure() {
        let fixture = Fixture::new();
        let built = fixture.cached();
        assert_eq!(built.len(), 3, "initial cache indexes the fixture messages");
        let mut damaged = fs::read(&fixture.index).expect("cache file is written");
        damaged[60] ^= 0xFF;
        fs::write(&fixture.index, &damaged).expect("cache file is damaged");
        let error =
            open_cached(&fixture.mbox, &fixture.index).expect_err("a damaged cache is rejected");
        assert!(
            matches!(
                error,
                MboxTurboError::CorruptIndex {
                    corruption: Corruption::Checksum,
                    ..
                }
            ),
            "a flipped byte fails the checksum"
        );
    }

    #[test]
    fn a_corrupt_cache_is_left_in_place() {
        let fixture = Fixture::new();
        drop(fixture.cached());
        let mut damaged = fs::read(&fixture.index).expect("cache file is written");
        damaged[60] ^= 0xFF;
        fs::write(&fixture.index, &damaged).expect("cache file is damaged");
        let error =
            open_cached(&fixture.mbox, &fixture.index).expect_err("a damaged cache is rejected");
        assert!(
            matches!(error, MboxTurboError::CorruptIndex { .. }),
            "the damaged cache is reported, not repaired"
        );
        assert_eq!(
            fs::read(&fixture.index).expect("cache file is still readable"),
            damaged,
            "evidence preserved"
        );
    }

    #[test]
    fn a_missing_mailbox_is_an_io_error_naming_the_path() {
        let fixture = Fixture::new();
        let missing = fixture.mbox.with_extension("absent");
        let error = open_mailbox(&missing).expect_err("a missing mbox is rejected");
        assert!(
            matches!(&error, MboxTurboError::Io { path, .. } if *path == missing),
            "the error carries the missing path"
        );
    }

    /// Writes `messages` numbered messages of about 200 bytes each and returns the mailbox's path
    /// and the path of its sidecar.
    fn large_mailbox(directory: &TempDir, messages: usize) -> (PathBuf, PathBuf) {
        let mbox = directory.path().join("big.mbox");
        let body = "x".repeat(90);
        let mut contents = String::new();
        for number in 0..messages {
            write!(
                contents,
                "From sender{number}@example.com Mon Jan  1 00:00:00 2024\n\
Subject: message {number}\n\
Date: Mon, 01 Jan 2024 00:00:00 +0000\n\
\n\
body of message {number} {body}\n\
\n"
            )
            .expect("a String accepts every write");
        }
        fs::write(&mbox, contents).expect("mbox is written");
        let sidecar = directory.path().join("big.mbox.mbxidx");
        (mbox, sidecar)
    }

    #[test]
    fn a_crlf_header_value_is_borrowed_without_its_carriage_return() {
        let directory = tempfile::tempdir().expect("temporary directory is created");
        let mbox = directory.path().join("crlf.mbox");
        fs::write(
            &mbox,
            "From a@example.com Mon Jan  1 00:00:00 2024\r\nSubject: hello\r\n\r\nbody\r\n\r\n",
        )
        .expect("the CRLF mbox is written");
        let mailbox = open_mailbox(&mbox).expect("the CRLF mbox opens");
        let message = mailbox.message(0).expect("the CRLF message is indexed");
        let values: Vec<_> = message.header_values("Subject").collect();
        assert_eq!(values.len(), 1, "the one Subject header is returned");
        assert!(
            matches!(values[0], Cow::Borrowed("hello")),
            "the value is borrowed from the mailbox without its trailing CR, got {:?}",
            values[0]
        );
    }

    #[test]
    fn a_one_line_header_value_is_borrowed() {
        let mailbox = Fixture::headers().mailbox();
        let message = message_at(&mailbox, 0);
        assert!(
            matches!(message.header("subject"), Some(Cow::Borrowed("one line"))),
            "a one-line valid UTF-8 value is borrowed from the mailbox"
        );
    }

    #[test]
    fn a_folded_header_value_is_owned_and_joined() {
        let mailbox = Fixture::headers().mailbox();
        let message = message_at(&mailbox, 0);
        assert_eq!(
            message.header("received"),
            Some(Cow::Owned("from a.example\tby b.example".to_owned())),
            "a folded value is joined into an owned string"
        );
    }

    #[test]
    fn a_header_value_with_a_non_utf8_byte_is_owned_and_lossy() {
        let mailbox = Fixture::headers().mailbox();
        let message = message_at(&mailbox, 0);
        let value = message.header("x-bad").expect("the fixture has X-Bad");
        assert!(
            matches!(&value, Cow::Owned(lossy) if lossy.contains('\u{FFFD}')),
            "a value with a non-UTF-8 byte is owned and holds U+FFFD"
        );
    }

    /// Makes `directory` read-only until the guard drops, `None` when writes still succeed
    /// there (running as root, or a filesystem that ignores the mode).
    #[cfg(unix)]
    fn lock_directory(directory: &Path) -> Option<Restore<'_>> {
        use std::os::unix::fs::PermissionsExt as _;

        let restore = Restore(directory);
        fs::set_permissions(directory, fs::Permissions::from_mode(0o555))
            .expect("directory is made read-only");
        let probe = directory.join("probe");
        if fs::write(&probe, b"").is_ok() {
            fs::remove_file(&probe).expect("probe file is removed");
            return None;
        }
        Some(restore)
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_rewrite_reports_the_index_as_served_from_memory() {
        let directory = tempfile::tempdir().expect("temporary directory is created");
        let (mbox, sidecar) = large_mailbox(&directory, 2_000);
        drop(open_mailbox(&mbox).expect("the mbox opens and writes its sidecar"));
        let mut damaged = fs::read(&sidecar).expect("the clean sidecar is written");
        damaged[FIRST_PAYLOAD_BYTE] ^= 0xFF;
        fs::write(&sidecar, &damaged).expect("the sidecar is damaged");
        let Some(_restore) = lock_directory(directory.path()) else {
            return;
        };
        let mailbox = open_mailbox(&mbox).expect("a damaged sidecar still opens");
        assert!(
            mailbox.message(0).is_some(),
            "the first lookup rebuilds the damaged block in memory"
        );
        assert_eq!(
            mailbox.index_source(),
            IndexSource::Memory,
            "a sidecar that could not be rewritten no longer matches the served index"
        );
    }

    /// The raw bytes of the first message of `mailbox`.
    fn first_raw(mailbox: &Mailbox) -> Vec<u8> {
        mailbox
            .message(0)
            .expect("the first message is indexed")
            .raw()
            .to_vec()
    }

    /// Queues a lookup of the first message of `mailbox` on the worker at index 0 of `pool`
    /// alone, behind any work already queued for it; the lookup sends the raw bytes to `sender`.
    fn queue_on_the_first_worker(
        pool: &rayon::ThreadPool,
        mailbox: &Arc<Mailbox>,
        sender: &mpsc::Sender<Vec<u8>>,
    ) {
        let shared = Arc::clone(mailbox);
        let answers = sender.clone();
        pool.spawn_broadcast(move |context| {
            if context.index() == 0 {
                answers
                    .send(first_raw(&shared))
                    .expect("the test still receives answers");
            }
        });
    }

    /// Pins the race in which a lookup into a damaged block rebuilds the index on a rayon worker:
    /// a parallel rebuild that finds a job of its own stolen runs the work queued for its thread
    /// while it waits, and a second lookup in that work re-enters the sidecar's `OnceLock` on
    /// the thread already initializing it, which never returns. A broadcast queues the second
    /// lookup on the rebuilding worker alone, standing in for a lookup it would steal or take
    /// from the pool's injector, so a parallel rebuild reaches it at its first such wait.
    #[test]
    fn a_lookup_queued_on_the_rebuilding_worker_answers_with_the_clean_message() {
        const REPEATS: usize = 10;
        let directory = tempfile::tempdir().expect("temporary directory is created");
        let (mbox, sidecar) = large_mailbox(&directory, 20_000);
        let expected =
            first_raw(&open_mailbox(&mbox).expect("the mbox opens and writes its sidecar"));
        let mut damaged = fs::read(&sidecar).expect("the clean sidecar is written");
        damaged[FIRST_PAYLOAD_BYTE] ^= 0xFF;
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .build()
            .expect("the private pool is built");
        for repeat in 0..REPEATS {
            fs::write(&sidecar, &damaged).expect("the sidecar is damaged");
            let mailbox = Arc::new(open_mailbox(&mbox).expect("a damaged sidecar still opens"));
            let (sender, receiver) = mpsc::channel();
            queue_on_the_first_worker(&pool, &mailbox, &sender);
            queue_on_the_first_worker(&pool, &mailbox, &sender);
            for lookup in 0_usize..2 {
                let raw = receiver.recv_timeout(Duration::from_secs(30)).expect(
                    "the lookup answers within 30 seconds: a parallel rebuild that steals it \
                     re-enters the sidecar's OnceLock on the same thread and hangs",
                );
                assert_eq!(
                    raw, expected,
                    "repeat {repeat}: lookup {lookup} answers with the clean bytes"
                );
            }
        }
    }

    /// Opens `mbox` and collects every message through `par_iter` on a spawned thread, so a
    /// hang on a rayon worker fails the test after 30 seconds instead of stalling it.
    fn par_iter_spans_within_the_timeout(mbox: &Path) -> Vec<Vec<u8>> {
        let (sender, receiver) = mpsc::channel();
        let owned = mbox.to_path_buf();
        let worker = thread::spawn(move || {
            let spans: Vec<Vec<u8>> = open_mailbox(&owned)
                .expect("a damaged sidecar still opens")
                .par_iter()
                .map(<[u8]>::to_vec)
                .collect();
            sender
                .send(spans)
                .expect("the test still receives the spans");
        });
        let spans = receiver.recv_timeout(Duration::from_secs(30)).expect(
            "par_iter answers within 30 seconds: a rebuild that re-enters the sidecar's \
             OnceLock on a rayon worker hangs, in only some runs",
        );
        worker
            .join()
            .expect("the par_iter thread finishes without panicking");
        spans
    }

    #[test]
    fn par_iter_over_a_freshly_damaged_sidecar_every_time_returns_the_clean_spans_and_rewrites_it()
    {
        const MESSAGES: usize = 30_000;
        const REPEATS: usize = 5;
        let directory = tempfile::tempdir().expect("temporary directory is created");
        let (mbox, sidecar) = large_mailbox(&directory, MESSAGES);
        let clean: Vec<Vec<u8>> = open_mailbox(&mbox)
            .expect("the mbox opens and writes its sidecar")
            .par_iter()
            .map(<[u8]>::to_vec)
            .collect();
        assert_eq!(
            clean.len(),
            MESSAGES,
            "the clean build indexes every message"
        );
        let mut damaged = fs::read(&sidecar).expect("the clean sidecar is written");
        damaged[FIRST_PAYLOAD_BYTE] ^= 0xFF;
        for repeat in 0..REPEATS {
            fs::write(&sidecar, &damaged).expect("the sidecar is damaged");
            let spans = par_iter_spans_within_the_timeout(&mbox);
            assert_eq!(
                spans, clean,
                "repeat {repeat}: the rebuilt spans match a clean build"
            );
            assert_ne!(
                fs::read(&sidecar).expect("the sidecar is readable"),
                damaged,
                "repeat {repeat}: the rebuild rewrote the damaged sidecar"
            );
        }
    }

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
    )]
    #[expect(
        clippy::result_large_err,
        reason = "the helper forwards the open error unchanged so tests can match its variants"
    )]
    fn open_with(
        builder: &MailboxBuilder,
        path: impl AsRef<Path>,
    ) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
        unsafe { builder.open(path) }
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

    #[expect(
        unsafe_code,
        reason = "each test owns its temporary files and never writes them while the mailbox lives"
    )]
    #[expect(
        clippy::result_large_err,
        reason = "the helper forwards the open error unchanged so tests can match its variants"
    )]
    fn open_cached(
        path: impl AsRef<Path>,
        index_path: impl AsRef<Path>,
    ) -> Result<Mailbox, MboxTurboError> {
        // SAFETY: the test's temporary files are not written or truncated while the mailbox lives.
        unsafe { Mailbox::open_cached(path, index_path) }
    }
}
