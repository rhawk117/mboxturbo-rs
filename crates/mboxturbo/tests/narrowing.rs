//! Narrowing refuses out-of-range positions, lists the positions it keeps in ascending order, and
//! stops when its token is cancelled.

#[cfg(test)]
mod narrowing {
    use std::fs;
    use std::path::Path;

    use mboxturbo::{CancelToken, DateBounds, Mailbox, MboxTurboError, Narrowing, Selection};
    use tempfile::TempDir;

    struct Fixture {
        _directory: TempDir,
        mailbox: Mailbox,
    }

    impl Fixture {
        fn of_messages(count: usize) -> Self {
            Self::with(&"From a@example.com Mon Jan  1 00:00:00 2024\n\nbody\n\n".repeat(count))
        }

        fn with(contents: &str) -> Self {
            let directory = tempfile::tempdir().expect("temporary directory is created");
            let path = directory.path().join("inbox.mbox");
            fs::write(&path, contents).expect("fixture mbox is written");
            let mailbox = open_mailbox(&path).expect("fixture mbox opens");
            Self {
                _directory: directory,
                mailbox,
            }
        }
    }

    #[test]
    fn a_token_cancelled_before_narrowing_returns_the_cancelled_error() {
        let fixture = Fixture::of_messages(3);
        let token = CancelToken::new();
        token.cancel();
        let error = Narrowing::new()
            .positions(vec![0, 1])
            .dates(DateBounds::new(Some(0), None))
            .select(&fixture.mailbox, Some(&token))
            .expect_err("the token is cancelled before narrowing");
        assert!(
            matches!(
                error,
                MboxTurboError::Cancelled {
                    target: None,
                    written: 0
                }
            ),
            "cancellation names no target and nothing written"
        );
    }

    #[test]
    fn out_of_range_positions_are_refused_before_the_date_step() {
        let fixture = Fixture::of_messages(3);
        let error = Narrowing::new()
            .positions(vec![1, 3, 9])
            .dates(DateBounds::new(Some(0), None))
            .select(&fixture.mailbox, None)
            .expect_err("position 3 is past a mailbox of 3");
        assert!(
            matches!(
                error,
                MboxTurboError::PositionOutOfRange {
                    position: 3,
                    len: 3
                }
            ),
            "the first out-of-range position in the order given is named"
        );
    }

    #[test]
    fn the_first_out_of_range_position_is_named_before_any_sorting() {
        let fixture = Fixture::of_messages(3);
        let error = Narrowing::new()
            .positions(vec![8, 0, 4])
            .select(&fixture.mailbox, None)
            .expect_err("positions 8 and 4 are past a mailbox of 3");
        assert!(
            matches!(
                error,
                MboxTurboError::PositionOutOfRange {
                    position: 8,
                    len: 3
                }
            ),
            "position 8 is first in the order given, so it is named and not the smaller 4"
        );
    }

    #[test]
    fn an_unnarrowed_selection_has_no_positions_to_list() {
        let fixture = Fixture::of_messages(7);
        let narrowed = Narrowing::new()
            .select(&fixture.mailbox, None)
            .expect("nothing narrows, so nothing can be out of range");
        assert_eq!(
            narrowed.into_positions(),
            None,
            "None means every message is kept"
        );
    }

    #[test]
    fn a_position_selection_lists_its_positions_ascending_and_distinct() {
        let fixture = Fixture::of_messages(7);
        let narrowed = Narrowing::new()
            .positions(vec![4, 1, 4, 2])
            .select(&fixture.mailbox, None)
            .expect("every position is in range");
        assert_eq!(
            narrowed.into_positions(),
            Some(vec![1, 2, 4]),
            "the given order and repeat are gone"
        );
    }

    #[test]
    fn repeated_position_calls_keep_only_the_overlap_in_ascending_order() {
        let fixture = Fixture::of_messages(7);
        let narrowed = Narrowing::new()
            .positions(vec![5, 1, 3, 3, 0])
            .positions(vec![3, 6, 1, 4])
            .select(&fixture.mailbox, None)
            .expect("every position is in range");
        assert_eq!(narrowed.count, 2, "only 1 and 3 are in both lists");
        assert!(
            matches!(&narrowed.selection, Selection::Positions(kept) if kept == &[1, 3]),
            "the overlap comes back ascending and without repeats"
        );
    }

    #[test]
    fn repeated_position_calls_with_no_overlap_keep_nothing() {
        let fixture = Fixture::of_messages(7);
        let narrowed = Narrowing::new()
            .positions(vec![0, 2])
            .positions(vec![1, 3])
            .select(&fixture.mailbox, None)
            .expect("every position is in range");
        assert_eq!(narrowed.count, 0, "disjoint lists share no position");
        assert!(
            matches!(&narrowed.selection, Selection::Positions(kept) if kept.is_empty()),
            "an empty overlap is an empty selection, not every message"
        );
    }

    #[test]
    fn a_later_out_of_range_position_is_refused_even_when_the_overlap_is_empty() {
        let fixture = Fixture::of_messages(7);
        let error = Narrowing::new()
            .positions(vec![0])
            .positions(vec![1, 99])
            .select(&fixture.mailbox, None)
            .expect_err("position 99 is past the mailbox");
        assert!(
            matches!(
                error,
                MboxTurboError::PositionOutOfRange { position: 99, .. }
            ),
            "each call is validated, not only the intersection"
        );
    }

    fn mixed_dates() -> Fixture {
        let separator = "From a@example.com Mon Jan  1 00:00:00 2024\n";
        let dates = [
            Some("Sun, 31 Dec 2023 23:59:59 +0000"),
            Some("Mon, 01 Jan 2024 00:00:00 +0000"),
            Some("Tue, 02 Jan 2024 00:00:00 +0000"),
            None,
            None,
            Some("Wed, 03 Jan 2024 00:00:00 +0000"),
        ];
        let mut contents = String::new();
        for date in dates {
            contents.push_str(separator);
            if let Some(value) = date {
                contents.push_str("Date: ");
                contents.push_str(value);
                contents.push('\n');
            }
            contents.push_str("Subject: s\n\nbody\n\n");
        }
        Fixture::with(&contents)
    }

    #[test]
    fn the_date_step_keeps_only_the_given_positions_the_since_bound_admits() {
        let fixture = mixed_dates();
        let narrowed = Narrowing::new()
            .positions(vec![0, 1, 3, 5])
            .dates(DateBounds::new(Some(1_704_067_200), None))
            .select(&fixture.mailbox, None)
            .expect("every position is in range");
        assert_eq!(
            narrowed.excluded_undated,
            Some(1),
            "only the undated message among the given positions is counted, not the other one"
        );
        assert_eq!(narrowed.count, 2, "two dated given positions reach since");
        assert!(
            matches!(&narrowed.selection, Selection::Positions(kept) if kept == &[1, 5]),
            "the message before since, the undated one and the unlisted ones are left out"
        );
    }

    #[test]
    fn no_date_bound_leaves_the_undated_count_unreported() {
        let fixture = mixed_dates();
        let narrowed = Narrowing::new()
            .positions(vec![0, 3])
            .select(&fixture.mailbox, None)
            .expect("every position is in range");
        assert_eq!(
            narrowed.excluded_undated, None,
            "without a bound the date step does not run"
        );
        assert_eq!(narrowed.count, 2, "the given positions are all kept");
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
