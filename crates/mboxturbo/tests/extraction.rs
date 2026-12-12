//! `Extraction` streams ordered record batches from a borrowed mailbox and pipeline.

#[cfg(test)]
mod extraction {
    use std::fmt::Write as _;
    use std::fs;
    use std::path::Path;

    use arrow_array::cast::AsArray as _;
    use arrow_array::types::UInt64Type;
    use mboxturbo::{
        CancelToken, Column, Extraction, Mailbox, MboxTurboError, Pipeline, Selection,
    };

    const MESSAGES: usize = 12;

    fn fixture() -> (tempfile::TempDir, Mailbox) {
        let dir = tempfile::tempdir().expect("fixture directory creates");
        let mut contents = String::new();
        for position in 0..MESSAGES {
            write!(
                contents,
                "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: message {position}\n\n\
                 body {position}\n\n"
            )
            .expect("a string accepts formatted text");
        }
        let path = dir.path().join("inbox.mbox");
        fs::write(&path, contents).expect("fixture mbox is written");
        let mailbox = open_mailbox(&path).expect("fixture mbox opens");
        (dir, mailbox)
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

    fn pipeline() -> Pipeline {
        Pipeline::new(vec![Column::Position], 2)
    }

    #[expect(
        clippy::result_large_err,
        reason = "the helper forwards the error unchanged so tests can match its variants"
    )]
    fn positions_of(
        mailbox: &Mailbox,
        selection: Selection,
    ) -> Result<(Vec<u64>, usize), MboxTurboError> {
        let pipeline = pipeline();
        let mut positions = Vec::new();
        let mut batches = Vec::new();
        Extraction::new(mailbox, &pipeline)
            .selection(selection)
            .execute(|batch| {
                batches.push(batch.num_rows());
                positions.extend(batch.column(0).as_primitive::<UInt64Type>().values().iter());
                Ok(())
            })?;
        Ok((positions, batches.len()))
    }

    #[test]
    fn positions_arrive_in_ascending_selection_order_across_batches() {
        let (_dir, mailbox) = fixture();
        let (positions, batches) =
            positions_of(&mailbox, Selection::Positions(vec![9, 1, 5, 3, 7]))
                .expect("the selection extracts");
        assert_eq!(
            positions,
            vec![1, 3, 5, 7, 9],
            "rows follow ascending mailbox order"
        );
        assert_eq!(batches, 3, "five rows at two per batch make three batches");
    }

    #[test]
    fn ranges_are_delivered_in_the_order_given() {
        let (_dir, mailbox) = fixture();
        let (positions, _batches) = positions_of(&mailbox, Selection::Ranges(vec![8..11, 0..2]))
            .expect("the selection extracts");
        assert_eq!(
            positions,
            vec![8, 9, 10, 0, 1],
            "ranges are yielded in turn"
        );
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "the delivery closure returns the crate error type unchanged"
    )]
    fn a_position_past_the_end_fails_before_any_batch_is_delivered() {
        let (_dir, mailbox) = fixture();
        let pipeline = pipeline();
        let mut delivered = Vec::new();
        let result = Extraction::new(&mailbox, &pipeline)
            .selection(Selection::Positions(vec![0, MESSAGES]))
            .execute(|batch| {
                delivered.push(batch.num_rows());
                Ok(())
            });
        assert!(
            matches!(result, Err(MboxTurboError::PositionOutOfRange { position, len })
                if position == MESSAGES && len == MESSAGES),
            "the bad selection is named by variant"
        );
        assert!(
            delivered.is_empty(),
            "no batch precedes the validation error"
        );
    }

    #[test]
    #[expect(
        clippy::result_large_err,
        reason = "the delivery closure returns the crate error type unchanged"
    )]
    fn a_cancelled_token_reports_cancelled_not_a_shorter_stream() {
        let (_dir, mailbox) = fixture();
        let pipeline = pipeline();
        let token = CancelToken::new();
        let result = Extraction::new(&mailbox, &pipeline)
            .cancel_token(&token)
            .execute(|_batch| {
                token.cancel();
                Ok(())
            });
        assert!(
            matches!(result, Err(MboxTurboError::Cancelled { target: None, .. })),
            "cancelling mid-stream ends in Cancelled"
        );
    }
}
