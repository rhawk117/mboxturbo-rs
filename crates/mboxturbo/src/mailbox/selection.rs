use std::iter;
use std::ops::Range;
use std::sync::Arc;

use crate::error::MboxTurboError;

/// The message positions a [`BatchReader`](crate::BatchReader) yields, in the order given.
///
/// Positions are zero-based message indexes. A selection is validated against the mailbox
/// length up front by [`Pipeline::select`](crate::Pipeline::select).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Selection {
    /// Every message, in mailbox order.
    All,
    /// Exactly these positions, each once, in ascending mailbox order.
    ///
    /// The positions may be given in any order and may repeat; repeats collapse, so the
    /// selection size counts distinct positions. A position past the end of the mailbox is
    /// reported as [`PositionOutOfRange`](crate::MboxTurboError::PositionOutOfRange), naming the
    /// first such position in the order given, before any message is read.
    Positions(Vec<usize>),
    /// The positions of each range in turn; empty ranges contribute nothing and ranges may
    /// repeat or descend relative to one another.
    Ranges(Vec<Range<usize>>),
}

#[derive(Debug, Clone)]
pub(crate) struct Plan {
    run: usize,
    runs: Arc<[Range<usize>]>,
    total: usize,
    within: usize,
}

impl Selection {
    pub(crate) fn plan(self, len: usize) -> Result<Plan, MboxTurboError> {
        let runs = match self {
            Self::All => return Ok(Plan::whole(len)),
            Self::Ranges(ranges) => checked_ranges(ranges, len)?,
            Self::Positions(positions) => checked_positions(positions, len)?,
        };
        Ok(Plan::new(runs))
    }
}

impl Plan {
    fn new(candidates: impl IntoIterator<Item = Range<usize>>) -> Self {
        let runs: Arc<[Range<usize>]> = candidates
            .into_iter()
            .filter(|run| !run.is_empty())
            .collect();
        let total = runs.iter().map(Range::len).fold(0, usize::saturating_add);
        Self {
            within: 0,
            run: 0,
            runs,
            total,
        }
    }

    pub(crate) fn take(&mut self, count: usize) -> Vec<Range<usize>> {
        let mut taken: Vec<Range<usize>> = Vec::new();
        let mut remaining = count;
        while remaining > 0 {
            let Some(run) = self.runs.get(self.run) else {
                break;
            };
            let start = run.start.saturating_add(self.within);
            let step = run.end.saturating_sub(start).min(remaining);
            let end = start.saturating_add(step);
            match taken.last_mut() {
                Some(last) if last.end == start => last.end = end,
                _ => taken.push(start..end),
            }
            remaining = remaining.saturating_sub(step);
            if end == run.end {
                self.run = self.run.saturating_add(1);
                self.within = 0;
            } else {
                self.within = self.within.saturating_add(step);
            }
        }
        taken
    }

    pub(crate) const fn total(&self) -> usize {
        self.total
    }

    pub(crate) fn whole(len: usize) -> Self {
        Self::new(iter::once(0..len))
    }
}

fn checked_ranges(
    ranges: Vec<Range<usize>>,
    len: usize,
) -> Result<Vec<Range<usize>>, MboxTurboError> {
    let past = ranges
        .iter()
        .filter(|range| !range.is_empty() && range.end > len)
        .map(|range| range.start.max(len))
        .next();
    past.map_or_else(
        || Ok(ranges),
        |position| Err(MboxTurboError::PositionOutOfRange { position, len }),
    )
}

fn checked_positions(
    mut positions: Vec<usize>,
    len: usize,
) -> Result<Vec<Range<usize>>, MboxTurboError> {
    if let Some(&position) = positions.iter().find(|&&position| position >= len) {
        return Err(MboxTurboError::PositionOutOfRange { position, len });
    }
    if !positions.is_sorted_by(|left, right| left < right) {
        positions.sort_unstable();
        positions.dedup();
    }
    let mut runs: Vec<Range<usize>> = Vec::new();
    for position in positions {
        let next = position.saturating_add(1);
        match runs.last_mut() {
            Some(last) if last.end == position => last.end = next,
            _ => runs.push(position..next),
        }
    }
    Ok(runs)
}

#[cfg(test)]
mod tests {
    use super::Selection;
    use crate::error::MboxTurboError;

    #[test]
    fn take_walks_runs_across_their_boundaries_in_order() {
        let mut plan = Selection::Ranges(vec![5..7, 2..4, 7..9])
            .plan(10)
            .expect("ranges are within the mailbox");
        assert_eq!(plan.total(), 6, "2 + 2 + 2 positions");
        assert_eq!(plan.take(3), [5..7, 2..3], "a batch may span two runs");
        assert_eq!(plan.take(9), [3..4, 7..9], "the rest, shorter than asked");
        assert!(plan.take(1).is_empty(), "nothing is left");
    }

    #[test]
    fn positions_out_of_order_and_repeated_fold_into_distinct_ascending_runs() {
        let mut plan = Selection::Positions(vec![9, 9, 4, 3, 2, 0, 1, 2])
            .plan(10)
            .expect("positions are within the mailbox");
        assert_eq!(plan.total(), 6, "0-4 and 9 are six distinct positions");
        assert_eq!(
            plan.take(9),
            [0..5, 9..10],
            "runs ascend with repeats collapsed"
        );
    }

    #[test]
    fn an_out_of_range_position_is_named_with_the_length() {
        let error = Selection::Positions(vec![0, 3, 1])
            .plan(3)
            .expect_err("position 3 is past a mailbox of 3");
        assert!(
            matches!(
                error,
                MboxTurboError::PositionOutOfRange {
                    position: 3,
                    len: 3
                }
            ),
            "the error names position 3 and length 3"
        );
    }
}
