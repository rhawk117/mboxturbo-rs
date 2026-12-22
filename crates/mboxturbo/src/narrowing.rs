//! A pass over a mailbox that narrows it by positions, then date bounds.

use crate::error::MboxTurboError;
use crate::export::CancelToken;
use crate::mailbox::selection::checked_positions;
pub use crate::mailbox::{DateBounds, Selection};
use crate::mailbox::{DateRange, Mailbox};

/// What narrows a mailbox: positions, then date bounds.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct Narrowing {
    dates: DateBounds,
    positions: Vec<Vec<usize>>,
}

/// The messages [`Narrowing::select`] kept.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Narrowed {
    /// How many positions `selection` yields.
    pub count: usize,
    /// The undated messages among the candidates the date step looked at; `None` when neither
    /// bound was given.
    pub excluded_undated: Option<usize>,
    /// [`Selection::All`] when nothing narrows; otherwise [`Selection::Positions`], ascending
    /// and without repeats.
    pub selection: Selection,
}

impl Narrowed {
    /// `None` when every message is kept; otherwise the kept positions, ascending, each once.
    #[must_use]
    pub fn into_positions(self) -> Option<Vec<usize>> {
        match self.selection {
            Selection::All => None,
            Selection::Positions(positions) => Some(positions),
            // `select` never yields ranges, but `Selection` is matched exhaustively in core.
            Selection::Ranges(ranges) => {
                let mut positions: Vec<usize> = ranges.into_iter().flatten().collect();
                positions.sort_unstable();
                positions.dedup();
                Some(positions)
            },
        }
    }
}

impl Narrowing {
    fn dated(dates: DateBounds, mailbox: &Mailbox, kept: Option<&[usize]>) -> DateRange {
        kept.map_or_else(
            || mailbox.dates_among(0..mailbox.len(), dates),
            |positions| mailbox.dates_among(positions.iter().copied(), dates),
        )
    }

    /// This narrowing keeping only the messages whose index date `bounds` admit. A message with
    /// no index date is dropped once either bound is given.
    pub const fn dates(mut self, bounds: DateBounds) -> Self {
        self.dates = bounds;
        self
    }

    fn intersected(
        lists: Vec<Vec<usize>>,
        len: usize,
    ) -> Result<Option<Vec<usize>>, MboxTurboError> {
        let mut kept: Option<Vec<usize>> = None;
        for given in lists {
            let checked = checked_positions(given, len)?;
            kept = Some(match kept {
                Some(rows) => rows
                    .into_iter()
                    .filter(|row| checked.binary_search(row).is_ok())
                    .collect(),
                None => checked,
            });
        }
        Ok(kept)
    }

    /// A narrowing that keeps every message.
    pub const fn new() -> Self {
        Self {
            dates: DateBounds::new(None, None),
            positions: Vec::new(),
        }
    }

    /// This narrowing starting from `positions`, in any order, repeats allowed.
    ///
    /// Calling this again keeps only the positions present in every call, so the result is
    /// their intersection in ascending order. [`Narrowing::select`] checks every call's
    /// positions against the mailbox, whatever the intersection holds.
    pub fn positions(mut self, positions: Vec<usize>) -> Self {
        self.positions.push(positions);
        self
    }

    /// The messages of `mailbox` that pass the positions, then the date bounds.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::PositionOutOfRange`] for the first given position at or past the
    /// mailbox length, in the order given (calls to [`Narrowing::positions`] checked in turn) and
    /// before the bounds are applied; [`MboxTurboError::Cancelled`], with no target and nothing
    /// written, when `cancel` is cancelled at the start or after the date step.
    pub fn select(
        self,
        mailbox: &Mailbox,
        cancel: Option<&CancelToken>,
    ) -> Result<Narrowed, MboxTurboError> {
        fail_if_cancelled(cancel)?;
        let mut kept = Self::intersected(self.positions, mailbox.len())?;
        let mut excluded_undated = None;
        if !self.dates.is_unbounded() {
            let range = Self::dated(self.dates, mailbox, kept.as_deref());
            excluded_undated = Some(range.undated);
            kept = Some(range.positions);
        }
        fail_if_cancelled(cancel)?;
        let (count, selection) = kept.map_or((mailbox.len(), Selection::All), |positions| {
            (positions.len(), Selection::Positions(positions))
        });
        Ok(Narrowed {
            count,
            excluded_undated,
            selection,
        })
    }
}

fn fail_if_cancelled(cancel: Option<&CancelToken>) -> Result<(), MboxTurboError> {
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MboxTurboError::Cancelled {
            target: None,
            written: 0,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Narrowed, Selection};

    #[test]
    fn ranges_flatten_into_ascending_distinct_positions() {
        let narrowed = Narrowed {
            count: 5,
            excluded_undated: None,
            selection: Selection::Ranges(vec![4..6, 0..2, 1..3]),
        };
        assert_eq!(
            narrowed.into_positions(),
            Some(vec![0, 1, 2, 4, 5]),
            "ranges in any order and overlap become sorted distinct positions"
        );
    }
}
