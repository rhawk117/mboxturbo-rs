use std::fmt;
use std::ops::Range;

#[derive(Debug, Eq, PartialEq)]
pub(crate) enum SelectError {
    Malformed { spec: String },
    OutOfRange { len: usize, position: usize },
}

impl fmt::Display for SelectError {
    #[expect(
        clippy::renamed_function_params,
        reason = "the trait calls it `f`, a one-letter name the min_ident_chars lint bans"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { spec } => write!(
                formatter,
                "malformed selection `{spec}`: expected a position `N` or a range `A..B`"
            ),
            Self::OutOfRange { len, position } => write!(
                formatter,
                "message position {position} is out of range for a mailbox of {len} messages"
            ),
        }
    }
}

pub(crate) fn parse_all(lists: &[String]) -> Result<Vec<Range<usize>>, SelectError> {
    let mut ranges = Vec::new();
    for list in lists {
        ranges.extend(parse_list(list)?);
    }
    Ok(ranges)
}

fn parse_list(list: &str) -> Result<Vec<Range<usize>>, SelectError> {
    list.split(',').map(parse_spec).collect()
}

fn parse_spec(spec: &str) -> Result<Range<usize>, SelectError> {
    let malformed = || SelectError::Malformed {
        spec: spec.to_owned(),
    };
    let number = |text: &str| text.trim().parse::<usize>().map_err(|_error| malformed());
    let (start, end) = if let Some((first, last)) = spec.split_once("..") {
        (number(first)?, number(last)?)
    } else {
        let position = number(spec)?;
        (position, position.checked_add(1).ok_or_else(malformed)?)
    };
    if start > end {
        return Err(malformed());
    }
    Ok(start..end)
}

pub(crate) fn positions(
    mut ranges: Vec<Range<usize>>,
    len: usize,
) -> Result<Vec<usize>, SelectError> {
    ranges.retain(|range| !range.is_empty());
    if let Some(past) = ranges.iter().find(|range| range.end > len) {
        return Err(SelectError::OutOfRange {
            len,
            position: past.start.max(len),
        });
    }
    ranges.sort_by_key(|range| range.start);
    let mut positions: Vec<usize> = ranges.into_iter().flatten().collect();
    positions.sort_unstable();
    positions.dedup();
    Ok(positions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_position_selects_just_that_message() {
        let ranges = parse_list("5").expect("a bare position is well formed");
        assert_eq!(positions(ranges, 10), Ok(vec![5]), "N means only message N");
    }

    #[test]
    fn overlapping_ranges_and_repeats_collapse_to_ascending_positions() {
        let ranges = parse_list("4..6,1..3,2..5,1").expect("every spec is well formed");
        assert_eq!(
            positions(ranges, 10),
            Ok(vec![1, 2, 3, 4, 5]),
            "the union is sorted without duplicates"
        );
    }

    #[test]
    fn an_empty_range_selects_nothing_even_past_the_end() {
        assert_eq!(
            positions(parse_list("9..9").expect("a..a is well formed"), 3),
            Ok(Vec::new()),
            "a..a holds no position"
        );
    }

    #[test]
    fn a_range_running_past_the_end_names_the_first_missing_position() {
        let ranges =
            parse_list("1..9").expect("a range with a start before its end is well formed");
        assert_eq!(
            positions(ranges, 4),
            Err(SelectError::OutOfRange {
                len: 4,
                position: 4
            }),
            "positions 4.. do not exist"
        );
    }

    #[test]
    fn a_start_past_the_end_names_that_start() {
        let ranges =
            parse_list("7..9").expect("a range with a start before its end is well formed");
        assert_eq!(
            positions(ranges, 4),
            Err(SelectError::OutOfRange {
                len: 4,
                position: 7
            }),
            "the range starts after the last message"
        );
    }

    #[test]
    fn malformed_specs_are_rejected_with_their_text() {
        for bad in ["", "a", "-1", "3..1", "1..2..3", "1,,2", "..", "1.."] {
            assert!(
                matches!(parse_list(bad), Err(SelectError::Malformed { .. })),
                "`{bad}` is not a valid selection"
            );
        }
    }

    #[test]
    fn the_largest_position_does_not_overflow_the_range_end() {
        let max = usize::MAX.to_string();
        assert_eq!(
            parse_list(&max),
            Err(SelectError::Malformed { spec: max }),
            "MAX..MAX+1 is unrepresentable"
        );
    }
}
