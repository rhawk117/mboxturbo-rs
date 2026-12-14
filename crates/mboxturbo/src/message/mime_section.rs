//! The IMAP section number of a MIME part, such as `4.2.2.1`.

use std::fmt;
use std::ops::Range;
use std::str::FromStr;
use std::sync::OnceLock;

use mail_parser::PartId;

use crate::message::fields::Mail;
use crate::message::mime_part::{MimePart, MimePartKind};

/// The IMAP section number of a MIME part (RFC 3501 section 6.4.5): the position of the part
/// among its siblings at each level, joined by dots, such as `4.2.2.1`.
///
/// The outermost root part is `1` when it is not a multipart and has no number when it is. A
/// child of a multipart is the multipart's number, a dot and its 1-based position. The root of
/// an embedded message has no number when it is a multipart and is the holding part's number
/// followed by `.1` otherwise; the children of a multipart root are numbered from the holding
/// part. Get a part's number from [`MimePart::section`] and the part of a number from
/// [`MboxMessage::mime_part`](crate::MboxMessage::mime_part).
///
/// Each number is a plain decimal that fits in 32 bits, with no sign, no leading zero and no
/// zero. The `HEADER`, `TEXT` and `MIME` suffixes of the IMAP grammar are not numbers, so a text
/// that ends in one is malformed here.
///
/// ```
/// use mboxturbo::{MimeSection, MimeSectionError};
///
/// let section: MimeSection = "4.2.2.1".parse()?;
/// assert_eq!(section.to_string(), "4.2.2.1");
/// assert!(matches!(
///     "1..2".parse::<MimeSection>(),
///     Err(MimeSectionError::EmptyNumber { .. })
/// ));
/// # Ok::<(), MimeSectionError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MimeSection {
    numbers: Vec<u32>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Numbering<'mail> {
    mail: &'mail Mail<'mail>,
    positions: &'mail OnceLock<Vec<u32>>,
}

impl<'mail> Numbering<'mail> {
    pub(crate) const fn new(
        mail: &'mail Mail<'mail>,
        positions: &'mail OnceLock<Vec<u32>>,
    ) -> Self {
        Self { mail, positions }
    }

    pub(crate) fn position(&self, id: PartId) -> Option<u32> {
        let table = self.positions.get_or_init(|| build_positions(self.mail));
        let Ok(index) = usize::try_from(id) else {
            return None;
        };
        table.get(index).copied().filter(|position| *position != 0)
    }
}

impl MimeSection {
    pub(crate) fn from_numbers(numbers: Vec<u32>) -> Option<Self> {
        (!numbers.is_empty()).then_some(Self { numbers })
    }

    pub(crate) fn numbers(&self) -> &[u32] {
        &self.numbers
    }
}

impl fmt::Display for MimeSection {
    #[expect(
        clippy::renamed_function_params,
        reason = "the trait calls it `f`, a one-letter name the min_ident_chars lint bans"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, number) in self.numbers.iter().enumerate() {
            if index > 0 {
                formatter.write_str(".")?;
            }
            write!(formatter, "{number}")?;
        }
        Ok(())
    }
}

/// Why a text is not a section number. Every range is in bytes of the text that was parsed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum MimeSectionError {
    /// The text is empty: a section has at least one number.
    #[error("a section number needs at least one number, found no text")]
    Empty,
    /// Two dots in a row, or a dot at the start or the end of the text, leave a number out.
    #[error("the section number has an empty number at byte {}", range.start)]
    EmptyNumber {
        /// Where the number should be: an empty range at its byte offset.
        range: Range<usize>,
    },
    /// A number has a leading zero, such as `01`.
    #[error("the number at bytes {}..{} has a leading zero", range.start, range.end)]
    LeadingZero {
        /// The bytes of the offending number.
        range: Range<usize>,
    },
    /// A number holds something other than the digits `0` to `9`: a sign, as in `+1`, or a
    /// suffix such as `HEADER`.
    #[error("the number at bytes {}..{} is not plain digits", range.start, range.end)]
    NotDigits {
        /// The bytes of the offending number.
        range: Range<usize>,
    },
    /// A number is more than `u32::MAX`.
    #[error("the number at bytes {}..{} does not fit in 32 bits", range.start, range.end)]
    TooLarge {
        /// The bytes of the offending number.
        range: Range<usize>,
    },
    /// A number is zero; the first section is `1`.
    #[error("the number at bytes {}..{} is zero; numbers start at 1", range.start, range.end)]
    Zero {
        /// The bytes of the offending number.
        range: Range<usize>,
    },
}

impl FromStr for MimeSection {
    type Err = MimeSectionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.is_empty() {
            return Err(MimeSectionError::Empty);
        }
        let mut numbers = Vec::new();
        let mut start = 0_usize;
        for digits in text.split('.') {
            let end = start.saturating_add(digits.len());
            numbers.push(parse_number(digits, start..end)?);
            start = end.saturating_add(1);
        }
        Ok(Self { numbers })
    }
}

fn parse_number(digits: &str, range: Range<usize>) -> Result<u32, MimeSectionError> {
    if digits.is_empty() {
        return Err(MimeSectionError::EmptyNumber { range });
    }
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(MimeSectionError::NotDigits { range });
    }
    if digits.starts_with('0') {
        return Err(if digits.len() == 1 {
            MimeSectionError::Zero { range }
        } else {
            MimeSectionError::LeadingZero { range }
        });
    }
    digits
        .parse::<u32>()
        .map_err(|_overflow| MimeSectionError::TooLarge { range })
}

fn build_positions(mail: &Mail<'_>) -> Vec<u32> {
    let mut positions = vec![0_u32; mail.parts().len()];
    record(&mut positions, mail.root_part().id(), 1);
    for part in mail.parts() {
        let embedded = part.nested().map(|inner| inner.root_part());
        for (child, position) in part.children().chain(embedded).zip(1_u32..) {
            record(&mut positions, child.id(), position);
        }
    }
    positions
}

fn record(positions: &mut [u32], id: PartId, position: u32) {
    let Ok(index) = usize::try_from(id) else {
        return;
    };
    if let Some(slot) = positions.get_mut(index) {
        *slot = position;
    }
}

pub(crate) fn section_of(part: &MimePart<'_>) -> Option<MimeSection> {
    if is_message_root_multipart(part) {
        return None;
    }
    let mut numbers = Vec::new();
    let mut current = Some(*part);
    while let Some(step) = current {
        if !is_message_root_multipart(&step) {
            // The position table has one slot per part and part offsets lie inside their source
            // (`from_line_at` in header_block.rs), so a parsed part always has a position.
            numbers.push(step.position()?);
        }
        current = step.parent();
    }
    numbers.reverse();
    // A part that is not a message-root multipart pushes its own number, so `numbers` is never
    // empty for a parsed message.
    MimeSection::from_numbers(numbers)
}

fn is_message_root_multipart(part: &MimePart<'_>) -> bool {
    part.kind() == MimePartKind::Multipart && part.is_message_root()
}

pub(crate) fn find<'mail>(root: MimePart<'mail>, section: &MimeSection) -> Option<MimePart<'mail>> {
    let (first, rest) = section.numbers().split_first()?;
    let mut part = enter_message(root, *first)?;
    for number in rest {
        part = enter_part(part, *number)?;
    }
    Some(part)
}

fn nth_child(parent: MimePart<'_>, number: u32) -> Option<MimePart<'_>> {
    let Ok(position) = usize::try_from(number) else {
        return None;
    };
    parent.children().nth(position.checked_sub(1)?)
}

fn enter_message(root: MimePart<'_>, number: u32) -> Option<MimePart<'_>> {
    if root.kind() == MimePartKind::Multipart {
        return nth_child(root, number);
    }
    (number == 1).then_some(root)
}

fn enter_part(part: MimePart<'_>, number: u32) -> Option<MimePart<'_>> {
    match part.kind() {
        MimePartKind::Multipart => nth_child(part, number),
        MimePartKind::Message => enter_message(part.children().next()?, number),
        MimePartKind::Binary | MimePartKind::Html | MimePartKind::Text => None,
    }
}
