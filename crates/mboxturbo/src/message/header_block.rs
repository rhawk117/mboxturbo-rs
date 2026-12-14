//! The header block of one message, field by field, with each field's place in the mbox file.

use std::borrow::Cow;
use std::fmt;
use std::ops::Range;

use mail_parser::{Header, Headers, MessagePart};

use crate::mapped_file::FileSpan;
use crate::message::fields::header_value;
use crate::message::from_line::FromLine;
use crate::message::layout::Placement;

const QUOTED_MARKER: &[u8] = b">From ";

/// The header block of a message: its fields in file order, and where the block is stored.
///
/// Reading it parses the header block only, never the bodies. Lookups ignore case and agree with
/// [`MboxMessage::header`](crate::MboxMessage::header). A message with no header lines gives a
/// block with no fields whose span is the blank line alone.
///
/// For the root part of an embedded message that starts with a `>From ` line, as `readpst`
/// writes, the line is not a field and not part of the block: no lookup or listing shows the
/// field the parser makes from it, and the span starts at the first real header.
///
/// The block and every span it gives borrow the [`MboxMessage`](crate::MboxMessage) and end with
/// it; keep [`FileSpan::range`] to outlive the message. Its `Debug` text holds no header text.
#[derive(Clone, Copy)]
pub struct HeaderBlock<'mail> {
    first_field: u32,
    from_line: Option<FromLine<'mail>>,
    headers: Headers<'mail>,
    placement: Placement<'mail>,
    span: Option<FileSpan<'mail>>,
}

impl<'mail> HeaderBlock<'mail> {
    /// Every field in file order, repeated names included.
    pub fn fields(&self) -> impl Iterator<Item = HeaderField<'mail>> + use<'mail> {
        let placement = self.placement;
        let first_field = self.first_field;
        self.headers
            .iter()
            .filter(move |header| header.offset_field() >= first_field)
            .map(move |header| HeaderField { header, placement })
    }

    /// The first field called `name` (any case), like
    /// [`MboxMessage::header`](crate::MboxMessage::header).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<HeaderField<'mail>> {
        self.get_all(name).next()
    }

    /// Every field called `name` (any case), in file order.
    pub fn get_all<'name>(
        &self,
        name: &'name str,
    ) -> impl Iterator<Item = HeaderField<'mail>> + use<'mail, 'name> {
        self.fields().filter(move |field| field.is_named(name))
    }

    pub(crate) const fn leading_from_line(&self) -> Option<FromLine<'mail>> {
        self.from_line
    }

    pub(crate) fn new(part: &MessagePart<'mail>, placement: Placement<'mail>) -> Self {
        let line = quoted_from_line(part);
        let first_field = line.as_ref().map_or(0, |range| range.end);
        let begin = line
            .as_ref()
            .map_or_else(|| part.offset_header(), |range| range.end);
        Self {
            first_field,
            from_line: line.and_then(|range| from_line_at(part, placement, range)),
            headers: part.headers(),
            placement,
            span: placement.locate(begin..part.offset_body()),
        }
    }

    /// The header lines and the blank line that ends them, with their place in the mbox file.
    ///
    /// A line holding only whitespace after a header field continues that field. One at the
    /// start of the block, or after a line without a colon, ends the block, and the span stops
    /// after it.
    ///
    /// `None` when the block is empty (a MIME part with no header lines and no blank line before
    /// its boundary) or has no place in the file. The span borrows the
    /// [`MboxMessage`](crate::MboxMessage) and ends with it; keep [`FileSpan::range`] to
    /// outlive it.
    #[must_use]
    pub const fn span(&self) -> Option<FileSpan<'mail>> {
        self.span
    }
}

impl fmt::Debug for HeaderBlock<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderBlock")
            .field("fields", &self.fields().count())
            .field("from_line", &self.from_line)
            .field("span", &self.span)
            .finish()
    }
}

/// One header field: its name as stored, its unfolded value and where it is stored.
///
/// The field and its span borrow the [`MboxMessage`](crate::MboxMessage) and end with it. Its
/// `Debug` text is the span alone, no header text.
#[derive(Clone, Copy)]
pub struct HeaderField<'mail> {
    header: Header<'mail>,
    placement: Placement<'mail>,
}

impl fmt::Debug for HeaderField<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderField")
            .field("span", &self.span())
            .finish()
    }
}

impl<'mail> HeaderField<'mail> {
    fn is_named(&self, name: &str) -> bool {
        self.header.name().as_str().eq_ignore_ascii_case(name)
    }

    /// The name spelled as stored, without the colon.
    #[must_use]
    pub fn name(&self) -> &'mail str {
        self.header.raw_name()
    }

    /// From the first byte of the name through the field's final line break, including the
    /// lines a fold adds.
    ///
    /// For the last field of a MIME part whose header block a boundary line cuts short, the span
    /// ends one line break past the block. `None` when the field has no place in the file.
    ///
    /// The span borrows the [`MboxMessage`](crate::MboxMessage) and ends with it; keep
    /// [`FileSpan::range`] to outlive it.
    #[must_use]
    pub fn span(&self) -> Option<FileSpan<'mail>> {
        self.placement
            .locate(self.header.offset_field()..self.header.offset_end())
    }

    /// The raw value unfolded onto one line, equal to what
    /// [`MboxMessage::header_values`](crate::MboxMessage::header_values) yields for the field.
    #[must_use]
    pub fn value(&self) -> Cow<'mail, str> {
        header_value(&self.header)
    }
}

fn quoted_from_line(part: &MessagePart<'_>) -> Option<Range<u32>> {
    if part.parent().is_some() || part.message().container().is_none() {
        return None;
    }
    let start = part.offset_header();
    let Ok(begin) = usize::try_from(start) else {
        return None;
    };
    let rest = part.message().source_bytes().get(begin..)?;
    let line = rest.split_inclusive(|byte| *byte == b'\n').next()?;
    if !line.starts_with(QUOTED_MARKER) {
        return None;
    }
    let Ok(length) = u32::try_from(line.len()) else {
        return None;
    };
    Some(start..start.checked_add(length)?)
}

fn from_line_at<'mail>(
    part: &MessagePart<'mail>,
    placement: Placement<'mail>,
    range: Range<u32>,
) -> Option<FromLine<'mail>> {
    let (Ok(begin), Ok(end)) = (usize::try_from(range.start), usize::try_from(range.end)) else {
        return None;
    };
    // The range was cut from this source, so its offsets lie inside it and `None` cannot occur.
    let line = part.message().source_bytes().get(begin..end)?;
    FromLine::new(line, placement.locate(range))
}
