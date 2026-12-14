//! The header block of one message, field by field, with each field's place in the mbox file.

use std::borrow::Cow;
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
#[derive(Clone, Copy, Debug)]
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
    /// A line holding only whitespace continues the headers, so it does not end them. `None`
    /// when the block has no place in the file.
    #[must_use]
    pub const fn span(&self) -> Option<FileSpan<'mail>> {
        self.span
    }
}

/// One header field: its name as stored, its unfolded value and where it is stored.
#[derive(Clone, Copy, Debug)]
pub struct HeaderField<'mail> {
    header: Header<'mail>,
    placement: Placement<'mail>,
}

impl<'mail> HeaderField<'mail> {
    fn is_named(&self, name: &str) -> bool {
        self.header.name().as_str().eq_ignore_ascii_case(name)
    }

    /// The name spelled as stored, without the colon.
    #[must_use]
    pub fn name(&self) -> Cow<'mail, str> {
        Cow::Borrowed(self.header.raw_name())
    }

    /// From the first byte of the name through the field's final line break, including the
    /// lines a fold adds.
    ///
    /// For the last field of a MIME part whose header block a boundary line cuts short, the span
    /// ends one line break past the block. `None` when the field has no place in the file.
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
    let line = part.message().source_bytes().get(begin..end)?;
    FromLine::new(line, placement.locate(range))
}
