//! The header block of one message, field by field, with each field's place in the mbox file.

use std::borrow::Cow;

use mail_parser::{Header, Headers, MessagePart};

use crate::mapped_file::FileSpan;
use crate::message::fields::{strip_line_break, unfold};
use crate::message::layout::Placement;

/// The header block of a message: its fields in file order, and where the block is stored.
///
/// Reading it parses the header block only, never the bodies. Lookups ignore case and agree with
/// [`MboxMessage::header`](crate::MboxMessage::header). A message with no header lines gives a
/// block with no fields whose span is the blank line alone.
#[derive(Clone, Copy, Debug)]
pub struct HeaderBlock<'mail> {
    headers: Headers<'mail>,
    placement: Placement<'mail>,
    span: Option<FileSpan<'mail>>,
}

impl<'mail> HeaderBlock<'mail> {
    /// Every field in file order, repeated names included.
    pub fn fields(&self) -> impl Iterator<Item = HeaderField<'mail>> + use<'mail> {
        let placement = self.placement;
        self.headers
            .iter()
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

    pub(crate) fn new(part: &MessagePart<'mail>, placement: Placement<'mail>) -> Self {
        Self {
            headers: part.headers(),
            placement,
            span: placement.locate(part.offset_header()..part.offset_body()),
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
        unfold(String::from_utf8_lossy(strip_line_break(
            self.header.raw_value(),
        )))
    }
}
