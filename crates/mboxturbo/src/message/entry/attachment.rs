//! The attachments of an entry: where each one sits in the raw bytes, decoded when read.

use std::borrow::Cow;
use std::ops::Range;

use mail_parser::{ContentType, Encoding, MessagePart, MessageRef, Source};

use crate::message::fields::strip_separator;
use crate::message::{MboxMessage, full_media_type};

/// One attachment of a [`MboxEntry`](super::MboxEntry), borrowed from the entry.
///
/// Its names are read when the entry is made. Its data is decoded on each call to
/// [`data`](Self::data), so an entry whose attachments are never read pays nothing for them.
#[derive(Debug, Clone, Copy)]
pub struct EntryAttachment<'entry> {
    raw: &'entry [u8],
    stored: &'entry StoredAttachment,
}

impl<'entry> EntryAttachment<'entry> {
    /// `Content-ID:` without the angle brackets.
    #[must_use]
    pub fn content_id(&self) -> Option<&'entry str> {
        self.stored.content_id.as_deref()
    }

    /// The full media type, such as `application/pdf`, the same as
    /// [`Attachment::content_type`](crate::Attachment::content_type).
    #[must_use]
    pub fn content_type(&self) -> Option<&'entry str> {
        self.stored.content_type.as_deref()
    }

    /// The contents with the transfer encoding removed, the same bytes as
    /// [`Attachment::data`](crate::Attachment::data). A nested message is its own bytes as
    /// written. The bytes are borrowed unless they had to be decoded, and are decoded again on
    /// each call.
    #[must_use]
    pub fn data(&self) -> Cow<'entry, [u8]> {
        self.stored.data.read(self.raw)
    }

    /// File name from `Content-Disposition` or `Content-Type`.
    #[must_use]
    pub fn filename(&self) -> Option<&'entry str> {
        self.stored.filename.as_deref()
    }

    /// Whether the part is marked `Content-Disposition: inline`.
    #[must_use]
    pub const fn is_inline(&self) -> bool {
        self.stored.inline
    }

    pub(super) const fn new(raw: &'entry [u8], stored: &'entry StoredAttachment) -> Self {
        Self { raw, stored }
    }
}

#[derive(Debug)]
pub(super) struct StoredAttachment {
    content_id: Option<Box<str>>,
    content_type: Option<Box<str>>,
    data: Data,
    filename: Option<Box<str>>,
    inline: bool,
}

impl StoredAttachment {
    fn new(part: &MessagePart<'_>, layout: &Layout) -> Self {
        let content_type = part.content_type();
        Self {
            content_id: part.content_id().map(Box::from),
            content_type: full_media_type(
                content_type.as_ref().map(ContentType::ctype),
                content_type.as_ref().and_then(ContentType::subtype),
            )
            .map(String::into_boxed_str),
            data: Data::locate(part, layout),
            filename: part.attachment_name().map(Box::from),
            inline: part.is_inline(),
        }
    }
}

#[derive(Debug)]
enum Data {
    Owned(Box<[u8]>),
    Raw {
        encoding: Encoding,
        span: Range<usize>,
    },
}

impl Data {
    fn locate(part: &MessagePart<'_>, layout: &Layout) -> Self {
        part.nested().map_or_else(
            || Self::plain(part, layout),
            |nested| Self::nested(&nested, layout),
        )
    }

    fn nested(nested: &MessageRef<'_>, layout: &Layout) -> Self {
        let root = nested.root_part();
        let located = layout.locate(nested.source(), root.offset_header()..root.offset_end());
        located.map_or_else(
            || Self::Owned(Box::from(nested.raw())),
            |span| Self::Raw {
                encoding: Encoding::None,
                span,
            },
        )
    }

    fn plain(part: &MessagePart<'_>, layout: &Layout) -> Self {
        let source = part.message().source();
        let located = layout.locate(source, part.offset_body()..part.offset_end());
        located.map_or_else(
            || Self::Owned(part.decoded().into_owned().into_boxed_slice()),
            |span| Self::Raw {
                encoding: part.encoding(),
                span,
            },
        )
    }

    fn read<'data>(&'data self, raw: &'data [u8]) -> Cow<'data, [u8]> {
        match self {
            Self::Owned(bytes) => Cow::Borrowed(bytes),
            Self::Raw { encoding, span } => {
                let Some(bytes) = raw.get(span.start..span.end) else {
                    return Cow::Borrowed(&[]);
                };
                encoding.decode(bytes)
            },
        }
    }
}

/// How the parser's offsets map onto the entry's raw bytes: the parser saw the bytes after the
/// separator line, the entry keeps the line.
struct Layout {
    len: usize,
    shift: usize,
}

impl Layout {
    fn locate(&self, source: Source, parsed: Range<u32>) -> Option<Range<usize>> {
        if !matches!(source, Source::Raw) {
            return None;
        }
        let (Ok(first), Ok(last)) = (usize::try_from(parsed.start), usize::try_from(parsed.end))
        else {
            return None;
        };
        let begin = first.checked_add(self.shift)?;
        let finish = last.checked_add(self.shift)?;
        (begin <= finish && finish <= self.len).then_some(begin..finish)
    }

    fn new(raw: &[u8]) -> Self {
        Self {
            len: raw.len(),
            shift: raw.len().saturating_sub(strip_separator(raw).len()),
        }
    }
}

pub(super) fn read(message: &MboxMessage<'_>) -> Box<[StoredAttachment]> {
    let Some(mail) = message.whole() else {
        return Box::default();
    };
    let layout = Layout::new(message.raw());
    mail.attachments()
        .map(|part| StoredAttachment::new(&part, &layout))
        .collect()
}
