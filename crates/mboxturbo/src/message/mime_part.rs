//! One MIME part of a message: its kind, its place in the part tree, its headers and its contents.

use std::borrow::Cow;
use std::sync::OnceLock;
use std::{fmt, ptr};

use mail_parser::{MessagePart, PartKind};

use crate::mapped_file::FileSpan;
use crate::message::embedded_message::EmbeddedMessage;
use crate::message::fields::{self, Mail, attachment_bytes, is_inline_part};
use crate::message::header_block::HeaderBlock;
use crate::message::layout::Placement;
use crate::message::mime_section::{MimeSection, Numbering};

/// The value of a part's `Content-Disposition` header, matched in any case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContentDisposition<'mail> {
    /// `attachment`: offered as a download.
    Attachment,
    /// `inline`: meant to be rendered inside the message.
    Inline,
    /// Any other value, given in lower case. The original spelling is in
    /// `header_block().get("content-disposition")`.
    Other(&'mail str),
}

impl<'mail> ContentDisposition<'mail> {
    const fn parse(value: &'mail str) -> Self {
        if value.eq_ignore_ascii_case("attachment") {
            Self::Attachment
        } else if value.eq_ignore_ascii_case("inline") {
            Self::Inline
        } else {
            Self::Other(value)
        }
    }
}

/// What a MIME part holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MimePartKind {
    /// Any other non-container part, inline or attached.
    Binary,
    /// A `text/html` part.
    Html,
    /// A `message/rfc822` part whose embedded message the parser entered; its only child is the
    /// root part of that message. An `rfc822` part the parser did not enter (a message without a
    /// header block, a base64 message that is empty, or one past the depth or part limit)
    /// reports [`Text`](Self::Text) or [`Binary`](Self::Binary) and has no children.
    Message,
    /// A container whose children are the parts between its boundary lines.
    Multipart,
    /// A text part other than HTML, or a part without a type.
    Text,
}

/// One MIME part of a message: a copyable handle that walks the part tree.
///
/// Every handle borrows the [`MboxMessage`](crate::MboxMessage) it came from, so it cannot
/// outlive it. Two handles are equal when they are the same part of the same message.
///
/// Keeping a part after its message is dropped does not compile:
///
/// ```compile_fail,E0505
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let directory = tempfile::tempdir()?;
/// let path = directory.path().join("one.mbox");
/// let text = "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: kept\n\nhi\n";
/// std::fs::write(&path, text)?;
/// // SAFETY: nothing writes the temporary file while the mailbox lives.
/// let mailbox = unsafe { mboxturbo::Mailbox::open(&path)? };
/// let message = mailbox.message(0).ok_or("the mailbox holds one message")?;
/// let part = message.mime_parts().next().ok_or("the message has a root part")?;
/// drop(message);
/// assert!(part.parent().is_none());
/// # Ok(())
/// # }
/// ```
///
/// Every span a part gives borrows the message and ends with it; keep
/// [`FileSpan::range`] to outlive it. Its `Debug` text is the part's id, kind and body span,
/// however large the message.
#[derive(Clone, Copy)]
pub struct MimePart<'mail> {
    numbering: Numbering<'mail>,
    part: MessagePart<'mail>,
    placement: Placement<'mail>,
}

impl<'mail> MimePart<'mail> {
    pub(crate) fn all(
        mail: &'mail Mail<'_>,
        placement: Placement<'mail>,
        positions: &'mail OnceLock<Vec<u32>>,
    ) -> impl Iterator<Item = Self> + use<'mail> {
        let numbering = Numbering::new(mail, positions);
        mail.parts()
            .map(move |part| Self::new(part, placement, numbering))
    }

    /// The body as stored, still transfer-encoded: what follows the blank line that ends the
    /// header block, up to the line break before the part's closing boundary line.
    ///
    /// `None` when the body is empty, or has no place in the file (see
    /// [`header_block`](Self::header_block)). The span borrows the
    /// [`MboxMessage`](crate::MboxMessage) and ends with it; keep [`FileSpan::range`] to
    /// outlive it.
    #[must_use]
    pub fn body_span(&self) -> Option<FileSpan<'mail>> {
        self.placement
            .locate(self.part.offset_body()..self.part.offset_end())
    }

    /// The parts directly inside this one, in order: the parts of a multipart, or the root part
    /// of an embedded message. Empty for every other kind.
    pub fn children(&self) -> impl Iterator<Item = MimePart<'mail>> + use<'mail> {
        let (placement, numbering) = (self.placement, self.numbering);
        let embedded = self.part.nested().map(|inner| inner.root_part());
        self.part
            .children()
            .chain(embedded)
            .map(move |part| Self::new(part, placement, numbering))
    }

    /// The `Content-ID` as the parser gives it: the angle brackets are removed, so a field
    /// `<logo@example.com>` reads `logo@example.com`. `None` without the field.
    #[must_use]
    pub fn content_id(&self) -> Option<&'mail str> {
        self.part.content_id()
    }

    /// The full media type of `Content-Type` in lower case, such as `image/png`, the same as
    /// [`Attachment::content_type`](crate::Attachment::content_type) for the same part.
    ///
    /// Without a subtype it is the top-level type alone, such as `text`. `None` without the
    /// `Content-Type` header.
    #[must_use]
    pub fn content_type(&self) -> Option<String> {
        fields::part_content_type(&self.part)
    }

    /// The body with the transfer encoding (base64, quoted-printable) removed, equal to
    /// [`Attachment::data`](crate::Attachment::data) for the same part. Borrowed from the
    /// file when no encoding applies. For a `message/rfc822` part it is the bytes of the
    /// embedded message.
    #[must_use]
    pub fn data(&self) -> Cow<'mail, [u8]> {
        attachment_bytes(&self.part)
    }

    /// The `Content-Disposition` value; `None` when the part has no such header or it did not
    /// parse. Unlike [`is_attachment`](Self::is_attachment) it reports the header's own answer.
    #[must_use]
    pub fn disposition(&self) -> Option<ContentDisposition<'mail>> {
        let value = self.part.content_disposition()?;
        Some(ContentDisposition::parse(value.ctype()))
    }

    /// The message this part holds, as a message of its own: `Some` exactly when
    /// [`kind`](Self::kind) is [`MimePartKind::Message`].
    #[must_use]
    pub fn embedded_message(&self) -> Option<EmbeddedMessage<'mail>> {
        if self.kind() != MimePartKind::Message {
            return None;
        }
        let root = self.children().next()?;
        Some(EmbeddedMessage::new(root))
    }

    /// The file name from `Content-Disposition`, else the `name` of `Content-Type`.
    #[must_use]
    pub fn filename(&self) -> Option<&'mail str> {
        self.part.attachment_name()
    }

    /// The header fields of this part and the place of the block in the mbox file.
    ///
    /// The span is `None` for a part inside an embedded message that was decoded from base64 or
    /// quoted-printable, which has no place in the file. For a block that a boundary line cuts
    /// short, see [`HeaderField::span`](crate::HeaderField::span).
    #[must_use]
    pub fn header_block(&self) -> HeaderBlock<'mail> {
        HeaderBlock::new(&self.part, self.placement)
    }

    /// Whether the outermost message lists this part among its
    /// [`inline_parts`](crate::MboxEntry::inline_parts): not a multipart, not text (HTML parts
    /// count as text) and not an attachment, the rule behind the `inline_parts` column.
    ///
    /// This is not the header's own answer, which [`disposition`](Self::disposition) gives, and
    /// it differs from [`EntryAttachment::is_inline`](crate::EntryAttachment::is_inline), which
    /// answers the disposition question: a text part marked `inline` is not listed here. As for
    /// [`is_attachment`](Self::is_attachment), a part inside an embedded message is judged
    /// against that message's own lists.
    #[must_use]
    pub fn in_inline_parts(&self) -> bool {
        is_inline_part(&self.part)
    }

    /// Whether the message lists this part among its attachments.
    ///
    /// The answer is the parser's for the message the part is in: a part inside an embedded
    /// message is judged against that message's own lists, while
    /// [`MboxMessage::attachments`](crate::MboxMessage::attachments) lists the outermost message
    /// only. For the outermost message the parts that answer `true` are exactly those attachments.
    #[must_use]
    pub fn is_attachment(&self) -> bool {
        self.part.is_attachment()
    }

    fn is_message_root_multipart(&self) -> bool {
        self.kind() == MimePartKind::Multipart && self.part.parent().is_none()
    }

    /// What the part holds.
    #[must_use]
    pub fn kind(&self) -> MimePartKind {
        match self.part.kind() {
            PartKind::Text => MimePartKind::Text,
            PartKind::Html => MimePartKind::Html,
            PartKind::Binary | PartKind::InlineBinary => MimePartKind::Binary,
            PartKind::Multipart => MimePartKind::Multipart,
            PartKind::Message(_) => MimePartKind::Message,
        }
    }

    /// The subtype of `Content-Type` in lower case, such as `png`; the original spelling is in
    /// `header_block().get("content-type")`. `None` without the header or a subtype.
    #[must_use]
    pub fn media_subtype(&self) -> Option<&'mail str> {
        let content_type = self.part.content_type()?;
        content_type.subtype()
    }

    /// The top-level media type of `Content-Type` in lower case, such as `image`; the original
    /// spelling is in `header_block().get("content-type")`. `None` without the header.
    #[must_use]
    pub fn media_type(&self) -> Option<&'mail str> {
        self.part
            .content_type()
            .map(|content_type| content_type.ctype())
    }

    fn new(
        part: MessagePart<'mail>,
        placement: Placement<'mail>,
        numbering: Numbering<'mail>,
    ) -> Self {
        // A part decoded from an encoded embedded message indexes its own buffer, not the file.
        Self {
            part,
            placement: placement.with_source(part.message().source()),
            numbering,
        }
    }

    /// The part holding this one: the multipart it sits in, or for the root part of an embedded
    /// message the `message/rfc822` part that holds the message. `None` for the root part of the
    /// outermost message.
    #[must_use]
    pub fn parent(&self) -> Option<Self> {
        let holder = self
            .part
            .parent()
            .or_else(|| self.part.message().container())?;
        Some(Self::new(holder, self.placement, self.numbering))
    }

    /// The IMAP section number of this part (RFC 3501 section 6.4.5), such as `4.2.2.1`, which
    /// [`MboxMessage::mime_part`](crate::MboxMessage::mime_part) turns back into the part.
    ///
    /// `None` exactly for a multipart that is the root of the outermost message or of an embedded
    /// one: such a part has no number, and the numbers of its children continue from the part
    /// holding the message, if there is one. The first call on a message numbers every part of it
    /// in one pass; each call after that costs the depth of the part.
    #[must_use]
    pub fn section(&self) -> Option<MimeSection> {
        if self.is_message_root_multipart() {
            return None;
        }
        let mut numbers = Vec::new();
        let mut current = Some(*self);
        while let Some(part) = current {
            if !part.is_message_root_multipart() {
                numbers.push(part.numbering.position(part.part.id())?);
            }
            current = part.parent();
        }
        numbers.reverse();
        MimeSection::from_numbers(numbers)
    }

    /// The text of a text or HTML part, transfer-decoded and converted from its charset to UTF-8,
    /// borrowed when no conversion is needed. A charset that is missing or unknown reads as
    /// UTF-8, and bytes invalid in the charset become U+FFFD. `None` for every other part,
    /// multiparts and binary parts included; use [`data`](Self::data) for their bytes.
    #[must_use]
    pub fn text(&self) -> Option<Cow<'mail, str>> {
        self.part.text()
    }
}

impl fmt::Debug for MimePart<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MimePart")
            .field("id", &self.part.id())
            .field("kind", &self.kind())
            .field("body_span", &self.body_span())
            .finish()
    }
}

impl PartialEq for MimePart<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.part.id() == other.part.id()
            && ptr::eq(
                self.placement.message_bytes(),
                other.placement.message_bytes(),
            )
    }
}

impl Eq for MimePart<'_> {}
