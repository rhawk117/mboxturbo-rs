//! One MIME part of a message: its kind, its place in the part tree and where it is stored.

use std::ptr;

use mail_parser::{MessagePart, PartKind};

use crate::mapped_file::FileSpan;
use crate::message::fields::Mail;
use crate::message::header_block::HeaderBlock;
use crate::message::layout::Placement;

/// What a MIME part holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MimePartKind {
    /// Any other non-container part, inline or attached.
    Binary,
    /// A `text/html` part.
    Html,
    /// A `message/rfc822` part whose embedded message the parser entered; its only child is the
    /// root part of that message. An `rfc822` part the parser did not enter (an empty message, or
    /// one past the depth or part limit) reports [`Text`](Self::Text) or
    /// [`Binary`](Self::Binary) and has no children.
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
#[derive(Clone, Copy, Debug)]
pub struct MimePart<'mail> {
    part: MessagePart<'mail>,
    placement: Placement<'mail>,
}

impl<'mail> MimePart<'mail> {
    pub(crate) fn all(
        mail: &'mail Mail<'_>,
        placement: Placement<'mail>,
    ) -> impl Iterator<Item = Self> + use<'mail> {
        mail.parts().map(move |part| Self::new(part, placement))
    }

    /// The body as stored, still transfer-encoded: what follows the blank line that ends the
    /// header block, up to the line break before the part's closing boundary line.
    ///
    /// `None` when the body is empty, or has no place in the file (see
    /// [`header_block`](Self::header_block)).
    #[must_use]
    pub fn body_span(&self) -> Option<FileSpan<'mail>> {
        self.placement
            .locate(self.part.offset_body()..self.part.offset_end())
    }

    /// The parts directly inside this one, in order: the parts of a multipart, or the root part
    /// of an embedded message. Empty for every other kind.
    pub fn children(&self) -> impl Iterator<Item = MimePart<'mail>> + use<'mail> {
        let placement = self.placement;
        let embedded = self.part.nested().map(|inner| inner.root_part());
        self.part
            .children()
            .chain(embedded)
            .map(move |part| Self::new(part, placement))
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

    fn new(part: MessagePart<'mail>, placement: Placement<'mail>) -> Self {
        // A part decoded from an encoded embedded message indexes its own buffer, not the file.
        Self {
            part,
            placement: placement.with_source(part.message().source()),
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
        Some(Self::new(holder, self.placement))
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
