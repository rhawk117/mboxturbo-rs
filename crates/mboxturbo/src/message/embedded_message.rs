//! A message embedded in another one, read as a message of its own.

use std::iter;

use crate::message::from_line::FromLine;
use crate::message::header_block::HeaderBlock;
use crate::message::mime_part::MimePart;

/// A message held by a `message/rfc822` part, read as a message of its own.
///
/// Reach it through [`MimePart::embedded_message`]. It borrows the
/// [`MboxMessage`](crate::MboxMessage) it came from, and so does every span reached through it:
/// the spans end with the message, so keep [`FileSpan::range`](crate::FileSpan::range) to outlive
/// it. Its `Debug` text is that of its root part.
#[derive(Clone, Copy, Debug)]
pub struct EmbeddedMessage<'mail> {
    root: MimePart<'mail>,
}

impl<'mail> EmbeddedMessage<'mail> {
    /// The `>From ` line `readpst` writes in front of the embedded message, read as a
    /// [`FromLine`]. `None` when the message does not start with that line. Only a first line
    /// starting with `>From ` counts: `From : bob@example.com` is a header field.
    ///
    /// The line's [`span`](FromLine::span) is `None` when the embedded message is stored
    /// transfer-encoded. The line is not in [`header_block`](Self::header_block), but it stays in
    /// the bytes of [`MimePart::data`] for the holding part.
    #[expect(
        clippy::wrong_self_convention,
        reason = "the name matches MboxMessage::from_line; the view borrows the message's bytes"
    )]
    #[must_use]
    pub fn from_line(&self) -> Option<FromLine<'mail>> {
        self.header_block().leading_from_line()
    }

    /// The header block of the embedded message, starting at its first real header: the
    /// [`from_line`](Self::from_line) is not part of it.
    #[must_use]
    pub fn header_block(&self) -> HeaderBlock<'mail> {
        self.root.header_block()
    }

    /// Every MIME part of the embedded message: its root first, then the others in document
    /// order, messages embedded deeper included. A container comes before its children.
    pub fn mime_parts(&self) -> impl Iterator<Item = MimePart<'mail>> + use<'mail> {
        let mut stack = vec![self.root];
        iter::from_fn(move || {
            let part = stack.pop()?;
            let kept = stack.len();
            stack.extend(part.children());
            if let Some(added) = stack.get_mut(kept..) {
                added.reverse();
            }
            Some(part)
        })
    }

    pub(crate) const fn new(root: MimePart<'mail>) -> Self {
        Self { root }
    }
}
