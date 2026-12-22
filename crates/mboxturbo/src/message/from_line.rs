use std::borrow::Cow;
use std::fmt;

use crate::mapped_file::FileSpan;
use crate::message::fields::{SEPARATOR, strip_line_break};

struct FromLineParts<'bytes> {
    date: &'bytes [u8],
    sender: &'bytes [u8],
}

/// The mbox `From ` line of a message: the sender and date its writer put there, and where the
/// line is stored.
///
/// Both are read as written. The date is not parsed or normalized, and invalid UTF-8 is replaced.
/// Reading them runs no MIME or header parse.
///
/// The line from [`MboxMessage::from_line`](crate::MboxMessage::from_line) lives as long as the
/// mailbox; the one from [`EmbeddedMessage::from_line`](crate::EmbeddedMessage::from_line)
/// borrows the [`MboxMessage`](crate::MboxMessage) and ends with it. Its `Debug` text is the
/// span alone, no sender or date.
#[derive(Clone, Copy)]
pub struct FromLine<'mail> {
    date: &'mail [u8],
    sender: &'mail [u8],
    span: Option<FileSpan<'mail>>,
}

impl fmt::Debug for FromLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FromLine")
            .field("span", &self.span)
            .finish()
    }
}

impl<'mail> FromLine<'mail> {
    /// The date text after the sender, with surrounding whitespace trimmed; `None` when the line
    /// has none.
    #[must_use]
    pub fn date(&self) -> Option<Cow<'mail, str>> {
        (!self.date.is_empty()).then(|| String::from_utf8_lossy(self.date))
    }

    pub(crate) fn new(line: &'mail [u8], span: Option<FileSpan<'mail>>) -> Option<Self> {
        let text = line.strip_prefix(b">").unwrap_or(line);
        let rest = strip_line_break(text.strip_prefix(SEPARATOR)?);
        let FromLineParts { date, sender } = split_sender(rest);
        Some(Self {
            date: date.trim_ascii(),
            sender,
            span,
        })
    }

    /// The sender: the text up to the first space, or, when the line has a double quote right
    /// after `From `, the text between that quote and the last double quote of the line. An empty
    /// sender gives an empty string.
    #[must_use]
    pub fn sender(&self) -> Cow<'mail, str> {
        String::from_utf8_lossy(self.sender)
    }

    /// The whole stored line, line break included, with its place in the mbox file.
    ///
    /// `None` when the line has no place in the file, such as a `>From ` line inside an embedded
    /// message that is stored transfer-encoded. For
    /// [`MboxMessage::from_line`](crate::MboxMessage::from_line) it is always `Some`, and lives
    /// as long as the mailbox; for an embedded message it borrows the
    /// [`MboxMessage`](crate::MboxMessage) and ends with it. Keep
    /// [`FileSpan::range`] to outlive it.
    #[must_use]
    pub const fn span(&self) -> Option<FileSpan<'mail>> {
        self.span
    }
}

fn split_sender(rest: &[u8]) -> FromLineParts<'_> {
    if let Some(quoted) = quoted_sender(rest) {
        return quoted;
    }
    let end = memchr::memchr(b' ', rest).unwrap_or(rest.len());
    let (sender, date) = rest.split_at_checked(end).unwrap_or((rest, &[]));
    FromLineParts { date, sender }
}

fn quoted_sender(rest: &[u8]) -> Option<FromLineParts<'_>> {
    let inside = rest.strip_prefix(b"\"")?;
    let closing = memchr::memrchr(b'"', inside)?;
    let (sender, after) = inside.split_at_checked(closing)?;
    Some(FromLineParts {
        date: after.get(1..)?,
        sender,
    })
}
