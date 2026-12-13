//! The decoded bodies of an entry.

use std::borrow::Cow;

use mail_parser::{MessagePart, PartId, PartKind, html_to_text, text_to_html};

use crate::message::MboxMessage;

/// The text and HTML bodies of a message, decoded once and owned.
///
/// A part that sits in both lists is stored once, in the version it was written in; the other
/// version is converted on each read. A message whose MIME parse failed has no bodies.
#[derive(Debug, Default)]
pub struct MessageBody {
    html: Box<[usize]>,
    parsed: bool,
    parts: Box<[StoredPart]>,
    text: Box<[usize]>,
}

impl MessageBody {
    /// HTML bodies, the same items in the same order as [`MboxMessage::html_bodies`]. A text part
    /// is converted to HTML on each read.
    pub fn html_bodies(&self) -> impl Iterator<Item = Cow<'_, str>> {
        self.html
            .iter()
            .filter_map(|slot| self.parts.get(*slot))
            .map(StoredPart::as_html)
    }

    /// Whether the MIME parse worked, the same as [`MboxMessage::parse`]. When it is `false` the
    /// message has no bodies, which tells a failed parse from an empty message.
    #[must_use]
    pub const fn is_parsed(&self) -> bool {
        self.parsed
    }

    pub(super) fn read(message: &MboxMessage<'_>) -> Self {
        let Some(mail) = message.whole() else {
            return Self::default();
        };
        let mut store = Store::default();
        let text = store.list(mail.text_body());
        let html = store.list(mail.html_body());
        Self {
            html,
            parsed: true,
            parts: store.parts.into_boxed_slice(),
            text,
        }
    }

    /// Plain-text bodies, the same items in the same order as [`MboxMessage::text_bodies`]. An
    /// HTML part is converted to text on each read.
    pub fn text_bodies(&self) -> impl Iterator<Item = Cow<'_, str>> {
        self.text
            .iter()
            .filter_map(|slot| self.parts.get(*slot))
            .map(StoredPart::as_text)
    }
}

#[derive(Debug, Clone, Copy)]
enum StoredKind {
    Html,
    Text,
}

#[derive(Debug)]
struct StoredPart {
    kind: StoredKind,
    text: Box<str>,
}

impl StoredPart {
    fn as_html(&self) -> Cow<'_, str> {
        match self.kind {
            StoredKind::Html => Cow::Borrowed(&*self.text),
            StoredKind::Text => Cow::Owned(text_to_html(&self.text)),
        }
    }

    fn as_text(&self) -> Cow<'_, str> {
        match self.kind {
            StoredKind::Html => Cow::Owned(html_to_text(&self.text)),
            StoredKind::Text => Cow::Borrowed(&*self.text),
        }
    }
}

#[derive(Default)]
struct Store {
    ids: Vec<PartId>,
    parts: Vec<StoredPart>,
}

impl Store {
    fn intern(&mut self, part: &MessagePart<'_>) -> Option<usize> {
        let id = part.id();
        if let Some(slot) = self.ids.iter().position(|known| *known == id) {
            return Some(slot);
        }
        let text = part.text()?;
        self.ids.push(id);
        let kind = if matches!(part.kind(), PartKind::Html) {
            StoredKind::Html
        } else {
            StoredKind::Text
        };
        self.parts.push(StoredPart {
            kind,
            text: text.into_owned().into_boxed_str(),
        });
        self.parts.len().checked_sub(1)
    }

    fn list<'part>(&mut self, parts: impl Iterator<Item = MessagePart<'part>>) -> Box<[usize]> {
        parts.filter_map(|part| self.intern(&part)).collect()
    }
}
