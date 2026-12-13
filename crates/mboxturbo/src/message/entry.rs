//! A message that owns its bytes and decoded headers, so it outlives the mailbox.

mod attachment;
mod body;

use std::hash::{Hash, Hasher};
use std::mem;

use mail_parser::AddressList;

pub use self::attachment::EntryAttachment;
use self::attachment::StoredAttachment;
pub use self::body::MessageBody;
use super::fields::{self, Mail};
use super::{Address, MboxMessage, Timestamp};

/// A message that owns its raw bytes and its decoded headers.
///
/// Unlike [`MboxMessage`], it holds nothing of the mailbox it came from, so it can be kept after
/// the mailbox is dropped. Two entries are equal, and hash alike, when their raw bytes are equal,
/// whatever their positions or headers.
#[derive(Debug)]
pub struct MboxEntry {
    attachments: Box<[StoredAttachment]>,
    body: MessageBody,
    headers: MessageHeaders,
    inline: Box<[StoredAttachment]>,
    position: usize,
    raw: Box<[u8]>,
}

impl MboxEntry {
    /// Every attachment, the same parts in the same order as [`MboxMessage::attachments`]. Each
    /// one is decoded only when its data is read.
    pub fn attachments(&self) -> impl Iterator<Item = EntryAttachment<'_>> {
        self.attachments
            .iter()
            .map(|stored| EntryAttachment::new(&self.raw, stored))
    }

    /// The decoded text and HTML bodies, read once when the entry was made.
    #[must_use]
    pub const fn body(&self) -> &MessageBody {
        &self.body
    }

    /// The decoded headers, read once when the entry was made.
    #[must_use]
    pub const fn headers(&self) -> &MessageHeaders {
        &self.headers
    }

    /// The parts that are neither containers, text bodies nor in
    /// [`attachments`](Self::attachments), in message order: an inline image shown with the
    /// bodies is the usual one. Together with the attachments they hold every non-text leaf
    /// part of the message once. A nested message is one part and its own parts are not listed.
    /// Decoded like the attachments.
    pub fn inline_parts(&self) -> impl Iterator<Item = EntryAttachment<'_>> {
        self.inline
            .iter()
            .map(|stored| EntryAttachment::new(&self.raw, stored))
    }

    pub(super) fn new(message: &MboxMessage<'_>) -> Self {
        let body = MessageBody::read(message);
        let (attachments, inline) = attachment::read(message);
        Self {
            attachments,
            body,
            headers: MessageHeaders::read(message),
            inline,
            position: message.position(),
            raw: Box::from(message.raw()),
        }
    }

    /// The zero-based position the message had in its mailbox. It plays no part in equality.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Raw bytes exactly as stored, including the mbox `From ` separator line.
    #[must_use]
    pub const fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Decodes the data of the attachments and the inline parts now, so every later `data()` is
    /// borrowed from the entry. Data that needed no decoding stays a range of the raw bytes.
    /// Nothing else about the entry changes.
    #[must_use]
    pub fn with_decoded_attachments(mut self) -> Self {
        self.attachments = attachment::decode_ahead(mem::take(&mut self.attachments), &self.raw);
        self.inline = attachment::decode_ahead(mem::take(&mut self.inline), &self.raw);
        self
    }
}

impl PartialEq for MboxEntry {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for MboxEntry {}

impl Hash for MboxEntry {
    fn hash<H>(&self, state: &mut H)
    where
        H: Hasher,
    {
        self.raw.hash(state);
    }
}

/// The headers of a message, decoded once and owned.
///
/// A damaged message gives empty fields: no subject, no addresses and no header lines.
#[derive(Debug, Default)]
pub struct MessageHeaders {
    cc: Box<[OwnedAddress]>,
    date: Option<Timestamp>,
    fields: Box<[Field]>,
    from: Box<[OwnedAddress]>,
    message_id: Option<Box<str>>,
    reply_to: Box<[OwnedAddress]>,
    subject: Option<Box<str>>,
    text: Box<str>,
    to: Box<[OwnedAddress]>,
}

impl MessageHeaders {
    /// Every address in `Cc:`.
    pub fn cc(&self) -> impl Iterator<Item = Address<'_>> {
        borrow_all(&self.cc)
    }

    /// `Date:` resolved to UTC, or `None` when absent or invalid; the same as
    /// [`MboxMessage::date`].
    #[must_use]
    pub const fn date(&self) -> Option<Timestamp> {
        self.date
    }

    /// Every header in file order, repeats included, as the name written in the message and the
    /// raw value unfolded onto one line.
    pub fn fields(&self) -> impl Iterator<Item = (&str, &str)> {
        self.fields.iter().map(|field| field.parts(&self.text))
    }

    /// Every address in `From:`.
    pub fn from(&self) -> impl Iterator<Item = Address<'_>> {
        borrow_all(&self.from)
    }

    /// First value of the header called `name` (any case), the same as
    /// [`MboxMessage::header`].
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields()
            .find(|(written, _)| written.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    /// Every value of the header called `name` (any case) in file order, the same as
    /// [`MboxMessage::header_values`]. The iterator borrows `name`.
    pub fn get_all<'headers>(
        &'headers self,
        name: &'headers str,
    ) -> impl Iterator<Item = &'headers str> {
        self.fields()
            .filter(move |(written, _)| written.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
    }

    /// `Message-ID:` without the angle brackets.
    #[must_use]
    pub fn message_id(&self) -> Option<&str> {
        self.message_id.as_deref()
    }

    fn read(message: &MboxMessage<'_>) -> Self {
        let Some(mail) = message.head() else {
            return Self {
                date: message.date(),
                ..Self::default()
            };
        };
        let (text, fields) = read_fields(mail);
        Self {
            cc: own_all(mail.cc()),
            date: message.date(),
            fields,
            from: own_all(mail.from()),
            message_id: mail.message_id().map(Box::from),
            reply_to: own_all(mail.reply_to()),
            subject: mail.subject().map(Box::from),
            text,
            to: own_all(mail.to()),
        }
    }

    /// Every address in `Reply-To:`.
    pub fn reply_to(&self) -> impl Iterator<Item = Address<'_>> {
        borrow_all(&self.reply_to)
    }

    /// Decoded `Subject:`.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.subject.as_deref()
    }

    /// Every address in `To:`.
    pub fn to(&self) -> impl Iterator<Item = Address<'_>> {
        borrow_all(&self.to)
    }
}

#[derive(Debug)]
struct OwnedAddress {
    email: Option<Box<str>>,
    name: Option<Box<str>>,
}

impl OwnedAddress {
    fn borrow(&self) -> Address<'_> {
        Address {
            email: self.email.as_deref(),
            name: self.name.as_deref(),
        }
    }
}

#[derive(Debug)]
struct Field {
    end: usize,
    split: usize,
    start: usize,
}

impl Field {
    #[expect(
        clippy::disallowed_methods,
        reason = "read_fields built every span inside its own buffer, so the slices exist and the \
                  empty default is unreachable"
    )]
    fn parts<'text>(&self, text: &'text str) -> (&'text str, &'text str) {
        let name = text.get(self.start..self.split).unwrap_or_default();
        let value = text.get(self.split..self.end).unwrap_or_default();
        (name, value)
    }
}

fn borrow_all(addresses: &[OwnedAddress]) -> impl Iterator<Item = Address<'_>> {
    addresses.iter().map(OwnedAddress::borrow)
}

fn own_all(list: Option<AddressList<'_>>) -> Box<[OwnedAddress]> {
    fields::addresses(list)
        .map(|address| OwnedAddress {
            email: address.email.map(Box::from),
            name: address.name.map(Box::from),
        })
        .collect()
}

fn read_fields(mail: &Mail<'_>) -> (Box<str>, Box<[Field]>) {
    let mut text = String::new();
    let mut spans = Vec::new();
    for header in mail.headers() {
        let start = text.len();
        text.push_str(header.raw_name());
        let split = text.len();
        let raw = String::from_utf8_lossy(fields::strip_line_break(header.raw_value()));
        text.push_str(&fields::unfold(raw));
        spans.push(Field {
            end: text.len(),
            split,
            start,
        });
    }
    (text.into_boxed_str(), spans.into_boxed_slice())
}
