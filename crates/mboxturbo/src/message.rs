//! One message: raw bytes borrowed from the mailbox mapping, parsed once on first use.

mod embedded_message;
mod entry;
pub(crate) mod fields;
mod from_line;
mod header_block;
pub(crate) mod layout;
mod mime_part;
mod mime_section;
pub(crate) mod record;

use std::borrow::Cow;
use std::sync::OnceLock;

use mail_parser::MessagePart;

#[expect(
    clippy::module_name_repetitions,
    reason = "EmbeddedMessage is the frozen public name; the module stays embedded_message"
)]
pub use self::embedded_message::EmbeddedMessage;
pub use self::entry::{EntryAttachment, MboxEntry, MessageBody, MessageHeaders};
use self::fields::{FULL_PARSER, Mail, contain_parser_panic, strip_separator};
pub use self::from_line::FromLine;
pub use self::header_block::{HeaderBlock, HeaderField};
use self::layout::Placement;
pub use self::mime_part::{ContentDisposition, MimePart, MimePartKind};
pub use self::mime_section::{MimeSection, MimeSectionError};
pub use crate::mapped_file::FileSpan;

/// A mailbox address as written in a header: either part may be missing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Address<'mail> {
    /// Address, such as `jane@example.com`.
    pub email: Option<&'mail str>,
    /// Display name, such as `Jane Doe`.
    pub name: Option<&'mail str>,
}

/// A `Date:` header resolved to an instant plus the offset it was written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct Timestamp {
    /// The header's UTC offset in minutes; `-300` for `-0500`.
    pub offset_minutes: i32,
    /// Seconds since the Unix epoch, in UTC.
    pub unix_seconds: i64,
}

/// A decoded attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Attachment<'mail> {
    /// Contents with the transfer encoding (base64, quoted-printable) removed.
    pub data: Cow<'mail, [u8]>,
    /// File name from `Content-Disposition` or `Content-Type`.
    pub filename: Option<&'mail str>,
    /// Media subtype, such as `pdf`.
    pub media_subtype: Option<&'mail str>,
    /// Top-level media type, such as `application`.
    pub media_type: Option<&'mail str>,
}

impl Attachment<'_> {
    /// The full media type, such as `application/pdf`.
    #[must_use]
    pub fn content_type(&self) -> Option<String> {
        full_media_type(self.media_type, self.media_subtype)
    }
}

/// One message from a [`Mailbox`](crate::Mailbox).
///
/// It borrows its bytes from the [`Mailbox`](crate::Mailbox) it came from, so it cannot outlive
/// that mailbox. Fields parse on first access, borrowing from the mapping without copying: header
/// fields parse the header block only, and bodies or attachments trigger the full MIME parse.
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let directory = tempfile::tempdir()?;
/// let path = directory.path().join("one.mbox");
/// std::fs::write(
///     &path,
///     "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: kept\n\nhi\n",
/// )?;
/// // SAFETY: nothing writes the temporary file while the mailbox lives.
/// let mailbox = unsafe { mboxturbo::Mailbox::open(&path)? };
/// let message = mailbox.message(0).ok_or("the mailbox holds one message")?;
/// assert_eq!(message.subject(), Some("kept"));
/// # Ok(())
/// # }
/// ```
///
/// Dropping the mailbox while one of its messages is still in use does not compile:
///
/// ```compile_fail,E0505
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let directory = tempfile::tempdir()?;
/// let path = directory.path().join("one.mbox");
/// std::fs::write(&path, "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: kept\n\nhi\n")?;
/// // SAFETY: nothing writes the temporary file while the mailbox lives.
/// let mailbox = unsafe { mboxturbo::Mailbox::open(&path)? };
/// let message = mailbox.message(0).ok_or("the mailbox holds one message")?;
/// drop(mailbox);
/// assert_eq!(message.subject(), Some("kept"));
/// # Ok(())
/// # }
/// ```
#[derive(Debug)]
#[expect(
    clippy::module_name_repetitions,
    reason = "MboxMessage is the frozen public name; the module stays message"
)]
pub struct MboxMessage<'mailbox> {
    head: OnceLock<Option<Mail<'mailbox>>>,
    position: usize,
    positions: OnceLock<Vec<u32>>,
    span: FileSpan<'mailbox>,
    whole: OnceLock<Option<Mail<'mailbox>>>,
}

impl<'mailbox> MboxMessage<'mailbox> {
    /// Every attachment, decoded. It lists the outermost message's attachments only; parts of
    /// embedded messages are reached through [`mime_parts`](Self::mime_parts).
    pub fn attachments(&self) -> impl Iterator<Item = Attachment<'_>> {
        self.whole().into_iter().flat_map(fields::attachments)
    }

    /// The span of the body: what follows the blank line that ends the headers, through the
    /// end of the message. Together with [`header_block`](Self::header_block) it covers the
    /// message after its `From ` line, with no gap or overlap.
    ///
    /// `None` when the body is empty or the parser finds no message. Reading it parses the
    /// header block only. The span lives as long as the mailbox.
    #[must_use]
    pub fn body_span(&self) -> Option<FileSpan<'mailbox>> {
        let (root, placement) = self.root_part()?;
        placement.locate(root.offset_body()..root.offset_end())
    }

    /// Every address in `Cc:`.
    pub fn cc(&self) -> impl Iterator<Item = Address<'_>> {
        fields::addresses(self.head().and_then(mail_parser::Message::cc))
    }

    /// `Date:` resolved to UTC, or `None` when absent or invalid. The last `Date:` header in the
    /// head is read by the lenient parser the index uses, so this agrees with `Mailbox::date`.
    #[must_use]
    pub fn date(&self) -> Option<Timestamp> {
        fields::date(self.span.bytes())
    }

    /// Every address in `From:`.
    pub fn from(&self) -> impl Iterator<Item = Address<'_>> {
        fields::addresses(self.head().and_then(mail_parser::Message::from))
    }

    /// The mbox `From ` line this message is stored with, or `None` when the stored bytes do not
    /// start with `From `. Reading it does not parse the message. Its span lives as long
    /// as the mailbox.
    #[expect(
        clippy::wrong_self_convention,
        reason = "the name is the frozen public API; the view borrows the message's stored bytes"
    )]
    #[must_use]
    pub fn from_line(&self) -> Option<FromLine<'mailbox>> {
        let line_len = self
            .span
            .bytes()
            .len()
            .saturating_sub(self.stripped().len());
        let line = self.span.slice(0..line_len)?;
        FromLine::new(line.bytes(), Some(line))
    }

    fn head(&self) -> Option<&Mail<'mailbox>> {
        self.whole.get().and_then(Option::as_ref).or_else(|| {
            self.head
                .get_or_init(|| contain_parser_panic(|| FULL_PARSER.parse_headers(self.stripped())))
                .as_ref()
        })
    }

    /// First value of the header called `name` (any case), unfolded onto one line.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<Cow<'_, str>> {
        self.header_values(name).next()
    }

    /// The header block and its fields, each with its place in the mbox file; `None` when the
    /// parser finds no message. Reading it parses the header block only. The block and the spans
    /// it gives borrow this message and end with it; keep [`FileSpan::range`] to outlive it.
    #[must_use]
    pub fn header_block(&self) -> Option<HeaderBlock<'_>> {
        let (root, placement) = self.root_part()?;
        Some(HeaderBlock::new(&root, placement))
    }

    /// Every value of the header called `name` (any case) in file order, unfolded onto one
    /// line each. Values are raw: encoded words such as `=?utf-8?...?=` are left as written.
    /// A value is borrowed unless it was folded or held invalid UTF-8. The iterator borrows `name`.
    pub fn header_values<'message>(
        &'message self,
        name: &str,
    ) -> impl Iterator<Item = Cow<'message, str>> {
        self.head()
            .into_iter()
            .flat_map(move |mail| fields::header_values(mail, name))
    }

    /// HTML bodies; a text-only message yields its text converted to HTML.
    pub fn html_bodies(&self) -> impl Iterator<Item = Cow<'_, str>> {
        self.whole().into_iter().flat_map(fields::html_bodies)
    }

    /// `Message-ID:` without the angle brackets.
    #[must_use]
    pub fn message_id(&self) -> Option<&str> {
        self.head()?.message_id()
    }

    /// The part with this IMAP section number, or `None` when the message has no such part.
    /// Reading it parses the whole message.
    ///
    /// The lookup walks the parts of each level it passes to reach the number's position, so
    /// one lookup costs the sum of the widths of those levels; use
    /// [`MimePart::section`] and a walk when numbering every part.
    #[must_use]
    pub fn mime_part(&self, section: &MimeSection) -> Option<MimePart<'_>> {
        let root = self.mime_parts().next()?;
        mime_section::find(root, section)
    }

    /// Every MIME part: the root first, then the others in document order, the parts of embedded
    /// messages included, each once. A container comes before its children. Reading it parses
    /// the whole message; it yields nothing when the parser finds no message.
    pub fn mime_parts(&self) -> impl Iterator<Item = MimePart<'_>> {
        self.whole().into_iter().flat_map(|mail| {
            let placement = Placement::new(self.span, mail.root().source());
            MimePart::all(mail, placement, &self.positions)
        })
    }

    pub(crate) const fn new(position: usize, span: FileSpan<'mailbox>) -> Self {
        Self {
            head: OnceLock::new(),
            position,
            positions: OnceLock::new(),
            span,
            whole: OnceLock::new(),
        }
    }

    /// Parses the whole message now, bodies and attachments included, rather than on first
    /// access; returns whether any MIME part was found. `false` also covers a parser panic that
    /// was contained.
    pub fn parse(&self) -> bool {
        self.whole().is_some()
    }

    /// The zero-based position of this message in its mailbox, the one it was looked up at.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// Raw bytes exactly as stored, including the mbox `From ` separator line.
    #[must_use]
    pub const fn raw(&self) -> &[u8] {
        self.span.bytes()
    }

    fn root_part(&self) -> Option<(MessagePart<'_>, Placement<'mailbox>)> {
        let mail = self.head()?;
        Some((
            mail.root_part(),
            Placement::new(self.span, mail.root().source()),
        ))
    }

    /// The whole stored message, `From ` line included, with its place in the mbox file.
    ///
    /// The span borrows from the mailbox, not from this message, so it stays usable after the
    /// message is dropped.
    ///
    /// Using a span after its mailbox is dropped does not compile:
    ///
    /// ```compile_fail,E0505
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let directory = tempfile::tempdir()?;
    /// let path = directory.path().join("one.mbox");
    /// let text = "From a@example.com Mon Jan  1 00:00:00 2024\nSubject: kept\n\nhi\n";
    /// std::fs::write(&path, text)?;
    /// // SAFETY: nothing writes the temporary file while the mailbox lives.
    /// let mailbox = unsafe { mboxturbo::Mailbox::open(&path)? };
    /// let span = mailbox.message(0).ok_or("the mailbox holds one message")?.span();
    /// drop(mailbox);
    /// assert!(!span.bytes().is_empty());
    /// # Ok(())
    /// # }
    /// ```
    #[must_use]
    pub const fn span(&self) -> FileSpan<'mailbox> {
        self.span
    }

    fn stripped(&self) -> &'mailbox [u8] {
        strip_separator(self.span.bytes())
    }

    /// Decoded `Subject:`.
    #[must_use]
    pub fn subject(&self) -> Option<&str> {
        self.head()?.subject()
    }

    /// Plain-text bodies; an HTML-only message yields its HTML converted to text.
    pub fn text_bodies(&self) -> impl Iterator<Item = Cow<'_, str>> {
        self.whole().into_iter().flat_map(fields::text_bodies)
    }

    /// Every address in `To:`.
    pub fn to(&self) -> impl Iterator<Item = Address<'_>> {
        fields::addresses(self.head().and_then(mail_parser::Message::to))
    }

    /// Copies the raw bytes and decodes the headers, the bodies and the attachment names into an
    /// entry that outlives the mailbox. Attachment data stays encoded in the copy until it is read.
    #[must_use]
    pub fn to_entry(&self) -> MboxEntry {
        MboxEntry::new(self)
    }

    fn whole(&self) -> Option<&Mail<'mailbox>> {
        self.whole
            .get_or_init(|| contain_parser_panic(|| FULL_PARSER.parse(self.stripped())))
            .as_ref()
    }
}

fn full_media_type(top: Option<&str>, subtype: Option<&str>) -> Option<String> {
    let top_level = top?;
    Some(subtype.map_or_else(
        || top_level.to_owned(),
        |second| format!("{top_level}/{second}"),
    ))
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::fs;

    use crate::message::fields::unfold;
    use crate::{Mailbox, MboxMessage, test_open};

    const MESSAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\n\
From: A <a@example.com>\nSubject: lazy\nMessage-ID: <m@example.com>\n\
Content-Type: multipart/mixed; boundary=\"B\"\n\n--B\nContent-Type: text/plain\n\nhi\n\
--B\nContent-Type: application/octet-stream\nContent-Transfer-Encoding: base64\n\nAAEC\n--B--\n";

    fn mailbox() -> (tempfile::TempDir, Mailbox) {
        let directory = tempfile::tempdir().expect("temp directory is created");
        let path = directory.path().join("lazy.mbox");
        fs::write(&path, MESSAGE).expect("fixture mbox is written");
        let mailbox = test_open::open(&path).expect("fixture mbox opens");
        (directory, mailbox)
    }

    #[test]
    fn header_fields_never_trigger_the_full_parse() {
        let (_directory, mailbox) = mailbox();
        let message = mailbox
            .message(0)
            .expect("the fixture holds a first message");
        assert_eq!(
            message.subject(),
            Some("lazy"),
            "the subject is read from the header-only parse"
        );
        assert_eq!(
            message.header("message-id").as_deref(),
            Some("<m@example.com>"),
            "the message id is read raw from the header-only parse"
        );
        assert!(
            message.whole.get().is_none(),
            "header access leaves the bodies undecoded"
        );
        assert_eq!(
            message.attachments().count(),
            1,
            "attachment access runs the full parse and finds the one attachment"
        );
        assert!(
            message.whole.get().is_some(),
            "attachment access filled the full-parse cell"
        );
    }

    #[test]
    fn the_header_block_and_body_span_never_fill_the_full_parse_cell() {
        let (_directory, mailbox) = mailbox();
        let message = mailbox
            .message(0)
            .expect("the fixture holds a first message");
        let block = message.header_block().expect("the fixture parses");
        assert_eq!(
            block.get("subject").map(|field| field.value()),
            Some("lazy".into()),
            "a field is read from the header-only parse"
        );
        assert!(
            block.span().is_some() && message.body_span().is_some() && block.fields().count() > 0,
            "the block, its fields and the body are all located"
        );
        assert!(
            message.whole.get().is_none(),
            "the views leave the full-parse cell empty"
        );
    }

    #[test]
    fn reading_the_from_line_never_triggers_a_parse() {
        let (_directory, mailbox) = mailbox();
        let message = mailbox
            .message(0)
            .expect("the fixture holds a first message");
        let line = message.from_line().expect("the fixture starts with From ");
        assert_eq!(
            line.sender(),
            "a@example.com",
            "the sender is read from the stored line"
        );
        assert_eq!(
            line.date().as_deref(),
            Some("Mon Jan  1 00:00:00 2024"),
            "the date is read from the stored line"
        );
        assert!(
            message.head.get().is_none() && message.whole.get().is_none(),
            "the From line is read without filling either parse cell"
        );
    }

    #[test]
    fn a_span_without_a_from_line_has_none() {
        let (_directory, mailbox) = mailbox();
        let span = mailbox.span_at(0).expect("the fixture holds one message");
        let tail = span
            .slice(1..span.bytes().len())
            .expect("the tail is inside");
        assert_eq!(
            tail.bytes().get(..4),
            Some(b"rom ".as_slice()),
            "the stored bytes do not start with From "
        );
        let message = MboxMessage::new(0, tail);
        assert!(
            message.from_line().is_none(),
            "a message stored without a From line reports none"
        );
    }

    #[test]
    fn both_tiers_agree_on_header_fields() {
        let (_directory, mailbox) = mailbox();
        let headers_only = mailbox
            .message(0)
            .expect("the fixture holds a first message");
        let parsed_fully = mailbox
            .message(0)
            .expect("the fixture holds a first message");
        assert!(parsed_fully.parse(), "the fixture parses fully");
        assert_eq!(
            headers_only.subject(),
            parsed_fully.subject(),
            "both tiers read the same subject"
        );
        assert_eq!(
            headers_only.message_id(),
            parsed_fully.message_id(),
            "both tiers read the same message id"
        );
        assert!(
            headers_only.from().eq(parsed_fully.from()),
            "both tiers read the same from addresses"
        );
        assert!(
            headers_only
                .header_values("from")
                .eq(parsed_fully.header_values("from")),
            "both tiers read the same raw From values"
        );
    }

    #[test]
    fn a_failed_full_parse_falls_back_to_the_header_only_parse() {
        let (_directory, mailbox) = mailbox();
        let message = mailbox.message(0).expect("fixture has one message");
        let seeded = message.whole.set(None).is_ok();
        assert!(seeded, "the full-parse cell was empty before seeding");
        assert!(
            message.whole().is_none(),
            "the seeded full parse yields no message"
        );
        assert_eq!(
            message.subject(),
            Some("lazy"),
            "header accessors fall back to the header-only parse when the full parse yields none"
        );
        assert_eq!(
            message.message_id(),
            Some("m@example.com"),
            "the message id also falls back to the header-only parse"
        );
    }

    #[test]
    fn an_entry_of_a_failed_parse_keeps_the_date_and_reports_no_bodies() {
        let directory = tempfile::tempdir().expect("temp directory is created");
        let path = directory.path().join("dated.mbox");
        fs::write(
            &path,
            b"From a\nDate: Mon, 01 Jan 2024 12:00:00 +0000\n\nx\n",
        )
        .expect("fixture mbox is written");
        let mailbox = test_open::open(&path).expect("fixture mbox opens");
        let span = mailbox.span_at(0).expect("the fixture holds one message");
        let with_date = MboxMessage::new(0, span);
        assert!(with_date.whole.set(None).is_ok(), "the cell was empty");
        let entry = with_date.to_entry();
        assert_eq!(
            entry.headers().date(),
            with_date.date(),
            "the date survives a failed parse"
        );
        assert!(with_date.date().is_some(), "the fixture has a valid date");
        assert!(!entry.body().is_parsed(), "the parse flag is false");
        assert_eq!(entry.body().text_bodies().count(), 0, "no bodies");
    }

    #[test]
    fn a_successful_full_parse_leaves_the_subject_unchanged() {
        let (_directory, mailbox) = mailbox();
        let message = mailbox.message(0).expect("fixture has one message");
        let before = message.subject().map(str::to_owned);
        assert!(message.parse(), "the fixture has MIME parts");
        assert_eq!(
            message.subject(),
            before.as_deref(),
            "a successful full parse does not change the subject"
        );
    }

    #[test]
    fn walking_the_parts_builds_no_position_table_until_a_section_is_asked_for() {
        let (_directory, mailbox) = mailbox();
        let message = mailbox.message(0).expect("fixture has one message");
        assert_eq!(
            message.mime_parts().count(),
            3,
            "the fixture has three parts"
        );
        assert!(
            message.positions.get().is_none(),
            "a walk that never numbers leaves the position table empty"
        );
        let first = message
            .mime_parts()
            .nth(1)
            .expect("the fixture has a first child");
        assert_eq!(
            first.section().map(|section| section.to_string()),
            Some("1".to_owned()),
            "the first child of the root is part 1"
        );
        assert!(
            message.positions.get().is_some(),
            "the first section() call fills the position table"
        );
    }

    #[test]
    fn unfolding_joins_continuation_lines_and_keeps_their_whitespace() {
        let folded = Cow::Borrowed(" from a.example\r\n\tby b.example; Mon\n");
        assert_eq!(
            unfold(folded),
            "from a.example\tby b.example; Mon",
            "RFC 5322 unfolding"
        );
    }

    #[test]
    fn unfolding_borrows_when_nothing_needs_joining() {
        assert!(
            matches!(unfold(Cow::Borrowed(" value ")), Cow::Borrowed("value")),
            "a value with no folded lines is trimmed without allocating a copy"
        );
    }
}
