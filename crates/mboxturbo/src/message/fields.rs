use std::borrow::Cow;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;

use mail_parser::{
    AddressList, Header, HeaderForm, HeaderName, MessageParser, MessagePart, ParsedValue,
};
use mboxturbo_headers::parse_date;

use crate::message::{Address, Attachment, Timestamp, full_media_type};

pub(crate) static FULL_PARSER: LazyLock<MessageParser> =
    LazyLock::new(|| builtin_table_with_raw_received(MessageParser::new()));

pub(crate) const SEPARATOR: &[u8] = b"From ";

const DATE_NAME: &str = "date";

pub(crate) type Mail<'text> = mail_parser::Message<'text>;

struct LeadingHeader<'bytes> {
    header: &'bytes [u8],
    rest_of_head: &'bytes [u8],
}

pub(crate) fn builtin_table_with_raw_received(parser: MessageParser) -> MessageParser {
    parser.header(HeaderName::Received, HeaderForm::Raw)
}

#[expect(
    clippy::disallowed_methods,
    reason = "mail-parser can panic on adversarial input; the documented contract (README) is \
              that input making the parser panic reads as empty fields, so a contained panic \
              maps to None"
)]
pub(crate) fn contain_parser_panic<Parsed>(
    parse: impl FnOnce() -> Option<Parsed>,
) -> Option<Parsed> {
    catch_unwind(AssertUnwindSafe(parse)).ok().flatten()
}

pub(crate) fn separator_len(bytes: &[u8]) -> usize {
    if !bytes.starts_with(SEPARATOR) {
        return 0;
    }
    memchr::memchr(b'\n', bytes).map_or(bytes.len(), |newline| newline.saturating_add(1))
}

pub(crate) fn strip_separator(bytes: &[u8]) -> &[u8] {
    bytes.get(separator_len(bytes)..).unwrap_or(&[])
}

pub(crate) fn addresses(field: Option<AddressList<'_>>) -> impl Iterator<Item = Address<'_>> {
    field
        .into_iter()
        .flat_map(|list| list.mailboxes())
        .map(|mailbox| Address {
            name: mailbox.name(),
            email: mailbox.address(),
        })
}

pub(crate) fn header_values<'mail, Name>(
    mail: &'mail Mail<'mail>,
    name: Name,
) -> impl Iterator<Item = Cow<'mail, str>>
where
    Name: AsRef<str>,
{
    mail.headers()
        .iter()
        .filter(move |header| header.name().as_str().eq_ignore_ascii_case(name.as_ref()))
        .map(|header| header_value(&header))
}

pub(crate) fn header_value<'mail>(header: &Header<'mail>) -> Cow<'mail, str> {
    unfold(String::from_utf8_lossy(strip_line_break(
        header.raw_value(),
    )))
}

pub(crate) fn strip_line_break(raw: &[u8]) -> &[u8] {
    raw.strip_suffix(b"\r\n")
        .or_else(|| raw.strip_suffix(b"\n"))
        .unwrap_or(raw)
}

pub(crate) fn date(message: &[u8]) -> Option<Timestamp> {
    header_date(message, DATE_NAME)
}

pub(crate) fn header_date(message: &[u8], name: &str) -> Option<Timestamp> {
    let mut rest = message;
    let mut last = None;
    while let Some(LeadingHeader {
        header,
        rest_of_head,
    }) = next_header(rest)
    {
        if let Some(value) = named_value(header, name) {
            last = Some(value);
        }
        rest = rest_of_head;
    }
    let value = last?;
    // Header issues are dropped here; surfacing them is the job of the header-issue columns.
    let (instant, _issues) = parse_date(value.as_bytes()).into_parts();
    instant.map(|found| Timestamp {
        offset_minutes: i32::from(found.offset_minutes()),
        unix_seconds: found.unix_seconds(),
    })
}

fn named_value<'header>(header: &'header [u8], name: &str) -> Option<Cow<'header, str>> {
    let (found, value) = header.split_at_checked(name.len().checked_add(1)?)?;
    let (colon, found_name) = found.split_last()?;
    (*colon == b':' && found_name.eq_ignore_ascii_case(name.as_bytes()))
        .then(|| unfold(String::from_utf8_lossy(value)))
}

pub(crate) fn reparsed<'mail>(
    mail: &'mail Mail<'mail>,
    name: &str,
    form: HeaderForm,
) -> Option<ParsedValue<'mail>> {
    contain_parser_panic(|| mail.headers().get(name).map(|header| header.parse_as(form)))
}

fn line_end(bytes: &[u8]) -> usize {
    memchr::memchr(b'\n', bytes).unwrap_or(bytes.len())
}

const fn is_blank(line: &[u8]) -> bool {
    matches!(line, [] | [b'\r'])
}

fn header_end(rest: &[u8]) -> usize {
    let mut end = line_end(rest);
    while let Some(after) = end.checked_add(1).and_then(|start| rest.get(start..)) {
        if !matches!(after.first(), Some(b' ' | b'\t')) {
            break;
        }
        end = end.saturating_add(1).saturating_add(line_end(after));
    }
    end
}

fn next_header(rest: &[u8]) -> Option<LeadingHeader<'_>> {
    if is_blank(rest.get(..line_end(rest))?) {
        return None;
    }
    let end = header_end(rest);
    let header = rest.get(..end)?;
    let rest_of_head = end
        .checked_add(1)
        .and_then(|start| rest.get(start..))
        .unwrap_or(&[]);
    Some(LeadingHeader {
        header,
        rest_of_head,
    })
}

pub(crate) fn text_bodies<'mail>(
    mail: &'mail Mail<'mail>,
) -> impl Iterator<Item = Cow<'mail, str>> {
    (0..mail.text_body().len()).filter_map(move |position| mail.body_text(position))
}

pub(crate) fn html_bodies<'mail>(
    mail: &'mail Mail<'mail>,
) -> impl Iterator<Item = Cow<'mail, str>> {
    (0..mail.html_body().len()).filter_map(move |position| mail.body_html(position))
}

pub(crate) fn attachments<'mail>(
    mail: &'mail Mail<'mail>,
) -> impl Iterator<Item = Attachment<'mail>> {
    attachment_parts(mail).map(|part| {
        let content_type = part.content_type();
        Attachment {
            filename: part.attachment_name(),
            media_type: content_type.as_ref().map(mail_parser::ContentType::ctype),
            media_subtype: content_type
                .as_ref()
                .and_then(mail_parser::ContentType::subtype),
            data: attachment_bytes(&part),
        }
    })
}

pub(crate) fn attachment_parts<'mail>(
    mail: &'mail Mail<'mail>,
) -> impl Iterator<Item = MessagePart<'mail>> {
    mail.attachments()
}

pub(crate) fn inline_parts<'mail>(
    mail: &'mail Mail<'mail>,
) -> impl Iterator<Item = MessagePart<'mail>> {
    mail.root().parts().filter(is_inline_part)
}

pub(crate) fn is_inline_part(part: &MessagePart<'_>) -> bool {
    !part.is_multipart() && !part.is_text() && !part.is_attachment()
}

pub(crate) fn part_content_type(part: &MessagePart<'_>) -> Option<String> {
    let content_type = part.content_type();
    full_media_type(
        content_type.as_ref().map(mail_parser::ContentType::ctype),
        content_type
            .as_ref()
            .and_then(mail_parser::ContentType::subtype),
    )
}

pub(crate) fn attachment_bytes<'mail>(part: &MessagePart<'mail>) -> Cow<'mail, [u8]> {
    part.nested()
        .map_or_else(|| part.decoded(), |nested| Cow::Borrowed(nested.raw()))
}

pub(super) fn unfold(text: Cow<'_, str>) -> Cow<'_, str> {
    if text.contains(['\r', '\n']) {
        let mut joined = text.lines().collect::<String>();
        trim_in_place(&mut joined);
        return Cow::Owned(joined);
    }
    match text {
        Cow::Borrowed(borrowed) => Cow::Borrowed(borrowed.trim()),
        Cow::Owned(mut owned) => {
            trim_in_place(&mut owned);
            Cow::Owned(owned)
        },
    }
}

fn trim_in_place(text: &mut String) {
    text.truncate(text.trim_end().len());
    let leading = text.len().saturating_sub(text.trim_start().len());
    drop(text.drain(..leading));
}
