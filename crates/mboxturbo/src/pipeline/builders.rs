use std::borrow::Cow;
use std::fmt::Debug;

use arrow_array::builder::{
    ArrayBuilder, BooleanBuilder, Int32Builder, LargeBinaryBuilder, ListBuilder, NullBuilder,
    StringBuilder, TimestampMicrosecondBuilder, UInt64Builder,
};
use arrow_array::{ArrayRef, ListArray, StructArray};
use arrow_schema::{ArrowError, DataType, Field};
use mail_parser::{AddressList, HeaderForm, MessagePart};
use mboxturbo_headers::AuthMethod;
use sha2::{Digest as _, Sha256};

use crate::arrow_handle;
use crate::columns::{Column, HeaderReading, body_fields, part_fields};
use crate::message::fields::{self, Mail};
use crate::message::record::{ColumnBuilder, Record};
use crate::structured::{
    ArcSetsColumn, AuthResultsColumn, DkimSignaturesColumn, MicrosoftAntispamColumn,
    ReceivedHopsColumn, ReceivedSpfColumn, VerdictColumn,
};
use crate::width::widen;

type MailText = for<'any> fn(&'any Mail<'_>) -> Option<Cow<'any, str>>;

type RecordNumber = fn(&Record<'_>) -> u64;

#[derive(Debug)]
struct NumberBuilder {
    builder: UInt64Builder,
    read: RecordNumber,
}

impl ColumnBuilder for NumberBuilder {
    fn append(&mut self, record: &Record<'_>) {
        self.builder.append_value((self.read)(record));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct RawBuilder(LargeBinaryBuilder);

impl ColumnBuilder for RawBuilder {
    fn append(&mut self, record: &Record<'_>) {
        self.0.append_value(record.raw());
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.0)
    }
}

#[derive(Debug)]
struct AddressesBuilder {
    builder: ListBuilder<StringBuilder>,
    header: AddressHeader,
}

impl ColumnBuilder for AddressesBuilder {
    fn append(&mut self, record: &Record<'_>) {
        append_addresses(&mut self.builder, self.header, record.mail());
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct TextBuilder {
    builder: StringBuilder,
    read: MailText,
}

impl ColumnBuilder for TextBuilder {
    fn append(&mut self, record: &Record<'_>) {
        self.builder
            .append_option(record.mail().and_then(|mail| (self.read)(mail)));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct DateBuilder(TimestampMicrosecondBuilder);

impl ColumnBuilder for DateBuilder {
    fn append(&mut self, record: &Record<'_>) {
        self.0
            .append_option(record.date().map(|found| micros(found.unix_seconds)));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.0)
    }
}

#[derive(Debug)]
struct DateOffsetBuilder(Int32Builder);

impl ColumnBuilder for DateOffsetBuilder {
    fn append(&mut self, record: &Record<'_>) {
        self.0
            .append_option(record.date().map(|found| found.offset_minutes));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.0)
    }
}

#[derive(Debug)]
struct HeaderValuesBuilder {
    builder: ListBuilder<StringBuilder>,
    name: String,
}

impl ColumnBuilder for HeaderValuesBuilder {
    fn append(&mut self, record: &Record<'_>) {
        append_header_values(&mut self.builder, &self.name, record.mail());
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct FirstHeaderValueBuilder {
    builder: StringBuilder,
    name: String,
}

impl ColumnBuilder for FirstHeaderValueBuilder {
    fn append(&mut self, record: &Record<'_>) {
        self.builder
            .append_option(first_header_value(&self.name, record.mail()));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct HeaderTextBuilder {
    builder: StringBuilder,
    form: HeaderForm,
    name: String,
}

impl ColumnBuilder for HeaderTextBuilder {
    fn append(&mut self, record: &Record<'_>) {
        let parsed = record
            .mail()
            .and_then(|mail| fields::reparsed(mail, &self.name, self.form));
        self.builder
            .append_option(parsed.as_ref().and_then(|found| found.value().as_text()));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct HeaderAddressesBuilder {
    builder: ListBuilder<StringBuilder>,
    name: String,
}

impl ColumnBuilder for HeaderAddressesBuilder {
    fn append(&mut self, record: &Record<'_>) {
        let parsed = record
            .mail()
            .and_then(|mail| fields::reparsed(mail, &self.name, HeaderForm::Addresses));
        let list = parsed.as_ref().and_then(|found| found.value().as_address());
        self.builder
            .values()
            .extend(fields::addresses(list).map(|address| address.email));
        self.builder.append(true);
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct HeaderDateBuilder {
    builder: TimestampMicrosecondBuilder,
    name: String,
}

impl ColumnBuilder for HeaderDateBuilder {
    fn append(&mut self, record: &Record<'_>) {
        let found = fields::header_date(record.raw(), &self.name);
        self.builder
            .append_option(found.map(|date| micros(date.unix_seconds)));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct HeaderOffsetBuilder {
    builder: Int32Builder,
    name: String,
}

impl ColumnBuilder for HeaderOffsetBuilder {
    fn append(&mut self, record: &Record<'_>) {
        let found = fields::header_date(record.raw(), &self.name);
        self.builder
            .append_option(found.map(|date| date.offset_minutes));
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

type PartReader<B> = fn(&mut B, &MessagePart<'_>);

#[derive(Debug, Clone, Copy)]
enum PartSet {
    Attachments,
    Inline,
}

impl PartSet {
    fn of<'mail>(
        self,
        mail: &'mail Mail<'mail>,
    ) -> Box<dyn Iterator<Item = MessagePart<'mail>> + 'mail> {
        match self {
            Self::Attachments => Box::new(fields::attachment_parts(mail)),
            Self::Inline => Box::new(fields::inline_parts(mail)),
        }
    }
}

#[derive(Debug)]
struct PartsBuilder<B: ArrayBuilder> {
    builder: ListBuilder<B>,
    read: PartReader<B>,
    set: PartSet,
}

impl<B: ArrayBuilder + Debug> ColumnBuilder for PartsBuilder<B> {
    fn append(&mut self, record: &Record<'_>) {
        let parts = record.mail().into_iter().flat_map(|mail| self.set.of(mail));
        for part in parts {
            (self.read)(self.builder.values(), &part);
        }
        self.builder.append(true);
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        finished(&mut self.builder)
    }
}

#[derive(Debug)]
struct WholePartsBuilder {
    content_id: StringBuilder,
    content_type: StringBuilder,
    data: LargeBinaryBuilder,
    filename: StringBuilder,
    is_inline: BooleanBuilder,
    set: PartSet,
    shape: ListBuilder<NullBuilder>,
}

impl WholePartsBuilder {
    fn new(set: PartSet) -> Self {
        Self {
            content_id: StringBuilder::new(),
            content_type: StringBuilder::new(),
            data: LargeBinaryBuilder::new(),
            filename: StringBuilder::new(),
            is_inline: BooleanBuilder::new(),
            set,
            shape: ListBuilder::new(NullBuilder::new()),
        }
    }

    fn push(&mut self, part: &MessagePart<'_>) {
        self.filename.append_option(part.attachment_name());
        self.content_type
            .append_option(fields::part_content_type(part));
        self.content_id.append_option(part.content_id());
        self.is_inline.append_value(part.is_inline());
        self.data.append_value(fields::attachment_bytes(part));
    }
}

impl ColumnBuilder for WholePartsBuilder {
    fn append(&mut self, record: &Record<'_>) {
        let before = self.filename.len();
        let set = self.set;
        for part in record.mail().into_iter().flat_map(|mail| set.of(mail)) {
            self.push(&part);
        }
        self.shape
            .values()
            .append_nulls(self.filename.len().saturating_sub(before));
        self.shape.append(true);
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        let values = StructArray::try_new(
            part_fields(),
            vec![
                arrow_handle::array(self.filename.finish()),
                arrow_handle::array(self.content_type.finish()),
                arrow_handle::array(self.content_id.finish()),
                arrow_handle::array(self.is_inline.finish()),
                arrow_handle::array(self.data.finish()),
            ],
            None,
        )?;
        let item = arrow_handle::field(Field::new("item", DataType::Struct(part_fields()), true));
        let (_, offsets, _, nulls) = self.shape.finish().into_parts();
        Ok(arrow_handle::array(ListArray::try_new(
            item,
            offsets,
            arrow_handle::array(values),
            nulls,
        )?))
    }
}

#[derive(Debug)]
struct BodyBuilder {
    html: ListBuilder<StringBuilder>,
    is_parsed: BooleanBuilder,
    plain_text: ListBuilder<StringBuilder>,
}

impl BodyBuilder {
    fn new() -> Self {
        Self {
            html: text_list(),
            is_parsed: BooleanBuilder::new(),
            plain_text: text_list(),
        }
    }
}

impl ColumnBuilder for BodyBuilder {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let plain_text = mail.into_iter().flat_map(fields::text_bodies);
        self.plain_text.values().extend(plain_text.map(Some));
        self.plain_text.append(true);
        let html = mail.into_iter().flat_map(fields::html_bodies);
        self.html.values().extend(html.map(Some));
        self.html.append(true);
        self.is_parsed.append_value(mail.is_some());
    }

    fn finish(&mut self) -> Result<ArrayRef, ArrowError> {
        Ok(arrow_handle::array(StructArray::try_new(
            body_fields(),
            vec![
                arrow_handle::array(self.plain_text.finish()),
                arrow_handle::array(self.html.finish()),
                arrow_handle::array(self.is_parsed.finish()),
            ],
            None,
        )?))
    }
}

#[derive(Debug, Clone, Copy)]
enum AddressHeader {
    Cc,
    From,
    ReplyTo,
    To,
}

impl AddressHeader {
    fn of<'mail>(self, mail: &'mail Mail<'mail>) -> Option<AddressList<'mail>> {
        match self {
            Self::From => mail.from(),
            Self::To => mail.to(),
            Self::Cc => mail.cc(),
            Self::ReplyTo => mail.reply_to(),
        }
    }
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "returns `ColumnBuilder::finish`'s own type so each builder returns it unchanged"
)]
fn finished(builder: &mut impl ArrayBuilder) -> Result<ArrayRef, ArrowError> {
    Ok(builder.finish())
}

fn boxed(builder: impl ColumnBuilder + 'static) -> Box<dyn ColumnBuilder> {
    Box::new(builder)
}

fn parts<B>(builder: ListBuilder<B>, set: PartSet, read: PartReader<B>) -> Box<dyn ColumnBuilder>
where
    B: ArrayBuilder + Debug,
{
    boxed(PartsBuilder { builder, read, set })
}

fn names(set: PartSet) -> Box<dyn ColumnBuilder> {
    parts(text_list(), set, |values, part| {
        values.append_option(part.attachment_name());
    })
}

fn types(set: PartSet) -> Box<dyn ColumnBuilder> {
    parts(text_list(), set, |values, part| {
        values.append_option(fields::part_content_type(part));
    })
}

fn sizes(set: PartSet) -> Box<dyn ColumnBuilder> {
    parts(
        ListBuilder::new(UInt64Builder::new()),
        set,
        |values, part| {
            values.append_value(widen(fields::attachment_bytes(part).len()));
        },
    )
}

fn digests(set: PartSet) -> Box<dyn ColumnBuilder> {
    parts(text_list(), set, |values, part| {
        values.append_value(sha256_hex(&fields::attachment_bytes(part)));
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "one arm per column keeps the match exhaustive, so no column is forgotten"
)]
pub(super) fn column_builder(column: &Column, rows: usize) -> Box<dyn ColumnBuilder> {
    let number = |read| {
        boxed(NumberBuilder {
            builder: UInt64Builder::with_capacity(rows),
            read,
        })
    };
    let addresses = |header| {
        boxed(AddressesBuilder {
            builder: text_list(),
            header,
        })
    };
    let text = |read| {
        boxed(TextBuilder {
            builder: StringBuilder::new(),
            read,
        })
    };
    let header_values = |name: &str| {
        boxed(HeaderValuesBuilder {
            builder: text_list(),
            name: name.to_owned(),
        })
    };
    match column {
        Column::Position => number(|record| widen(record.position())),
        Column::Offset => number(|record| widen(record.span().start)),
        Column::Size => number(|record| widen(record.span().len())),
        Column::Raw => boxed(RawBuilder(LargeBinaryBuilder::new())),
        Column::From => addresses(AddressHeader::From),
        Column::To => addresses(AddressHeader::To),
        Column::Cc => addresses(AddressHeader::Cc),
        Column::ReplyTo => addresses(AddressHeader::ReplyTo),
        Column::Subject => text(|mail| mail.subject().map(Cow::Borrowed)),
        Column::Date => boxed(DateBuilder(utc_timestamps(rows))),
        Column::DateOffsetMinutes => boxed(DateOffsetBuilder(Int32Builder::with_capacity(rows))),
        Column::MessageId => text(|mail| mail.message_id().map(Cow::Borrowed)),
        Column::Received => header_values("received"),
        Column::AuthenticationResults => header_values("authentication-results"),
        Column::ReceivedSpf => header_values("received-spf"),
        Column::DkimSignature => header_values("dkim-signature"),
        Column::ReturnPath => boxed(FirstHeaderValueBuilder {
            builder: StringBuilder::new(),
            name: "return-path".to_owned(),
        }),
        Column::Text => text(|mail| Some(Cow::Owned(text_body(mail)))),
        Column::Html => text(|mail| Some(Cow::Owned(html_body(mail)))),
        Column::Body => boxed(BodyBuilder::new()),
        Column::AttachmentNames => names(PartSet::Attachments),
        Column::AttachmentTypes => types(PartSet::Attachments),
        Column::AttachmentSizes => sizes(PartSet::Attachments),
        Column::AttachmentSha256 => digests(PartSet::Attachments),
        Column::Attachments => boxed(WholePartsBuilder::new(PartSet::Attachments)),
        Column::InlinePartNames => names(PartSet::Inline),
        Column::InlinePartTypes => types(PartSet::Inline),
        Column::InlinePartSizes => sizes(PartSet::Inline),
        Column::InlinePartSha256 => digests(PartSet::Inline),
        Column::InlineParts => boxed(WholePartsBuilder::new(PartSet::Inline)),
        Column::Header(name) => header_values(name),
        Column::HeaderAs { name, reading } => reading_builder(name, *reading, rows),
        Column::AuthResults => boxed(AuthResultsColumn::new()),
        Column::ArcSets => boxed(ArcSetsColumn::new()),
        Column::DkimSignatures => boxed(DkimSignaturesColumn::new()),
        Column::ReceivedHops => boxed(ReceivedHopsColumn::new()),
        Column::ReceivedSpfParsed => boxed(ReceivedSpfColumn::new()),
        Column::MicrosoftAntispam => boxed(MicrosoftAntispamColumn::new()),
        Column::VerdictDmarc => boxed(VerdictColumn::new(AuthMethod::Dmarc)),
        Column::VerdictSpf => boxed(VerdictColumn::new(AuthMethod::Spf)),
        Column::VerdictDkim => boxed(VerdictColumn::new(AuthMethod::Dkim)),
        Column::VerdictCompauth => boxed(VerdictColumn::new(AuthMethod::CompAuth)),
    }
}

fn reading_builder(header: &str, reading: HeaderReading, rows: usize) -> Box<dyn ColumnBuilder> {
    let name = header.to_owned();
    let text = |form| {
        boxed(HeaderTextBuilder {
            builder: StringBuilder::new(),
            form,
            name: name.clone(),
        })
    };
    match reading {
        HeaderReading::Addresses => boxed(HeaderAddressesBuilder {
            builder: text_list(),
            name,
        }),
        HeaderReading::Date => boxed(HeaderDateBuilder {
            builder: utc_timestamps(rows),
            name,
        }),
        HeaderReading::MessageId => text(HeaderForm::MessageIds),
        HeaderReading::Text => text(HeaderForm::Text),
        HeaderReading::UtcOffset => boxed(HeaderOffsetBuilder {
            builder: Int32Builder::with_capacity(rows),
            name,
        }),
    }
}

fn text_list() -> ListBuilder<StringBuilder> {
    ListBuilder::new(StringBuilder::new())
}

fn utc_timestamps(rows: usize) -> TimestampMicrosecondBuilder {
    TimestampMicrosecondBuilder::with_capacity(rows).with_timezone("UTC")
}

fn append_addresses(
    builder: &mut ListBuilder<StringBuilder>,
    header: AddressHeader,
    mail: Option<&Mail<'_>>,
) {
    let addresses = fields::addresses(mail.and_then(|parsed| header.of(parsed)));
    builder
        .values()
        .extend(addresses.map(|address| address.email));
    builder.append(true);
}

fn append_header_values(
    builder: &mut ListBuilder<StringBuilder>,
    name: &str,
    mail: Option<&Mail<'_>>,
) {
    let values = mail
        .into_iter()
        .flat_map(|parsed| fields::header_values(parsed, name))
        .map(Some);
    builder.values().extend(values);
    builder.append(true);
}

fn first_header_value<'mail>(
    name: &str,
    mail: Option<&'mail Mail<'mail>>,
) -> Option<Cow<'mail, str>> {
    let parsed = mail?;
    fields::header_values(parsed, name).next()
}

fn text_body(mail: &Mail<'_>) -> String {
    joined(fields::text_bodies(mail))
}

fn html_body(mail: &Mail<'_>) -> String {
    joined(fields::html_bodies(mail))
}

// `fields::date` only yields years up to 9999 (`parse_date` reads at most four digits), so
// `unix_seconds` stays below 3e11 and the product below 3e17: the saturation is unreachable.
const fn micros(unix_seconds: i64) -> i64 {
    unix_seconds.saturating_mul(1_000_000)
}

fn joined<'mail>(bodies: impl Iterator<Item = Cow<'mail, str>>) -> String {
    bodies.collect::<Vec<_>>().join("\n")
}

fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .flat_map(|byte| [byte >> 4_u8, byte & 0x0F])
        .filter_map(|nibble| char::from_digit(u32::from(nibble), 16_u32))
        .collect()
}

#[cfg(test)]
#[expect(
    clippy::disallowed_types,
    reason = "tests: fixtures build Arrow handles and share probes through Arc"
)]
mod tests {
    use std::borrow::Cow;
    use std::iter;
    use std::sync::Arc;

    use arrow_array::builder::{ListBuilder, StringBuilder};
    use arrow_array::cast::AsArray as _;
    use arrow_array::types::{TimestampMicrosecondType, UInt64Type};
    use arrow_array::{Array as _, ArrayRef, ListArray};
    use arrow_schema::{DataType, Field, TimeUnit};
    use mail_parser::MessageParser;

    use super::{
        AddressHeader, append_addresses, append_header_values, column_builder, first_header_value,
        html_body, joined, micros, text_body,
    };
    use crate::columns::Column;
    use crate::mailbox::Row;
    use crate::message::fields;
    use crate::message::fields::Mail;
    use crate::message::record::Record;

    const MULTIPART: &[u8] = b"From: a@example.org\r\nTo: b@example.org, c@example.org\r\n\
Cc: d@example.org\r\nReply-To: e@example.org\r\nReceived: first\r\nReceived: second\r\n\
Date: Thu, 01 Jan 1970 00:00:10 +0130\r\n\
Content-Type: multipart/alternative; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nplain part\r\n--b\r\nContent-Type: text/html\r\n\r\n\
<p>html part</p>\r\n--b--\r\n";

    const HEADERS: &[u8] = b"DKIM-Signature: sig\r\nReturn-Path: <one@example.org>\r\n\
Return-Path: <two@example.org>\r\nReceived: first\r\nReceived: second\r\nX-A: a\r\n\r\nbody\r\n";

    const ATTACHED: &[u8] = b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n\
--b\r\nContent-Type: text/plain\r\n\r\nbody\r\n--b\r\n\
Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=a.bin\r\n\r\n\
12345\r\n--b--\r\n";

    fn parse(raw: &[u8]) -> Mail<'_> {
        MessageParser::new()
            .parse(raw)
            .expect("fixture message parses")
    }

    fn list_cells(array: &ListArray, row: usize) -> Vec<String> {
        array
            .value(row)
            .as_string::<i32>()
            .iter()
            .map(|cell| cell.expect("fixture cells are non-null").to_owned())
            .collect()
    }

    fn address_cells(header: AddressHeader, mail: Option<&Mail<'_>>) -> Vec<String> {
        let mut builder = ListBuilder::new(StringBuilder::new());
        append_addresses(&mut builder, header, mail);
        list_cells(&builder.finish(), 0)
    }

    #[test]
    fn each_address_header_reads_its_own_header() {
        let mail = parse(MULTIPART);
        let read = |header| address_cells(header, Some(&mail));
        assert_eq!(
            read(AddressHeader::From),
            ["a@example.org"],
            "From reads only the From header's address"
        );
        assert_eq!(
            read(AddressHeader::To),
            ["b@example.org", "c@example.org"],
            "To keeps every address"
        );
        assert_eq!(
            read(AddressHeader::Cc),
            ["d@example.org"],
            "Cc reads the Cc header, not Reply-To"
        );
        assert_eq!(
            read(AddressHeader::ReplyTo),
            ["e@example.org"],
            "Reply-To reads the Reply-To header, not Cc"
        );
    }

    #[test]
    fn an_unparsed_message_appends_an_empty_address_list() {
        assert!(
            address_cells(AddressHeader::From, None).is_empty(),
            "no mail gives an empty list"
        );
    }

    #[test]
    fn repeated_headers_append_all_values_in_order() {
        let mail = parse(MULTIPART);
        let mut builder = ListBuilder::new(StringBuilder::new());
        append_header_values(&mut builder, "received", Some(&mail));
        append_header_values(&mut builder, "x-missing", Some(&mail));
        let array = builder.finish();
        assert_eq!(
            list_cells(&array, 0),
            ["first", "second"],
            "both values, in order"
        );
        assert_eq!(array.len(), 2, "each call appends exactly one list");
        assert!(
            list_cells(&array, 1).is_empty(),
            "an absent header gives an empty list"
        );
    }

    #[test]
    fn the_first_header_value_wins_and_absence_is_none() {
        let mail = parse(MULTIPART);
        assert_eq!(
            first_header_value("received", Some(&mail)).as_deref(),
            Some("first"),
            "first of the repeated values"
        );
        assert_eq!(
            first_header_value("x-missing", Some(&mail)),
            None,
            "an absent header has no first value"
        );
        assert_eq!(
            first_header_value("received", None),
            None,
            "unparsed message"
        );
    }

    #[test]
    fn the_date_header_gives_utc_microseconds_and_a_minute_offset() {
        assert_eq!(
            fields::date(MULTIPART).map(|found| micros(found.unix_seconds)),
            Some(-5_390_000_000),
            "00:00:10 at +01:30 is 5390 seconds before the epoch"
        );
        assert_eq!(
            fields::date(MULTIPART).map(|found| found.offset_minutes),
            Some(90_i32),
            "+0130 is 90 minutes east"
        );
    }

    #[test]
    fn an_empty_message_has_no_date() {
        assert_eq!(
            fields::date(b"").map(|found| micros(found.unix_seconds)),
            None,
            "no micros without a message"
        );
        assert_eq!(
            fields::date(b"").map(|found| found.offset_minutes),
            None,
            "no offset without a message"
        );
    }

    #[test]
    fn text_and_html_bodies_are_not_swapped() {
        let mail = parse(MULTIPART);
        assert_eq!(text_body(&mail), "plain part", "text/plain part");
        assert_eq!(html_body(&mail), "<p>html part</p>", "text/html part");
    }

    #[test]
    fn body_parts_are_joined_by_newlines_and_none_gives_empty() {
        let parts = [Cow::Borrowed("a"), Cow::Borrowed("b")];
        assert_eq!(
            joined(parts.into_iter()),
            "a\nb",
            "newline between parts only"
        );
        assert_eq!(joined(iter::empty()), "", "no parts give an empty string");
    }

    fn built(column: &Column, raw: &[u8]) -> ArrayRef {
        let mail = parse(raw);
        let record = Record::new(Row::new(0, 0..raw.len(), raw), Some(&mail), None);
        let mut builder = column_builder(column, 1);
        builder.append(&record);
        builder.finish().expect("fixture column finishes")
    }

    #[test]
    fn date_columns_are_built_in_utc() {
        let array = built(&Column::Date, MULTIPART);
        assert_eq!(
            array.data_type(),
            &DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            "timestamps carry the UTC zone"
        );
        assert_eq!(
            array.as_primitive::<TimestampMicrosecondType>().value(0),
            -5_390_000_000,
            "the built date column holds the UTC microseconds of the Date header"
        );
    }

    #[test]
    fn header_columns_read_each_value_from_the_header_they_name() {
        let list = |column| list_cells(built(&column, HEADERS).as_list::<i32>(), 0);
        assert_eq!(
            list(Column::DkimSignature),
            ["sig"],
            "DKIM-Signature is read from its mixed-case header"
        );
        assert_eq!(
            list(Column::Header("x-a".to_owned())),
            ["a"],
            "a custom header is read under the name the caller gave"
        );
        assert_eq!(
            built(&Column::ReturnPath, HEADERS)
                .as_string::<i32>()
                .iter()
                .collect::<Vec<_>>(),
            [Some("<one@example.org>")],
            "Return-Path is read from its header as one string"
        );
    }

    #[test]
    fn return_path_keeps_only_the_first_value_while_received_keeps_all() {
        let return_path = built(&Column::ReturnPath, HEADERS);
        assert_eq!(
            return_path.data_type(),
            &DataType::Utf8,
            "return-path is a single-value column"
        );
        assert_eq!(
            return_path.as_string::<i32>().value(0),
            "<one@example.org>",
            "the second Return-Path is dropped"
        );
        assert_eq!(
            list_cells(built(&Column::Received, HEADERS).as_list::<i32>(), 0),
            ["first", "second"],
            "received is a list holding every value"
        );
    }

    #[test]
    fn the_attachment_sizes_column_gets_a_size_list_column() {
        let array = built(&Column::AttachmentSizes, ATTACHED);
        assert_eq!(
            array.data_type(),
            &DataType::List(Arc::new(Field::new_list_field(DataType::UInt64, true))),
            "sizes are numeric lists"
        );
        let sizes = array.as_list::<i32>().value(0);
        assert_eq!(
            sizes.as_primitive::<UInt64Type>().values().to_vec(),
            [5_u64],
            "the attachment holds five decoded bytes"
        );
    }
}
