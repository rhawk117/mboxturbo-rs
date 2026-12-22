use arrow_array::builder::{
    BooleanBuilder, Int8Builder, Int32Builder, Int64Builder, StringBuilder,
    TimestampMicrosecondBuilder, UInt8Builder, UInt64Builder,
};
use arrow_array::{Array as _, ArrayRef, StructArray};
use arrow_schema::{ArrowError, DataType, Fields, TimeUnit};
use mboxturbo_headers::{
    Hop, MsAntispam, ReceivedSpf, Tls, parse_ms_antispam, parse_received_hops, parse_received_spf,
};

use super::verdict::RECEIVED;
use super::{
    IssueLists, Shape, append_issues_field, field, issue_fields, list_of_structs, raw_values,
    strip_line_break, struct_item, struct_list_field,
};
use crate::arrow_handle;
use crate::message::fields::Mail;
use crate::message::record::{ArrowColumnBuilder, Record};
use crate::width::widen;

const RECEIVED_SPF: &str = "received-spf";

const MS_ANTISPAM_HEADERS: [&str; 2] = ["x-forefront-antispam-report", "x-microsoft-antispam"];

const MS_TEXT: [&str; 10] = [
    "category",
    "country",
    "direction",
    "helo",
    "ip_verdict",
    "language",
    "ptr",
    "safety",
    "service",
    "spam_verdict",
];

const MICROS_PER_SECOND: i64 = 1_000_000;

#[derive(Debug)]
struct PairLists {
    key: StringBuilder,
    offset: UInt64Builder,
    shape: Shape,
    value: StringBuilder,
}

impl PairLists {
    fn new() -> Self {
        Self {
            key: StringBuilder::new(),
            offset: UInt64Builder::new(),
            shape: Shape::new(),
            value: StringBuilder::new(),
        }
    }

    fn push<'pair>(&mut self, pairs: impl Iterator<Item = (&'pair str, &'pair str, usize)>) {
        let mut len = 0_usize;
        for (key, value, offset) in pairs {
            self.key.append_value(key);
            self.value.append_value(value);
            self.offset.append_value(widen(offset));
            len = len.saturating_add(1);
        }
        self.shape.push_list(len);
    }

    fn take_array(&mut self) -> Result<ArrayRef, ArrowError> {
        let values = StructArray::try_new(
            pair_fields(),
            vec![
                arrow_handle::array(self.key.finish()),
                arrow_handle::array(self.value.finish()),
                arrow_handle::array(self.offset.finish()),
            ],
            None,
        )?;
        self.shape
            .wrap(struct_item(pair_fields()), arrow_handle::array(values))
    }
}

#[derive(Debug)]
struct TlsRows {
    cipher: StringBuilder,
    present: BooleanBuilder,
    version: StringBuilder,
}

impl TlsRows {
    fn new() -> Self {
        Self {
            cipher: StringBuilder::new(),
            present: BooleanBuilder::new(),
            version: StringBuilder::new(),
        }
    }

    fn push(&mut self, tls: Option<&Tls<'_>>) {
        self.version.append_option(tls.map(Tls::version));
        self.cipher.append_option(tls.and_then(Tls::cipher));
        match tls {
            Some(_) => self.present.append_value(true),
            None => self.present.append_null(),
        }
    }

    fn take_array(&mut self) -> Result<ArrayRef, ArrowError> {
        let nulls = self.present.finish().nulls().cloned();
        Ok(arrow_handle::array(StructArray::try_new(
            tls_fields(),
            vec![
                arrow_handle::array(self.version.finish()),
                arrow_handle::array(self.cipher.finish()),
            ],
            nulls,
        )?))
    }
}

#[derive(Debug)]
struct HopRows {
    by_host: StringBuilder,
    date: TimestampMicrosecondBuilder,
    date_offset_minutes: Int32Builder,
    delay_seconds: Int64Builder,
    first_external: BooleanBuilder,
    from_comment: StringBuilder,
    from_host: StringBuilder,
    header_index: UInt64Builder,
    id: StringBuilder,
    ip: StringBuilder,
    protocol: StringBuilder,
    recipient: StringBuilder,
    tls: TlsRows,
}

impl HopRows {
    fn new() -> Self {
        Self {
            by_host: StringBuilder::new(),
            date: TimestampMicrosecondBuilder::new().with_timezone("UTC"),
            date_offset_minutes: Int32Builder::new(),
            delay_seconds: Int64Builder::new(),
            first_external: BooleanBuilder::new(),
            from_comment: StringBuilder::new(),
            from_host: StringBuilder::new(),
            header_index: UInt64Builder::new(),
            id: StringBuilder::new(),
            ip: StringBuilder::new(),
            protocol: StringBuilder::new(),
            recipient: StringBuilder::new(),
            tls: TlsRows::new(),
        }
    }

    fn push(&mut self, hop: &Hop<'_>, first_external: Option<bool>) {
        self.header_index.append_value(widen(hop.header_index()));
        self.from_host.append_option(hop.from_host());
        self.from_comment.append_option(hop.from_comment());
        self.ip.append_option(hop.ip().map(|ip| ip.to_string()));
        self.by_host.append_option(hop.by_host());
        self.recipient.append_option(hop.recipient());
        self.id.append_option(hop.id());
        self.protocol.append_option(hop.protocol());
        self.tls.push(hop.tls());
        self.date.append_option(
            hop.date()
                .map(|date| date.unix_seconds().saturating_mul(MICROS_PER_SECOND)),
        );
        self.date_offset_minutes
            .append_option(hop.date().map(|date| i32::from(date.offset_minutes())));
        self.delay_seconds.append_option(hop.delay_seconds());
        self.first_external.append_option(first_external);
    }

    fn take_arrays(&mut self) -> Result<Vec<ArrayRef>, ArrowError> {
        Ok(vec![
            arrow_handle::array(self.header_index.finish()),
            arrow_handle::array(self.from_host.finish()),
            arrow_handle::array(self.from_comment.finish()),
            arrow_handle::array(self.ip.finish()),
            arrow_handle::array(self.by_host.finish()),
            arrow_handle::array(self.recipient.finish()),
            arrow_handle::array(self.id.finish()),
            arrow_handle::array(self.protocol.finish()),
            self.tls.take_array()?,
            arrow_handle::array(self.date.finish()),
            arrow_handle::array(self.date_offset_minutes.finish()),
            arrow_handle::array(self.delay_seconds.finish()),
            arrow_handle::array(self.first_external.finish()),
        ])
    }
}

#[derive(Debug)]
pub(crate) struct ReceivedHopsColumn {
    hops: HopRows,
    issues: IssueLists,
    shape: Shape,
}

impl ReceivedHopsColumn {
    pub(crate) fn new() -> Self {
        Self {
            hops: HopRows::new(),
            issues: IssueLists::new(),
            shape: Shape::new(),
        }
    }
}

impl ArrowColumnBuilder for ReceivedHopsColumn {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let trust = record.trust();
        let headers: Vec<&[u8]> = mail
            .into_iter()
            .flat_map(|parsed| raw_values(parsed, RECEIVED))
            .collect();
        let (chain, issues) = parse_received_hops(&headers, trust).into_parts();
        for (index, hop) in chain.hops().iter().enumerate() {
            let external = trust.map(|_| chain.first_external() == Some(index));
            self.hops.push(hop, external);
        }
        self.shape.push_list(chain.hops().len());
        self.issues.push(issues.iter());
    }

    fn pop_column(&mut self) -> Result<ArrayRef, ArrowError> {
        let values = StructArray::try_new(hop_fields(), self.hops.take_arrays()?, None)?;
        let hops = self
            .shape
            .wrap(struct_item(hop_fields()), arrow_handle::array(values))?;
        Ok(arrow_handle::array(StructArray::try_new(
            received_hops_fields(),
            vec![hops, self.issues.take_array()?],
            None,
        )?))
    }
}

#[derive(Debug)]
pub(crate) struct ReceivedSpfColumn {
    client_ip: StringBuilder,
    comment: StringBuilder,
    issues: IssueLists,
    pairs: PairLists,
    result: StringBuilder,
    shape: Shape,
}

impl ReceivedSpfColumn {
    pub(crate) fn new() -> Self {
        Self {
            client_ip: StringBuilder::new(),
            comment: StringBuilder::new(),
            issues: IssueLists::new(),
            pairs: PairLists::new(),
            result: StringBuilder::new(),
            shape: Shape::new(),
        }
    }

    fn push_header(&mut self, spf: &ReceivedSpf<'_>) {
        self.result.append_value(spf.result().name());
        self.client_ip
            .append_option(spf.client_ip().map(|ip| ip.to_string()));
        self.comment.append_option(spf.comment());
        self.pairs.push(
            spf.pairs()
                .iter()
                .map(|pair| (pair.key.as_ref(), pair.value.as_ref(), pair.offset)),
        );
    }
}

impl ArrowColumnBuilder for ReceivedSpfColumn {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let mut len = 0_usize;
        for value in mail
            .into_iter()
            .flat_map(|parsed| raw_values(parsed, RECEIVED_SPF))
        {
            let (spf, issues) = parse_received_spf(value).into_parts();
            self.push_header(&spf);
            self.issues.push(issues.iter());
            len = len.saturating_add(1);
        }
        self.shape.push_list(len);
    }

    fn pop_column(&mut self) -> Result<ArrayRef, ArrowError> {
        let columns: Vec<ArrayRef> = vec![
            arrow_handle::array(self.result.finish()),
            arrow_handle::array(self.client_ip.finish()),
            arrow_handle::array(self.comment.finish()),
            self.pairs.take_array()?,
            self.issues.take_array()?,
        ];
        let values = StructArray::try_new(received_spf_fields(), columns, None)?;
        self.shape.wrap(
            struct_item(received_spf_fields()),
            arrow_handle::array(values),
        )
    }
}

#[derive(Debug)]
pub(crate) struct MicrosoftAntispamColumn {
    bcl: UInt8Builder,
    client_ip: StringBuilder,
    entries: PairLists,
    header: StringBuilder,
    issues: IssueLists,
    scl: Int8Builder,
    shape: Shape,
    text: Vec<StringBuilder>,
}

impl MicrosoftAntispamColumn {
    pub(crate) fn new() -> Self {
        Self {
            bcl: UInt8Builder::new(),
            client_ip: StringBuilder::new(),
            entries: PairLists::new(),
            header: StringBuilder::new(),
            issues: IssueLists::new(),
            scl: Int8Builder::new(),
            shape: Shape::new(),
            text: MS_TEXT.iter().map(|_| StringBuilder::new()).collect(),
        }
    }

    fn push_header(&mut self, antispam: &MsAntispam<'_>) {
        self.scl.append_option(antispam.scl());
        self.bcl.append_option(antispam.bcl());
        self.client_ip
            .append_option(antispam.client_ip().map(|ip| ip.to_string()));
        for (builder, text) in self.text.iter_mut().zip(ms_texts(antispam)) {
            builder.append_option(text);
        }
        self.entries.push(
            antispam
                .entries()
                .iter()
                .map(|entry| (entry.key.as_ref(), entry.value.as_ref(), entry.offset)),
        );
    }
}

impl ArrowColumnBuilder for MicrosoftAntispamColumn {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let mut len = 0_usize;
        for (name, value) in mail.into_iter().flat_map(ms_antispam_headers) {
            let (antispam, issues) = parse_ms_antispam(value).into_parts();
            self.header.append_value(name);
            self.push_header(&antispam);
            self.issues.push(issues.iter());
            len = len.saturating_add(1);
        }
        self.shape.push_list(len);
    }

    fn pop_column(&mut self) -> Result<ArrayRef, ArrowError> {
        let mut columns: Vec<ArrayRef> = vec![
            arrow_handle::array(self.header.finish()),
            arrow_handle::array(self.scl.finish()),
            arrow_handle::array(self.bcl.finish()),
            arrow_handle::array(self.client_ip.finish()),
        ];
        columns.extend(
            self.text
                .iter_mut()
                .map(|builder| -> ArrayRef { arrow_handle::array(builder.finish()) }),
        );
        columns.push(self.entries.take_array()?);
        columns.push(self.issues.take_array()?);
        let values = StructArray::try_new(microsoft_antispam_fields(), columns, None)?;
        self.shape.wrap(
            struct_item(microsoft_antispam_fields()),
            arrow_handle::array(values),
        )
    }
}

fn hop_fields() -> Fields {
    Fields::from(vec![
        field("header_index", DataType::UInt64),
        field("from_host", DataType::Utf8),
        field("from_comment", DataType::Utf8),
        field("ip", DataType::Utf8),
        field("by_host", DataType::Utf8),
        field("recipient", DataType::Utf8),
        field("id", DataType::Utf8),
        field("protocol", DataType::Utf8),
        field("tls", DataType::Struct(tls_fields())),
        field(
            "date",
            DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
        ),
        field("date_offset_minutes", DataType::Int32),
        field("delay_seconds", DataType::Int64),
        field("first_external", DataType::Boolean),
    ])
}

pub(crate) fn microsoft_antispam_type() -> DataType {
    list_of_structs(microsoft_antispam_fields())
}

fn microsoft_antispam_fields() -> Fields {
    let mut fields = vec![
        field("header", DataType::Utf8),
        field("scl", DataType::Int8),
        field("bcl", DataType::UInt8),
        field("client_ip", DataType::Utf8),
    ];
    fields.extend(MS_TEXT.iter().map(|name| field(name, DataType::Utf8)));
    fields.push(struct_list_field("entries", pair_fields()));
    append_issues_field(&Fields::from(fields))
}

fn ms_antispam_headers<'mail>(
    mail: &'mail Mail<'mail>,
) -> impl Iterator<Item = (&'static str, &'mail [u8])> {
    mail.headers().iter().filter_map(|header| {
        let header_name = header.name();
        let name = MS_ANTISPAM_HEADERS
            .iter()
            .find(|known| header_name.as_str().eq_ignore_ascii_case(known))?;
        Some((*name, strip_line_break(header.raw_value())))
    })
}

fn ms_texts<'antispam>(antispam: &'antispam MsAntispam<'_>) -> [Option<&'antispam str>; 10] {
    [
        antispam.category(),
        antispam.country(),
        antispam.direction(),
        antispam.helo(),
        antispam.ip_verdict(),
        antispam.language(),
        antispam.ptr(),
        antispam.safety(),
        antispam.service(),
        antispam.spam_verdict(),
    ]
}

fn pair_fields() -> Fields {
    Fields::from(vec![
        field("key", DataType::Utf8),
        field("value", DataType::Utf8),
        field("offset", DataType::UInt64),
    ])
}

pub(crate) fn received_hops_type() -> DataType {
    DataType::Struct(received_hops_fields())
}

fn received_hops_fields() -> Fields {
    Fields::from(vec![
        struct_list_field("hops", hop_fields()),
        struct_list_field("issues", issue_fields()),
    ])
}

fn received_spf_fields() -> Fields {
    append_issues_field(&Fields::from(vec![
        field("result", DataType::Utf8),
        field("client_ip", DataType::Utf8),
        field("comment", DataType::Utf8),
        struct_list_field("pairs", pair_fields()),
    ]))
}

pub(crate) fn received_spf_parsed_type() -> DataType {
    list_of_structs(received_spf_fields())
}

fn tls_fields() -> Fields {
    Fields::from(vec![
        field("version", DataType::Utf8),
        field("cipher", DataType::Utf8),
    ])
}
