mod received;
pub(crate) mod verdict;

use arrow_array::builder::{
    BooleanBuilder, ListBuilder, NullBuilder, StringBuilder, UInt8Builder, UInt32Builder,
    UInt64Builder,
};
use arrow_array::{Array as _, ArrayRef, ListArray, StructArray};
use arrow_schema::{ArrowError, DataType, Field, FieldRef, Fields};
use mboxturbo_headers::{
    ArcHeader, ArcSet, AuthMethod, AuthenticationResults, ChainValidation, DkimSignature, Issue,
    RequiredTag, ResInfo, Tag, TagList, TrustStatus, parse_arc_sets, parse_dkim_signature,
};
pub(crate) use received::{
    MicrosoftAntispamColumn, ReceivedHopsColumn, ReceivedSpfColumn, microsoft_antispam_type,
    received_hops_type, received_spf_parsed_type,
};

use self::verdict::{decide_results, trusted_entry};
use crate::arrow_handle;
use crate::message::fields::{Mail, strip_line_break};
use crate::message::record::{ArrowColumnBuilder, Record};
use crate::width::widen;

const ARC_AUTHENTICATION_RESULTS: &str = "arc-authentication-results";

const ARC_MESSAGE_SIGNATURE: &str = "arc-message-signature";

const ARC_SEAL: &str = "arc-seal";

const DKIM_NAMED_TAGS: [RequiredTag; 7] = [
    RequiredTag::Version,
    RequiredTag::Algorithm,
    RequiredTag::BodyHash,
    RequiredTag::Domain,
    RequiredTag::Headers,
    RequiredTag::Selector,
    RequiredTag::Signature,
];

const DKIM_SIGNATURE: &str = "dkim-signature";

#[derive(Debug)]
struct Shape(ListBuilder<NullBuilder>);

impl Shape {
    fn new() -> Self {
        Self(ListBuilder::new(NullBuilder::new()))
    }

    fn push_list(&mut self, len: usize) {
        self.0.values().append_nulls(len);
        self.0.append(true);
    }

    fn push_null(&mut self) {
        self.0.append(false);
    }

    fn wrap(&mut self, item: FieldRef, values: ArrayRef) -> Result<ArrayRef, ArrowError> {
        let (_, offsets, _, nulls) = self.0.finish().into_parts();
        Ok(arrow_handle::array(ListArray::try_new(
            item, offsets, values, nulls,
        )?))
    }
}

#[derive(Debug)]
struct IssueLists {
    kind: StringBuilder,
    offset: UInt64Builder,
    shape: Shape,
}

impl IssueLists {
    fn new() -> Self {
        Self {
            kind: StringBuilder::new(),
            offset: UInt64Builder::new(),
            shape: Shape::new(),
        }
    }

    fn push<'issue>(&mut self, issues: impl Iterator<Item = &'issue Issue>) {
        let mut len = 0_usize;
        for issue in issues {
            self.kind.append_value(issue.kind().name());
            self.offset.append_value(widen(issue.offset()));
            len = len.saturating_add(1);
        }
        self.shape.push_list(len);
    }

    fn take_array(&mut self) -> Result<ArrayRef, ArrowError> {
        let values = StructArray::try_new(
            issue_fields(),
            vec![
                arrow_handle::array(self.kind.finish()),
                arrow_handle::array(self.offset.finish()),
            ],
            None,
        )?;
        self.shape
            .wrap(struct_item(issue_fields()), arrow_handle::array(values))
    }
}

#[derive(Debug)]
struct TagLists {
    name: StringBuilder,
    offset: UInt64Builder,
    shape: Shape,
    value: StringBuilder,
}

impl TagLists {
    fn new() -> Self {
        Self {
            name: StringBuilder::new(),
            offset: UInt64Builder::new(),
            shape: Shape::new(),
            value: StringBuilder::new(),
        }
    }

    fn push<'tag, 'src>(&mut self, tags: impl Iterator<Item = &'tag Tag<'src>>)
    where
        'src: 'tag,
    {
        let mut len = 0_usize;
        for tag in tags {
            self.name.append_value(tag.name());
            self.value.append_value(tag.value());
            self.offset.append_value(widen(tag.offset()));
            len = len.saturating_add(1);
        }
        self.shape.push_list(len);
    }

    fn push_null(&mut self) {
        self.shape.push_null();
    }

    fn take_array(&mut self) -> Result<ArrayRef, ArrowError> {
        let values = StructArray::try_new(
            tag_fields(),
            vec![
                arrow_handle::array(self.name.finish()),
                arrow_handle::array(self.value.finish()),
                arrow_handle::array(self.offset.finish()),
            ],
            None,
        )?;
        self.shape
            .wrap(struct_item(tag_fields()), arrow_handle::array(values))
    }
}

#[derive(Debug)]
struct PropertyLists {
    property: StringBuilder,
    ptype: StringBuilder,
    shape: Shape,
    value: StringBuilder,
}

impl PropertyLists {
    fn new() -> Self {
        Self {
            property: StringBuilder::new(),
            ptype: StringBuilder::new(),
            shape: Shape::new(),
            value: StringBuilder::new(),
        }
    }

    fn push(&mut self, entry: &ResInfo<'_>) {
        for property in entry.properties() {
            self.ptype.append_value(property.ptype());
            self.property.append_value(property.property());
            self.value.append_value(property.value());
        }
        self.shape.push_list(entry.properties().len());
    }

    fn take_array(&mut self) -> Result<ArrayRef, ArrowError> {
        let values = StructArray::try_new(
            property_fields(),
            vec![
                arrow_handle::array(self.ptype.finish()),
                arrow_handle::array(self.property.finish()),
                arrow_handle::array(self.value.finish()),
            ],
            None,
        )?;
        self.shape
            .wrap(struct_item(property_fields()), arrow_handle::array(values))
    }
}

#[derive(Debug)]
struct EntryLists {
    method: StringBuilder,
    properties: PropertyLists,
    reason: StringBuilder,
    result: StringBuilder,
    shape: Shape,
}

impl EntryLists {
    fn new() -> Self {
        Self {
            method: StringBuilder::new(),
            properties: PropertyLists::new(),
            reason: StringBuilder::new(),
            result: StringBuilder::new(),
            shape: Shape::new(),
        }
    }

    fn push(&mut self, entries: &[ResInfo<'_>]) {
        for entry in entries {
            self.method.append_value(entry.method().name());
            self.result.append_value(entry.result().name());
            self.reason.append_option(entry.reason());
            self.properties.push(entry);
        }
        self.shape.push_list(entries.len());
    }

    fn take_array(&mut self) -> Result<ArrayRef, ArrowError> {
        let values = StructArray::try_new(
            entry_fields(),
            vec![
                arrow_handle::array(self.method.finish()),
                arrow_handle::array(self.result.finish()),
                arrow_handle::array(self.reason.finish()),
                self.properties.take_array()?,
            ],
            None,
        )?;
        self.shape
            .wrap(struct_item(entry_fields()), arrow_handle::array(values))
    }
}

#[derive(Debug)]
struct ResultsRows {
    authserv_id: StringBuilder,
    entries: EntryLists,
    present: BooleanBuilder,
    trusted: BooleanBuilder,
    version: UInt32Builder,
}

impl ResultsRows {
    fn finish_columns(&mut self) -> Result<Vec<ArrayRef>, ArrowError> {
        Ok(vec![
            arrow_handle::array(self.authserv_id.finish()),
            arrow_handle::array(self.version.finish()),
            self.entries.take_array()?,
            arrow_handle::array(self.trusted.finish()),
        ])
    }

    fn finish_struct(&mut self) -> Result<ArrayRef, ArrowError> {
        let nulls = self.present.finish().nulls().cloned();
        let columns = self.finish_columns()?;
        Ok(arrow_handle::array(StructArray::try_new(
            results_fields(),
            columns,
            nulls,
        )?))
    }

    fn new() -> Self {
        Self {
            authserv_id: StringBuilder::new(),
            entries: EntryLists::new(),
            present: BooleanBuilder::new(),
            trusted: BooleanBuilder::new(),
            version: UInt32Builder::new(),
        }
    }

    fn push(&mut self, results: &AuthenticationResults<'_>, status: TrustStatus) {
        self.authserv_id.append_value(results.authserv_id());
        self.version.append_option(results.version());
        self.entries.push(results.entries());
        self.trusted.append_option(trusted(status));
        self.present.append_value(true);
    }

    fn push_absent(&mut self) {
        self.authserv_id.append_null();
        self.version.append_null();
        self.entries.push(&[]);
        self.trusted.append_null();
        self.present.append_null();
    }
}

#[derive(Debug)]
pub(crate) struct AuthResultsColumn {
    issues: IssueLists,
    results: ResultsRows,
    shape: Shape,
}

impl AuthResultsColumn {
    pub(crate) fn new() -> Self {
        Self {
            issues: IssueLists::new(),
            results: ResultsRows::new(),
            shape: Shape::new(),
        }
    }
}

impl ArrowColumnBuilder for AuthResultsColumn {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let trust = record.trust();
        let decided = mail.map_or_else(Vec::new, |parsed| {
            decide_results(mail_headers(parsed), trust)
        });
        for header in &decided {
            self.results.push(header.results(), header.status());
            self.issues.push(header.issues().iter());
        }
        self.shape.push_list(decided.len());
    }

    fn pop_column(&mut self) -> Result<ArrayRef, ArrowError> {
        let mut columns = self.results.finish_columns()?;
        columns.push(self.issues.take_array()?);
        let values = StructArray::try_new(auth_results_fields(), columns, None)?;
        self.shape.wrap(
            struct_item(auth_results_fields()),
            arrow_handle::array(values),
        )
    }
}

#[derive(Debug)]
pub(crate) struct ArcSetsColumn {
    chain_validation: StringBuilder,
    instance: UInt8Builder,
    issues: IssueLists,
    message_signature: TagLists,
    results: ResultsRows,
    seal: TagLists,
    shape: Shape,
}

impl ArcSetsColumn {
    pub(crate) fn new() -> Self {
        Self {
            chain_validation: StringBuilder::new(),
            instance: UInt8Builder::new(),
            issues: IssueLists::new(),
            message_signature: TagLists::new(),
            results: ResultsRows::new(),
            seal: TagLists::new(),
            shape: Shape::new(),
        }
    }

    fn push_set(&mut self, set: &ArcSet<'_>) {
        self.instance.append_value(set.instance());
        push_optional_tags(&mut self.seal, set.seal().map(TagList::tags));
        push_optional_tags(
            &mut self.message_signature,
            set.message_signature().map(TagList::tags),
        );
        match set.authentication_results() {
            Some(results) => self.results.push(results, results.trust()),
            None => self.results.push_absent(),
        }
        self.chain_validation
            .append_option(set.chain_validation().as_ref().map(ChainValidation::name));
    }
}

impl ArrowColumnBuilder for ArcSetsColumn {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let trust = record.trust();
        let headers: Vec<ArcHeader<'_>> = mail.into_iter().flat_map(arc_headers).collect();
        let (sets, issues) = parse_arc_sets(&headers, trust).into_parts();
        for set in &sets {
            self.push_set(set);
        }
        self.shape.push_list(sets.len());
        self.issues.push(issues.iter());
    }

    fn pop_column(&mut self) -> Result<ArrayRef, ArrowError> {
        let columns: Vec<ArrayRef> = vec![
            arrow_handle::array(self.instance.finish()),
            self.seal.take_array()?,
            self.message_signature.take_array()?,
            self.results.finish_struct()?,
            arrow_handle::array(self.chain_validation.finish()),
        ];
        let values = StructArray::try_new(arc_set_fields(), columns, None)?;
        let sets = self
            .shape
            .wrap(struct_item(arc_set_fields()), arrow_handle::array(values))?;
        Ok(arrow_handle::array(StructArray::try_new(
            arc_sets_fields(),
            vec![sets, self.issues.take_array()?],
            None,
        )?))
    }
}

#[derive(Debug)]
pub(crate) struct DkimSignaturesColumn {
    algorithm: StringBuilder,
    body_hash: StringBuilder,
    domain: StringBuilder,
    issues: IssueLists,
    selector: StringBuilder,
    shape: Shape,
    signature: StringBuilder,
    signed_headers: ListBuilder<StringBuilder>,
    tags: TagLists,
    version: StringBuilder,
}

impl DkimSignaturesColumn {
    pub(crate) fn new() -> Self {
        Self {
            algorithm: StringBuilder::new(),
            body_hash: StringBuilder::new(),
            domain: StringBuilder::new(),
            issues: IssueLists::new(),
            selector: StringBuilder::new(),
            shape: Shape::new(),
            signature: StringBuilder::new(),
            signed_headers: ListBuilder::new(StringBuilder::new()).with_field(text_item()),
            tags: TagLists::new(),
            version: StringBuilder::new(),
        }
    }

    fn push_signature(&mut self, signature: &DkimSignature<'_>) {
        self.version.append_option(signature.version());
        self.algorithm.append_option(signature.algorithm());
        self.body_hash.append_option(signature.body_hash());
        self.domain.append_option(signature.domain());
        self.selector.append_option(signature.selector());
        self.signature.append_option(signature.signature());
        self.signed_headers
            .values()
            .extend(signature.signed_headers().map(Some));
        self.signed_headers.append(true);
        let others = signature.tags().tags().iter().filter(|tag| {
            DKIM_NAMED_TAGS
                .iter()
                .all(|named| named.name() != tag.name())
        });
        self.tags.push(others);
    }
}

impl ArrowColumnBuilder for DkimSignaturesColumn {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let mut len = 0_usize;
        for value in mail
            .into_iter()
            .flat_map(|parsed| raw_values(parsed, DKIM_SIGNATURE))
        {
            let (signature, issues) = parse_dkim_signature(value).into_parts();
            self.push_signature(&signature);
            self.issues.push(issues.iter());
            len = len.saturating_add(1);
        }
        self.shape.push_list(len);
    }

    fn pop_column(&mut self) -> Result<ArrayRef, ArrowError> {
        let columns: Vec<ArrayRef> = vec![
            arrow_handle::array(self.version.finish()),
            arrow_handle::array(self.algorithm.finish()),
            arrow_handle::array(self.body_hash.finish()),
            arrow_handle::array(self.domain.finish()),
            arrow_handle::array(self.selector.finish()),
            arrow_handle::array(self.signature.finish()),
            arrow_handle::array(self.signed_headers.finish()),
            self.tags.take_array()?,
            self.issues.take_array()?,
        ];
        let values = StructArray::try_new(dkim_fields(), columns, None)?;
        self.shape
            .wrap(struct_item(dkim_fields()), arrow_handle::array(values))
    }
}

#[derive(Debug)]
pub(crate) struct VerdictColumn {
    builder: StringBuilder,
    method: AuthMethod<'static>,
}

impl VerdictColumn {
    pub(crate) fn new(method: AuthMethod<'static>) -> Self {
        Self {
            builder: StringBuilder::new(),
            method,
        }
    }
}

impl ArrowColumnBuilder for VerdictColumn {
    fn append(&mut self, record: &Record<'_>) {
        let mail = record.mail();
        let trust = record.trust();
        let decided = mail.map_or_else(Vec::new, |parsed| {
            decide_results(mail_headers(parsed), trust)
        });
        let verdict = trusted_entry(&decided, &self.method);
        self.builder
            .append_option(verdict.map(|entry| entry.result().name()));
    }

    fn pop_column(&mut self) -> Result<ArrayRef, ArrowError> {
        Ok(arrow_handle::array(self.builder.finish()))
    }
}

pub(crate) fn arc_sets_type() -> DataType {
    DataType::Struct(arc_sets_fields())
}

pub(crate) fn auth_results_type() -> DataType {
    list_of_structs(auth_results_fields())
}

pub(crate) fn dkim_signatures_type() -> DataType {
    list_of_structs(dkim_fields())
}

fn arc_headers<'mail>(mail: &'mail Mail<'mail>) -> impl Iterator<Item = ArcHeader<'mail>> {
    mail.headers().iter().filter_map(|header| {
        let header_name = header.name();
        let name = header_name.as_str();
        let value = strip_line_break(header.raw_value());
        if name.eq_ignore_ascii_case(ARC_AUTHENTICATION_RESULTS) {
            Some(ArcHeader::AuthenticationResults(value))
        } else if name.eq_ignore_ascii_case(ARC_MESSAGE_SIGNATURE) {
            Some(ArcHeader::MessageSignature(value))
        } else if name.eq_ignore_ascii_case(ARC_SEAL) {
            Some(ArcHeader::Seal(value))
        } else {
            None
        }
    })
}

fn arc_set_fields() -> Fields {
    Fields::from(vec![
        field("instance", DataType::UInt8),
        struct_list_field("seal", tag_fields()),
        struct_list_field("message_signature", tag_fields()),
        field("authentication_results", DataType::Struct(results_fields())),
        field("chain_validation", DataType::Utf8),
    ])
}

fn arc_sets_fields() -> Fields {
    Fields::from(vec![
        struct_list_field("sets", arc_set_fields()),
        struct_list_field("issues", issue_fields()),
    ])
}

fn auth_results_fields() -> Fields {
    append_issues_field(&results_fields())
}

fn dkim_fields() -> Fields {
    append_issues_field(&Fields::from(vec![
        field("version", DataType::Utf8),
        field("algorithm", DataType::Utf8),
        field("body_hash", DataType::Utf8),
        field("domain", DataType::Utf8),
        field("selector", DataType::Utf8),
        field("signature", DataType::Utf8),
        field("signed_headers", DataType::List(text_item())),
        struct_list_field("tags", tag_fields()),
    ]))
}

fn entry_fields() -> Fields {
    Fields::from(vec![
        field("method", DataType::Utf8),
        field("result", DataType::Utf8),
        field("reason", DataType::Utf8),
        struct_list_field("properties", property_fields()),
    ])
}

fn field(name: &str, data_type: DataType) -> Field {
    Field::new(name, data_type, true)
}

fn issue_fields() -> Fields {
    Fields::from(vec![
        field("kind", DataType::Utf8),
        field("offset", DataType::UInt64),
    ])
}

fn list_of_structs(fields: Fields) -> DataType {
    DataType::List(struct_item(fields))
}

fn property_fields() -> Fields {
    Fields::from(vec![
        field("ptype", DataType::Utf8),
        field("property", DataType::Utf8),
        field("value", DataType::Utf8),
    ])
}

fn push_optional_tags(lists: &mut TagLists, tags: Option<&[Tag<'_>]>) {
    match tags {
        Some(present) => lists.push(present.iter()),
        None => lists.push_null(),
    }
}

fn raw_values<'mail>(
    mail: &'mail Mail<'mail>,
    name: &'static str,
) -> impl Iterator<Item = &'mail [u8]> {
    mail.headers()
        .iter()
        .filter(move |header| header.name().as_str().eq_ignore_ascii_case(name))
        .map(|header| strip_line_break(header.raw_value()))
}

fn mail_headers<'mail>(
    mail: &'mail Mail<'mail>,
) -> impl Iterator<Item = (&'mail [u8], &'mail [u8])> {
    mail.headers().iter().map(|header| {
        (
            header.raw_name().as_bytes(),
            strip_line_break(header.raw_value()),
        )
    })
}

fn results_fields() -> Fields {
    Fields::from(vec![
        field("authserv_id", DataType::Utf8),
        field("version", DataType::UInt32),
        struct_list_field("entries", entry_fields()),
        field("trusted", DataType::Boolean),
    ])
}

fn struct_item(fields: Fields) -> FieldRef {
    arrow_handle::field(Field::new("item", DataType::Struct(fields), true))
}

fn struct_list_field(name: &str, fields: Fields) -> Field {
    field(name, list_of_structs(fields))
}

fn tag_fields() -> Fields {
    Fields::from(vec![
        field("name", DataType::Utf8),
        field("value", DataType::Utf8),
        field("offset", DataType::UInt64),
    ])
}

fn text_item() -> FieldRef {
    arrow_handle::field(Field::new("item", DataType::Utf8, true))
}

const fn trusted(status: TrustStatus) -> Option<bool> {
    match status {
        TrustStatus::Trusted => Some(true),
        TrustStatus::Untrusted => Some(false),
        TrustStatus::Unknown | _ => None,
    }
}

fn append_issues_field(fields: &Fields) -> Fields {
    fields
        .iter()
        .cloned()
        .chain([arrow_handle::field(struct_list_field(
            "issues",
            issue_fields(),
        ))])
        .collect()
}
