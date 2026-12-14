//! Pins the Arrow name, type and nullability of every column, so a column change cannot alter what
//! exports and Python callers read.
//!
//! Each entry is `(column name, field)`, the field written as `name[?]: Type` with `?` for a
//! nullable field and nested `List<...>` and `Struct<...>` spelled out down to every inner field.

#[cfg(test)]
mod column_schema {
    use arrow_schema::{DataType, Field};
    use mboxturbo::{Column, Pipeline};

    static NAMED: [(&str, &str); 40] = [
        ("position", "position?: UInt64"),
        ("offset", "offset?: UInt64"),
        ("size", "size?: UInt64"),
        ("raw", "raw?: LargeBinary"),
        ("from", "from?: List<item?: Utf8>"),
        ("to", "to?: List<item?: Utf8>"),
        ("cc", "cc?: List<item?: Utf8>"),
        ("reply_to", "reply_to?: List<item?: Utf8>"),
        ("subject", "subject?: Utf8"),
        ("date", "date?: Timestamp(\u{b5}s, \"UTC\")"),
        ("date_offset_minutes", "date_offset_minutes?: Int32"),
        ("message_id", "message_id?: Utf8"),
        ("received", "received?: List<item?: Utf8>"),
        (
            "authentication_results",
            "authentication_results?: List<item?: Utf8>",
        ),
        ("received_spf", "received_spf?: List<item?: Utf8>"),
        ("dkim_signature", "dkim_signature?: List<item?: Utf8>"),
        ("return_path", "return_path?: Utf8"),
        ("text", "text?: Utf8"),
        ("html", "html?: Utf8"),
        (
            "body",
            concat!(
                "body?: Struct<plain_text: List<item?: Utf8>, html: List<item?: Utf8>, ",
                "is_parsed: Boolean>",
            ),
        ),
        ("attachment_names", "attachment_names?: List<item?: Utf8>"),
        ("attachment_types", "attachment_types?: List<item?: Utf8>"),
        ("attachment_sizes", "attachment_sizes?: List<item?: UInt64>"),
        ("attachment_sha256", "attachment_sha256?: List<item?: Utf8>"),
        (
            "attachments",
            concat!(
                "attachments?: List<item?: Struct<filename?: Utf8, content_type?: Utf8, ",
                "content_id?: Utf8, is_inline?: Boolean, data?: LargeBinary>>",
            ),
        ),
        (
            "inline_parts",
            concat!(
                "inline_parts?: List<item?: Struct<filename?: Utf8, content_type?: Utf8, ",
                "content_id?: Utf8, is_inline?: Boolean, data?: LargeBinary>>",
            ),
        ),
        ("inline_part_names", "inline_part_names?: List<item?: Utf8>"),
        ("inline_part_types", "inline_part_types?: List<item?: Utf8>"),
        (
            "inline_part_sizes",
            "inline_part_sizes?: List<item?: UInt64>",
        ),
        (
            "inline_part_sha256",
            "inline_part_sha256?: List<item?: Utf8>",
        ),
        (
            "auth_results",
            concat!(
                "auth_results?: List<item?: Struct<authserv_id?: Utf8, version?: UInt32, ",
                "entries?: List<item?: Struct<method?: Utf8, result?: Utf8, ",
                "reason?: Utf8, properties?: List<item?: Struct<ptype?: Utf8, ",
                "property?: Utf8, value?: Utf8>>>>, trusted?: Boolean, ",
                "issues?: List<item?: Struct<kind?: Utf8, offset?: UInt64>>>>",
            ),
        ),
        (
            "arc_sets",
            concat!(
                "arc_sets?: Struct<sets?: List<item?: Struct<instance?: UInt8, ",
                "seal?: List<item?: Struct<name?: Utf8, value?: Utf8, offset?: UInt64>>, ",
                "message_signature?: List<item?: Struct<name?: Utf8, value?: Utf8, ",
                "offset?: UInt64>>, authentication_results?: Struct<authserv_id?: Utf8, ",
                "version?: UInt32, entries?: List<item?: Struct<method?: Utf8, ",
                "result?: Utf8, reason?: Utf8, ",
                "properties?: List<item?: Struct<ptype?: Utf8, property?: Utf8, ",
                "value?: Utf8>>>>, trusted?: Boolean>, chain_validation?: Utf8>>, ",
                "issues?: List<item?: Struct<kind?: Utf8, offset?: UInt64>>>",
            ),
        ),
        (
            "dkim_signatures",
            concat!(
                "dkim_signatures?: List<item?: Struct<version?: Utf8, algorithm?: Utf8, ",
                "body_hash?: Utf8, domain?: Utf8, selector?: Utf8, signature?: Utf8, ",
                "signed_headers?: List<item?: Utf8>, ",
                "tags?: List<item?: Struct<name?: Utf8, value?: Utf8, offset?: UInt64>>, ",
                "issues?: List<item?: Struct<kind?: Utf8, offset?: UInt64>>>>",
            ),
        ),
        (
            "received_hops",
            concat!(
                "received_hops?: Struct<hops?: List<item?: Struct<header_index?: UInt64, ",
                "from_host?: Utf8, from_comment?: Utf8, ip?: Utf8, by_host?: Utf8, ",
                "recipient?: Utf8, id?: Utf8, protocol?: Utf8, ",
                "tls?: Struct<version?: Utf8, cipher?: Utf8>, date?: Timestamp(\u{b5}s, ",
                "\"UTC\"), date_offset_minutes?: Int32, delay_seconds?: Int64, ",
                "first_external?: Boolean>>, issues?: List<item?: Struct<kind?: Utf8, ",
                "offset?: UInt64>>>",
            ),
        ),
        (
            "received_spf_parsed",
            concat!(
                "received_spf_parsed?: List<item?: Struct<result?: Utf8, ",
                "client_ip?: Utf8, comment?: Utf8, ",
                "pairs?: List<item?: Struct<key?: Utf8, value?: Utf8, offset?: UInt64>>, ",
                "issues?: List<item?: Struct<kind?: Utf8, offset?: UInt64>>>>",
            ),
        ),
        (
            "microsoft_antispam",
            concat!(
                "microsoft_antispam?: List<item?: Struct<header?: Utf8, scl?: Int8, ",
                "bcl?: UInt8, client_ip?: Utf8, category?: Utf8, country?: Utf8, ",
                "direction?: Utf8, helo?: Utf8, ip_verdict?: Utf8, language?: Utf8, ",
                "ptr?: Utf8, safety?: Utf8, service?: Utf8, spam_verdict?: Utf8, ",
                "entries?: List<item?: Struct<key?: Utf8, value?: Utf8, ",
                "offset?: UInt64>>, issues?: List<item?: Struct<kind?: Utf8, ",
                "offset?: UInt64>>>>",
            ),
        ),
        ("verdict_dmarc", "verdict_dmarc?: Utf8"),
        ("verdict_spf", "verdict_spf?: Utf8"),
        ("verdict_dkim", "verdict_dkim?: Utf8"),
        ("verdict_compauth", "verdict_compauth?: Utf8"),
    ];

    static HEADERS: [(&str, &str); 6] = [
        ("header:X-Tag", "header:X-Tag?: List<item?: Utf8>"),
        (
            "header:X-Tag:addresses",
            "header:X-Tag:addresses?: List<item?: Utf8>",
        ),
        (
            "header:X-Tag:date",
            "header:X-Tag:date?: Timestamp(\u{b5}s, \"UTC\")",
        ),
        ("header:X-Tag:message_id", "header:X-Tag:message_id?: Utf8"),
        ("header:X-Tag:text", "header:X-Tag:text?: Utf8"),
        ("header:X-Tag:utc_offset", "header:X-Tag:utc_offset?: Int32"),
    ];

    type Pinned = [(&'static str, &'static str)];

    fn render_field(field: &Field) -> String {
        let marker = if field.is_nullable() { "?" } else { "" };
        format!(
            "{}{marker}: {}",
            field.name(),
            render_type(field.data_type())
        )
    }

    fn render_type(data_type: &DataType) -> String {
        if let DataType::List(item) = data_type {
            return format!("List<{}>", render_field(item));
        }
        if let DataType::Struct(fields) = data_type {
            let inner: Vec<String> = fields.iter().map(|field| render_field(field)).collect();
            return format!("Struct<{}>", inner.join(", "));
        }
        data_type.to_string()
    }

    fn pinned_columns(pinned: &Pinned) -> Vec<Column> {
        pinned
            .iter()
            .map(|(name, _)| {
                Column::from_name(name)
                    .unwrap_or_else(|| panic!("pinned column {name} still parses"))
            })
            .collect()
    }

    fn assert_schema_matches(pinned: &Pinned) {
        let schema = Pipeline::new(pinned_columns(pinned), 1).schema();
        assert_eq!(
            schema.fields().len(),
            pinned.len(),
            "the schema has one field for each pinned column"
        );
        for ((name, expected), field) in pinned.iter().zip(schema.fields()) {
            assert_eq!(
                render_field(field),
                *expected,
                "the Arrow field of column {name} changed"
            );
        }
    }

    #[test]
    fn the_snapshot_lists_every_catalogued_column_in_order() {
        let catalogued: Vec<String> = Column::catalogue()
            .iter()
            .map(|column| column.name().into_owned())
            .collect();
        let pinned: Vec<&str> = NAMED.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            catalogued, pinned,
            "a column added to or removed from the catalogue needs its snapshot entry"
        );
    }

    #[test]
    fn every_named_column_keeps_its_arrow_name_type_and_nullability() {
        assert_schema_matches(&NAMED);
    }

    #[test]
    fn every_header_column_and_reading_keeps_its_arrow_name_type_and_nullability() {
        assert_schema_matches(&HEADERS);
    }
}
