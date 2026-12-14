//! Every public item is importable by its group path as well as from the crate root.

use mboxturbo::message::{
    Address, Attachment, ContentDisposition, EmbeddedMessage, EntryAttachment, FileSpan, FromLine,
    HeaderBlock, HeaderField, MboxEntry, MboxMessage, MessageBody, MessageHeaders, MimePart,
    MimePartKind, MimeSection, MimeSectionError, Timestamp,
};
use mboxturbo::narrowing::{DateBounds, Narrowed, Narrowing, Selection};
use mboxturbo::pipeline::{Column, Compression, HeaderReading, OwnedRecordBatchReader, Pipeline};
use mboxturbo::sink::{
    CsvExporter, Destination, DestinationKind, DestinationSink, EmlExporter, ExportSummary,
    FormulaEscaping, IpcExporter, JsonlExporter, MboxExporter, Overwrite, ParquetExporter, Staged,
};
use mboxturbo_headers::shared::{
    ArcPart, ArcProblem, Cap, InvalidIpRange, Issue, IssueKind, MAX_COMMENT_DEPTH,
    MAX_ENCODED_WORDS, MAX_ENTRIES, MAX_HEADER_BYTES, MAX_RECEIVED_HOPS, Parsed, RequiredTag,
    Token, TokenKind, TrustSet, tokenize,
};

#[cfg(test)]
mod tests {
    use core::any::{type_name, type_name_of_val};

    use super::*;

    macro_rules! item {
        ($group:ty, $root:ty) => {
            (
                stringify!($group),
                type_name::<$group>(),
                type_name::<$root>(),
            )
        };
    }

    fn narrowing_items() -> Vec<(&'static str, &'static str, &'static str)> {
        vec![
            item!(DateBounds, ::mboxturbo::DateBounds),
            item!(Narrowed, ::mboxturbo::Narrowed),
            item!(Narrowing, ::mboxturbo::Narrowing),
            item!(Selection, ::mboxturbo::Selection),
        ]
    }

    fn message_items() -> Vec<(&'static str, &'static str, &'static str)> {
        vec![
            item!(Address<'static>, ::mboxturbo::Address<'static>),
            item!(Attachment<'static>, ::mboxturbo::Attachment<'static>),
            item!(
                ContentDisposition<'static>,
                ::mboxturbo::ContentDisposition<'static>
            ),
            item!(
                EmbeddedMessage<'static>,
                ::mboxturbo::EmbeddedMessage<'static>
            ),
            item!(
                EntryAttachment<'static>,
                ::mboxturbo::EntryAttachment<'static>
            ),
            item!(FileSpan<'static>, ::mboxturbo::FileSpan<'static>),
            item!(FromLine<'static>, ::mboxturbo::FromLine<'static>),
            item!(HeaderBlock<'static>, ::mboxturbo::HeaderBlock<'static>),
            item!(HeaderField<'static>, ::mboxturbo::HeaderField<'static>),
            item!(MboxEntry, ::mboxturbo::MboxEntry),
            item!(MboxMessage<'static>, ::mboxturbo::MboxMessage<'static>),
            item!(MessageBody, ::mboxturbo::MessageBody),
            item!(MessageHeaders, ::mboxturbo::MessageHeaders),
            item!(MimePart<'static>, ::mboxturbo::MimePart<'static>),
            item!(MimePartKind, ::mboxturbo::MimePartKind),
            item!(MimeSection, ::mboxturbo::MimeSection),
            item!(MimeSectionError, ::mboxturbo::MimeSectionError),
            item!(Timestamp, ::mboxturbo::Timestamp),
        ]
    }

    fn pipeline_items() -> Vec<(&'static str, &'static str, &'static str)> {
        vec![
            item!(OwnedRecordBatchReader, ::mboxturbo::OwnedRecordBatchReader),
            item!(Column, ::mboxturbo::Column),
            item!(Compression, ::mboxturbo::Compression),
            item!(HeaderReading, ::mboxturbo::HeaderReading),
            item!(Pipeline, ::mboxturbo::Pipeline),
        ]
    }

    fn sink_items() -> Vec<(&'static str, &'static str, &'static str)> {
        vec![
            item!(CsvExporter, ::mboxturbo::CsvExporter),
            item!(Destination, ::mboxturbo::Destination),
            item!(DestinationKind, ::mboxturbo::DestinationKind),
            item!(EmlExporter, ::mboxturbo::EmlExporter),
            item!(ExportSummary, ::mboxturbo::ExportSummary),
            item!(FormulaEscaping, ::mboxturbo::FormulaEscaping),
            item!(IpcExporter, ::mboxturbo::IpcExporter),
            item!(JsonlExporter, ::mboxturbo::JsonlExporter),
            item!(MboxExporter, ::mboxturbo::MboxExporter),
            item!(
                DestinationSink<'static>,
                ::mboxturbo::DestinationSink<'static>
            ),
            item!(Overwrite, ::mboxturbo::Overwrite),
            item!(ParquetExporter, ::mboxturbo::ParquetExporter),
            item!(Staged, ::mboxturbo::Staged),
        ]
    }

    fn header_items() -> Vec<(&'static str, &'static str, &'static str)> {
        vec![
            item!(ArcPart, ::mboxturbo_headers::ArcPart),
            item!(ArcProblem, ::mboxturbo_headers::ArcProblem),
            item!(Cap, ::mboxturbo_headers::Cap),
            item!(InvalidIpRange, ::mboxturbo_headers::InvalidIpRange),
            item!(Issue, ::mboxturbo_headers::Issue),
            item!(IssueKind, ::mboxturbo_headers::IssueKind),
            item!(Parsed<()>, ::mboxturbo_headers::Parsed<()>),
            item!(RequiredTag, ::mboxturbo_headers::RequiredTag),
            item!(Token<'static>, ::mboxturbo_headers::Token<'static>),
            item!(TokenKind, ::mboxturbo_headers::TokenKind),
            item!(TrustSet, ::mboxturbo_headers::TrustSet),
        ]
    }

    fn constant_items() -> [(&'static str, usize, usize); 5] {
        [
            (
                "MAX_COMMENT_DEPTH",
                MAX_COMMENT_DEPTH,
                ::mboxturbo_headers::MAX_COMMENT_DEPTH,
            ),
            (
                "MAX_ENCODED_WORDS",
                MAX_ENCODED_WORDS,
                ::mboxturbo_headers::MAX_ENCODED_WORDS,
            ),
            ("MAX_ENTRIES", MAX_ENTRIES, ::mboxturbo_headers::MAX_ENTRIES),
            (
                "MAX_HEADER_BYTES",
                MAX_HEADER_BYTES,
                ::mboxturbo_headers::MAX_HEADER_BYTES,
            ),
            (
                "MAX_RECEIVED_HOPS",
                MAX_RECEIVED_HOPS,
                ::mboxturbo_headers::MAX_RECEIVED_HOPS,
            ),
        ]
    }

    #[test]
    fn each_group_path_names_the_same_item_as_the_crate_root() {
        let items = [
            narrowing_items(),
            message_items(),
            pipeline_items(),
            sink_items(),
            header_items(),
        ];
        for (label, group, root) in items.into_iter().flatten() {
            assert_eq!(
                group, root,
                "{label} names the same item at the group path and the crate root",
            );
        }
        let constants = constant_items();
        for (label, group, root) in constants {
            assert_eq!(
                group, root,
                "{label} has the same value at the group path and the crate root",
            );
        }
        assert_eq!(
            type_name_of_val(&tokenize),
            type_name_of_val(&::mboxturbo_headers::tokenize),
            "tokenize names the same function at the group path and the crate root",
        );
    }
}
