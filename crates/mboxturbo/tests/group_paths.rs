//! Every public item is importable by its group path as well as from the crate root.

#![expect(
    unused_imports,
    reason = "the test passes when the imports resolve; none of them is used"
)]

use mboxturbo::filter::{
    DateBounds, Filter, Narrowed, Narrowing, Predicate, Selection, VerdictMethod,
};
use mboxturbo::message::{Address, Attachment, Message, Timestamp};
use mboxturbo::pipeline::{BatchReader, Compression, Pipeline};
use mboxturbo::sink::{
    CsvExporter, Destination, DestinationKind, EmlExporter, ExportSummary, FormulaEscaping,
    IpcExporter, JsonlExporter, MboxExporter, Output, Overwrite, ParquetExporter, Staged,
};
use mboxturbo_headers::shared::{
    ArcPart, ArcProblem, Cap, InvalidIpRange, Issue, IssueKind, MAX_COMMENT_DEPTH,
    MAX_ENCODED_WORDS, MAX_ENTRIES, MAX_HEADER_BYTES, MAX_RECEIVED_HOPS, Parsed, RequiredTag,
    Token, TokenKind, TrustSet, tokenize,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_paths_resolve() {
        assert_eq!(MAX_ENTRIES, ::mboxturbo_headers::MAX_ENTRIES);
    }
}
