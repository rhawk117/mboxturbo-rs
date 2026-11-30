//! Total parsers for email header values.
//!
//! Every parser in this crate takes the bytes of one header value and returns a [`Parsed`]:
//! the best value that could be recovered plus the [`Issue`]s found on the way. Malformed
//! input is never a panic and never an error; it is an issue with the byte offset where the
//! problem starts. Input that exceeds one of the caps, such as [`MAX_HEADER_BYTES`], is
//! truncated or skipped and reported as [`IssueKind::CapExceeded`].

mod authentication;
mod encoded_word;
mod ms_antispam;
mod received;
pub mod shared;

pub use authentication::{
    ArcHeader, ArcSet, AuthMethod, AuthProperty, AuthResult, AuthenticationResults,
    ChainValidation, DkimSignature, ReceivedSpf, ResInfo, SpfPair, SpfResult, Tag, TagList,
    TrustStatus, parse_arc_sets, parse_authentication_results, parse_dkim_signature,
    parse_received_spf, parse_tag_list,
};
pub use encoded_word::decode_encoded_words;
pub use ms_antispam::{MsAntispam, MsEntry, parse_ms_antispam};
pub use received::{
    Hop, Instant, ReceivedHops, Tls, civil_from_days, days_from_civil, parse_date,
    parse_received_hops, rfc3339, rfc3339_micros,
};
pub use shared::{
    ArcPart, ArcProblem, Cap, InvalidIpRange, Issue, IssueKind, MAX_COMMENT_DEPTH,
    MAX_ENCODED_WORDS, MAX_ENTRIES, MAX_HEADER_BYTES, MAX_RECEIVED_HOPS, Parsed, RequiredTag,
    Token, TokenKind, TrustSet, tokenize,
};
