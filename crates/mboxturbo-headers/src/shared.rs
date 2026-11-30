//! Items shared between the header parsers so none of them has to import another.

mod caps;
mod issue;
mod required_tag;
mod tokenize;
mod trust;

pub use self::caps::{
    Cap, MAX_COMMENT_DEPTH, MAX_ENCODED_WORDS, MAX_ENTRIES, MAX_HEADER_BYTES, MAX_RECEIVED_HOPS,
};
pub use self::issue::{ArcPart, ArcProblem, Issue, IssueKind, Parsed};
pub use self::required_tag::RequiredTag;
pub use self::tokenize::{Token, TokenKind, tokenize};
#[expect(
    clippy::redundant_pub_crate,
    reason = "shared with sibling parsers; `pub` would trip unreachable_pub"
)]
pub(crate) use self::tokenize::{bound, slice_checked};
pub use self::trust::{InvalidIpRange, TrustSet};
