//! [`Parsed`] and its [`Issue`]s, the size caps, the tokenizer and [`TrustSet`].
//!
//! The parsers in this crate return and use these items. Nothing under
//! `shared/` depends on a parser module.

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
pub(super) use self::tokenize::{bound, slice_checked};
pub use self::trust::{InvalidIpRange, TrustSet};
