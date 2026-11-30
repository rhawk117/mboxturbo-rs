//! Parsers for the headers that carry message authentication results.

mod arc;
mod auth_results;
mod dkim;
mod received_spf;

pub use self::arc::{ArcHeader, ArcSet, ChainValidation, parse_arc_sets};
pub use self::auth_results::{
    AuthMethod, AuthProperty, AuthResult, AuthenticationResults, ResInfo, TrustStatus,
    parse_authentication_results,
};
pub use self::dkim::{DkimSignature, Tag, TagList, parse_dkim_signature, parse_tag_list};
pub use self::received_spf::{ReceivedSpf, SpfPair, SpfResult, parse_received_spf};
