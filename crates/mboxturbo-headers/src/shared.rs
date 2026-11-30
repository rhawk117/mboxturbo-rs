//! Items shared between the header parsers so none of them has to import another.

mod required_tag;

pub use self::required_tag::RequiredTag;
