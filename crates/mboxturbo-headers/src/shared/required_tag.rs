//! The tags a `DKIM-Signature` must carry.

/// A tag a `DKIM-Signature` must carry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RequiredTag {
    /// `a`, the signing algorithm.
    Algorithm,
    /// `bh`, the body hash.
    BodyHash,
    /// `d`, the signing domain.
    Domain,
    /// `h`, the signed header names.
    Headers,
    /// `s`, the selector.
    Selector,
    /// `b`, the signature.
    Signature,
    /// `v`, the version.
    Version,
}

impl RequiredTag {
    /// The tag name as it appears in a signature, such as `bh`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Algorithm => "a",
            Self::BodyHash => "bh",
            Self::Domain => "d",
            Self::Headers => "h",
            Self::Selector => "s",
            Self::Signature => "b",
            Self::Version => "v",
        }
    }
}
