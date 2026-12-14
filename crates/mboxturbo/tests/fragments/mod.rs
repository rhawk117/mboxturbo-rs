//! Byte-fragment strategies shared by the integration tests.

#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]

mod hostile;

pub(crate) use self::hostile::hostile_fragments;
