//! Test exporters shared by the export integration tests.

#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]

mod fail_after;

pub(crate) use self::fail_after::FailAfter;
