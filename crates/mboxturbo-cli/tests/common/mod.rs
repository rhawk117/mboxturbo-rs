//! The hand-written validator that checks events against `schema/events-v1.json`, shared by the
//! integration tests that read the event stream.

#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]

mod validator;

pub(crate) use self::validator::{schema, violations};
