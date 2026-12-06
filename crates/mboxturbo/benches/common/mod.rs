//! Fixture helpers shared by the index and export benches: environment knobs, the fixture
//! directory, and generation of the synthetic mailbox with a recorded length beside it.

#![expect(
    clippy::mod_module_files,
    clippy::redundant_pub_crate,
    reason = "`mod.rs` mirrors tests/common, and redundant_pub_crate contradicts rustc's \
              unreachable_pub, which is the lint this workspace keeps"
)]

mod fixture;
#[path = "../../tests/common/mod.rs"]
#[expect(
    clippy::missing_docs_in_private_items,
    reason = "the generator is shared with the integration tests, where the lint does not reach it"
)]
mod generator;

pub(crate) use self::fixture::{Outcome, bench_directory, ensure_fixture, env_number};
pub(crate) use self::generator::Spec;
