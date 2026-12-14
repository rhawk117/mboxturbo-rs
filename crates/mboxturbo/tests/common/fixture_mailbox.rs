//! Opens a temporary mbox for the integration tests that build their fixtures in memory.

#![expect(
    clippy::redundant_pub_crate,
    reason = "contradicts rustc's unreachable_pub, which is the lint this workspace keeps"
)]
#![expect(
    clippy::expect_used,
    reason = "the helper only runs inside tests, where a setup failure should abort the test"
)]

use std::fs;
use std::path::Path;

use mboxturbo::{Mailbox, MboxTurboError};

/// The file name `mailbox_of` gives the fixture inside its temporary directory.
pub(crate) const FIXTURE_FILE: &str = "fixture.mbox";

#[expect(
    unsafe_code,
    reason = "each test owns its temporary mbox and never writes it while the mailbox lives"
)]
#[expect(
    clippy::result_large_err,
    reason = "the helper forwards the open error unchanged"
)]
pub(crate) fn open_mailbox(path: impl AsRef<Path>) -> Result<Mailbox, MboxTurboError> {
    // SAFETY: the test's temporary mbox is not written or truncated while the mailbox lives.
    unsafe { Mailbox::open(path) }
}

pub(crate) fn mailbox_of(mbox: impl AsRef<[u8]>) -> (tempfile::TempDir, Mailbox) {
    let directory = tempfile::tempdir().expect("temp directory is created");
    let path = directory.path().join(FIXTURE_FILE);
    fs::write(&path, mbox).expect("fixture mbox is written");
    let mailbox = open_mailbox(&path).expect("fixture mbox opens");
    (directory, mailbox)
}
