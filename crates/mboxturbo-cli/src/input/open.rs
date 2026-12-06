use std::io;
use std::path::Path;

use mboxturbo::{IndexPolicy, Mailbox, MailboxBuilder, MboxTurboError};

use crate::process::exit::Stage;
use crate::process::failure::Failure;

pub(crate) fn open(path: &Path, index: Option<&Path>) -> Result<Mailbox, Failure> {
    let policy = index.map_or(IndexPolicy::Sidecar, |index_path| {
        IndexPolicy::Path(index_path.to_path_buf())
    });
    let builder = MailboxBuilder::new().index(policy);
    #[expect(
        unsafe_code,
        reason = "the CLI never writes the mbox and relies on the documented no-write contract"
    )]
    // SAFETY: the mbox and its index are the user's files, which the CLI only reads; an external
    // writer truncating them during a run is the caller's contract violation, as documented on
    // `Mailbox`, and is outside what this process can prevent.
    let opened = unsafe { builder.open(path) };
    opened.map_err(|error| {
        let stage = if is_missing(&error, path) {
            Stage::OpeningMailbox
        } else {
            Stage::Other
        };
        Failure::Core {
            error: Box::new(error),
            stage,
        }
    })
}

fn is_missing(error: &MboxTurboError, mailbox: &Path) -> bool {
    matches!(
        error,
        MboxTurboError::Io { path, source }
            if path == mailbox && source.kind() == io::ErrorKind::NotFound
    )
}
