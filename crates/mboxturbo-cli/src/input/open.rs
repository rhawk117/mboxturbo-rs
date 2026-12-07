use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use mboxturbo::{IndexPolicy, LockState, Mailbox, MailboxBuilder, MboxTurboError};

use crate::process::exit::Stage;
use crate::process::failure::Failure;
use crate::report::events::Report;
use crate::report::stdio;

static WARN: AtomicBool = AtomicBool::new(false);

pub(crate) fn warn_in(report: Report) {
    WARN.store(report == Report::Text, Ordering::Relaxed);
}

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
    let mailbox = opened.map_err(|error| {
        let stage = if is_missing(&error, path) {
            Stage::OpeningMailbox
        } else {
            Stage::Other
        };
        Failure::Core {
            error: Box::new(error),
            stage,
        }
    })?;
    warn_when_unlocked(&mailbox, path)?;
    Ok(mailbox)
}

fn warn_when_unlocked(mailbox: &Mailbox, path: &Path) -> Result<(), Failure> {
    if mailbox.lock_state() != LockState::Unsupported || !WARN.load(Ordering::Relaxed) {
        return Ok(());
    }
    let line = format!(
        "mboxturbo: warning: {} could not be locked on this filesystem; writers are not kept out\n",
        path.display()
    );
    stdio::write_err(line.as_bytes())?;
    Ok(())
}

fn is_missing(error: &MboxTurboError, mailbox: &Path) -> bool {
    matches!(
        error,
        MboxTurboError::Io { path, source }
            if path == mailbox && source.kind() == io::ErrorKind::NotFound
    )
}
