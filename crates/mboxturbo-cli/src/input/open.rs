use std::io;
use std::path::Path;

use mboxturbo::{CrashMessage, IndexPolicy, LockState, Mailbox, MailboxBuilder, MboxTurboError};

use crate::process::exit::Stage;
use crate::process::failure::Failure;
use crate::report::events::Report;
use crate::report::stdio;

pub(crate) fn open(path: &Path, index: Option<&Path>, report: Report) -> Result<Mailbox, Failure> {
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
    warn_when_unlocked(&mailbox, path, report)?;
    warn_when_no_crash_message(&mailbox, path, report)?;
    Ok(mailbox)
}

fn crash_message_line(path: &Path, state: CrashMessage, report: Report) -> Option<String> {
    if state != CrashMessage::Failed || report != Report::Text {
        return None;
    }
    Some(format!(
        "mboxturbo: warning: the SIGBUS handler could not be installed; if {} is truncated while \
         it is read, the process dies without a message\n",
        path.display()
    ))
}

fn warn_when_no_crash_message(
    mailbox: &Mailbox,
    path: &Path,
    report: Report,
) -> Result<(), Failure> {
    if let Some(line) = crash_message_line(path, mailbox.crash_message(), report) {
        stdio::write_err(line.as_bytes())?;
    }
    Ok(())
}

fn unlocked_line(path: &Path, state: LockState, report: Report) -> Option<String> {
    if state != LockState::Unsupported || report != Report::Text {
        return None;
    }
    Some(format!(
        "mboxturbo: warning: {} could not be locked on this filesystem; writers are not kept out\n",
        path.display()
    ))
}

fn warn_when_unlocked(mailbox: &Mailbox, path: &Path, report: Report) -> Result<(), Failure> {
    if let Some(line) = unlocked_line(path, mailbox.lock_state(), report) {
        stdio::write_err(line.as_bytes())?;
    }
    Ok(())
}

fn is_missing(error: &MboxTurboError, mailbox: &Path) -> bool {
    matches!(
        error,
        MboxTurboError::Io { path, source }
            if path == mailbox && source.kind() == io::ErrorKind::NotFound
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAILBOX: &str = "/mail/inbox.mbox";

    #[test]
    fn a_failed_handler_prints_one_line_naming_the_mailbox_in_text_mode() {
        let line = crash_message_line(Path::new(MAILBOX), CrashMessage::Failed, Report::Text)
            .expect("text mode warns about a failed handler");
        assert!(
            line.contains(MAILBOX),
            "the warning names the mailbox path, got {line:?}"
        );
        assert_eq!(
            line.matches('\n').count(),
            1,
            "exactly one newline-terminated line, got {line:?}"
        );
        assert!(line.ends_with('\n'), "the line is newline-terminated");
    }

    #[test]
    fn a_failed_handler_prints_nothing_under_json() {
        assert_eq!(
            crash_message_line(Path::new(MAILBOX), CrashMessage::Failed, Report::Events),
            None,
            "the event stream keeps stderr free of the text warning"
        );
    }

    #[test]
    fn an_installed_or_unsupported_handler_prints_nothing() {
        for state in [CrashMessage::Installed, CrashMessage::Unsupported] {
            assert_eq!(
                crash_message_line(Path::new(MAILBOX), state, Report::Text),
                None,
                "{state:?} leaves nothing to warn about"
            );
        }
    }

    #[test]
    fn an_unsupported_lock_prints_one_line_naming_the_mailbox_in_text_mode() {
        let line = unlocked_line(Path::new(MAILBOX), LockState::Unsupported, Report::Text)
            .expect("text mode warns about an unsupported lock");
        assert!(
            line.contains(MAILBOX),
            "the warning names the mailbox path, got {line:?}"
        );
        assert_eq!(
            line.matches('\n').count(),
            1,
            "exactly one newline-terminated line, got {line:?}"
        );
        assert!(line.ends_with('\n'), "the line is newline-terminated");
    }

    #[test]
    fn an_unsupported_lock_prints_nothing_under_json() {
        assert_eq!(
            unlocked_line(Path::new(MAILBOX), LockState::Unsupported, Report::Events),
            None,
            "the event stream keeps stderr free of the text warning"
        );
    }

    #[test]
    fn a_held_lock_prints_nothing() {
        assert_eq!(
            unlocked_line(Path::new(MAILBOX), LockState::Held, Report::Text),
            None,
            "a held lock keeps writers out, so there is nothing to warn about"
        );
    }
}
