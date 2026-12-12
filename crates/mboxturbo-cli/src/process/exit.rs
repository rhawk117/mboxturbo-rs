use std::io;

use mboxturbo::MboxTurboError;

pub(crate) const OTHER: u8 = 1;
pub(crate) const USAGE: u8 = 64;
const CORRUPT: u8 = 65;
const NOT_FOUND: u8 = 66;
const TARGET_EXISTS: u8 = 73;
pub(crate) const IO: u8 = 74;
const LOCKED: u8 = 75;
const INTERRUPTED: u8 = 130;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stage {
    OpeningMailbox,
    Other,
}

#[expect(
    clippy::match_same_arms,
    reason = "the variants that mean `other` are named so a new variant is a conscious choice"
)]
pub(crate) fn error_code(stage: Stage, error: &MboxTurboError) -> u8 {
    match error {
        MboxTurboError::Arrow { .. }
        | MboxTurboError::Encode { .. }
        | MboxTurboError::Parquet { .. }
        | MboxTurboError::UnsupportedDestination { .. } => OTHER,
        MboxTurboError::Cancelled { .. } => INTERRUPTED,
        MboxTurboError::CorruptIndex { .. } | MboxTurboError::StaleIndex { .. } => CORRUPT,
        MboxTurboError::Io { source, .. } | MboxTurboError::Stream { source } => {
            io_code(stage, source)
        },
        MboxTurboError::InvalidPredicate { .. }
        | MboxTurboError::PositionOutOfRange { .. }
        | MboxTurboError::UnsupportedColumn { .. } => USAGE,
        MboxTurboError::TargetExists { .. } | MboxTurboError::TargetNotReplaceable { .. } => {
            TARGET_EXISTS
        },
        MboxTurboError::MailboxChanged { .. } => IO,
        MboxTurboError::MailboxLocked { .. } => LOCKED,
        // `MboxTurboError` is `#[non_exhaustive]`: a variant added later is "other" until named
        // above.
        _ => OTHER,
    }
}

fn io_code(stage: Stage, source: &io::Error) -> u8 {
    if stage == Stage::OpeningMailbox && source.kind() == io::ErrorKind::NotFound {
        NOT_FOUND
    } else {
        IO
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use mboxturbo::{Corruption, DestinationKind, Mailbox, MailboxChange, Predicate};

    use super::*;
    use crate::process::failure::Failure;

    fn code(error: &MboxTurboError) -> u8 {
        error_code(Stage::Other, error)
    }

    fn printed(error: MboxTurboError) -> String {
        Failure::other(Box::new(error)).to_string()
    }

    fn opening_code(error: &MboxTurboError) -> u8 {
        error_code(Stage::OpeningMailbox, error)
    }

    #[test]
    fn opening_a_missing_mailbox_exits_66() {
        #[expect(
            unsafe_code,
            reason = "the path does not exist, so no file is ever mapped"
        )]
        // SAFETY: the path does not exist, so nothing is mapped.
        let opened = unsafe { Mailbox::open("/nonexistent/mboxturbo-cli-test.mbox") };
        let error = opened.expect_err("the path does not exist");
        assert_eq!(
            opening_code(&error),
            66,
            "a NotFound open is a missing mailbox"
        );
    }

    #[test]
    fn not_found_after_the_mailbox_is_open_exits_74() {
        let error = MboxTurboError::Io {
            path: PathBuf::from("out/missing-dir/out.csv"),
            source: io::Error::from(io::ErrorKind::NotFound),
        };
        assert_eq!(
            code(&error),
            74,
            "a missing output path is not a missing mailbox"
        );
    }

    #[test]
    fn other_io_errors_exit_74() {
        let source = io::Error::from(io::ErrorKind::PermissionDenied);
        assert_eq!(
            code(&MboxTurboError::Io {
                path: PathBuf::from("mail.mbox"),
                source
            }),
            74,
            "non-NotFound I/O is 74"
        );
    }

    #[test]
    fn corrupt_and_stale_indexes_exit_65() {
        let path = PathBuf::from("a.mbxidx");
        let corrupt = MboxTurboError::CorruptIndex {
            path: path.clone(),
            corruption: Corruption::Checksum,
        };
        assert_eq!(code(&corrupt), 65, "a corrupt index is 65");
        assert_eq!(
            code(&MboxTurboError::StaleIndex { path }),
            65,
            "a stale index is 65"
        );
    }

    #[test]
    fn an_existing_target_exits_73() {
        let error = MboxTurboError::TargetExists {
            path: PathBuf::from("out.csv"),
        };
        assert_eq!(code(&error), 73, "target exists is 73");
    }

    #[test]
    fn an_unreplaceable_target_exits_73() {
        let error = MboxTurboError::TargetNotReplaceable {
            path: PathBuf::from("out"),
            reason: "a file where a directory goes",
        };
        assert_eq!(code(&error), 73, "an unreplaceable target is 73");
    }

    #[test]
    fn a_mailbox_that_changed_while_read_exits_74() {
        let error = MboxTurboError::MailboxChanged {
            path: PathBuf::from("mail.mbox"),
            change: MailboxChange::Modified,
        };
        assert_eq!(code(&error), 74, "a changed input is an I/O failure");
        assert!(
            printed(error).contains("mail.mbox"),
            "the error line names the mailbox"
        );
    }

    #[test]
    fn a_locked_mailbox_exits_75() {
        let error = MboxTurboError::MailboxLocked {
            path: PathBuf::from("mail.mbox"),
            source: io::Error::from(io::ErrorKind::WouldBlock),
        };
        assert_eq!(code(&error), 75, "a writer holding the input is retryable");
        assert!(
            printed(error).contains("mail.mbox"),
            "the error line names the mailbox"
        );
    }

    #[test]
    fn a_cancelled_export_exits_130() {
        let error = MboxTurboError::Cancelled {
            target: None,
            written: 3,
        };
        assert_eq!(code(&error), 130, "interrupted is 130");
    }

    #[test]
    fn a_position_past_the_end_exits_64() {
        let error = MboxTurboError::PositionOutOfRange {
            position: 9,
            len: 3,
        };
        assert_eq!(
            code(&error),
            64,
            "an out-of-range position is a usage error"
        );
    }

    #[test]
    fn an_invalid_predicate_exits_64() {
        let error = Predicate::from_json("{\"op\":\"and\",\"args\":[]}")
            .expect_err("an empty `and` is invalid");
        assert_eq!(code(&error), 64, "an invalid predicate is a usage error");
    }

    #[test]
    fn an_unusable_column_exits_64() {
        let error = MboxTurboError::UnsupportedColumn {
            column: "raw".into(),
            sink: "CSV",
            reason: "its type cannot be encoded by this sink",
        };
        assert_eq!(code(&error), 64, "an unusable column is a usage error");
    }

    #[test]
    fn an_unsupported_destination_exits_1() {
        let error = MboxTurboError::UnsupportedDestination {
            kind: DestinationKind::Stream,
            target: None,
        };
        assert_eq!(code(&error), 1, "an unsupported destination is exit 1");
    }
}
