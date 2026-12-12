//! A mailbox reports when its file stops matching the state it had at open.
#[cfg(test)]
mod stability {
    use std::fs::{self, File, OpenOptions};
    use std::io::Write as _;
    use std::path::PathBuf;
    use std::thread;
    use std::time::Duration;

    use mboxturbo::{Mailbox, MailboxChange, MboxTurboError};
    use tempfile::TempDir;

    const MESSAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\n";

    struct Fixture {
        _directory: TempDir,
        mailbox: Mailbox,
        path: PathBuf,
    }

    #[expect(
        unsafe_code,
        reason = "the tests change the file's metadata or contents on purpose and never read \
                  mailbox bytes afterwards"
    )]
    fn fixture() -> Fixture {
        let directory = TempDir::new().expect("temporary directory is created");
        let path = directory.path().join("box.mbox");
        fs::write(&path, MESSAGE).expect("fixture mbox is written");
        // SAFETY: no test reads mapped bytes after changing the file, and none shrinks it.
        let mailbox = unsafe { Mailbox::open(&path) }.expect("fixture mbox opens");
        // Coarse filesystem clocks would otherwise stamp the change in the same tick as the open.
        thread::sleep(Duration::from_millis(50));
        Fixture {
            _directory: directory,
            mailbox,
            path,
        }
    }

    fn open_for_write(fixture: &Fixture) -> File {
        OpenOptions::new()
            .write(true)
            .open(&fixture.path)
            .expect("fixture mbox opens for writing")
    }

    #[test]
    fn an_untouched_file_reports_no_change() {
        let fixture = fixture();
        let outcome = fixture.mailbox.verify_unchanged();
        assert!(
            matches!(outcome, Ok(())),
            "nothing touched the file: {outcome:?}"
        );
    }

    #[test]
    fn an_in_place_write_of_the_same_length_is_reported() {
        let fixture = fixture();
        open_for_write(&fixture)
            .write_all(b"Frum")
            .expect("same-length write succeeds");
        let outcome = fixture.mailbox.verify_unchanged();
        assert!(
            matches!(
                outcome,
                Err(MboxTurboError::MailboxChanged {
                    change: MailboxChange::Modified | MailboxChange::StatusChanged,
                    ..
                })
            ),
            "a rewrite in place moves the modification time"
        );
    }

    #[test]
    fn an_append_is_reported_as_a_length_change() {
        let fixture = fixture();
        let mut file = OpenOptions::new()
            .append(true)
            .open(&fixture.path)
            .expect("fixture mbox opens for appending");
        file.write_all(b"more\n")
            .expect("the appended bytes are written");
        let outcome = fixture.mailbox.verify_unchanged();
        assert!(
            matches!(
                outcome,
                Err(MboxTurboError::MailboxChanged {
                    change: MailboxChange::Length { before, after },
                    ..
                }) if after == before + 5
            ),
            "the length grew by the appended bytes"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_write_with_the_modification_time_restored_is_still_reported() {
        let fixture = fixture();
        let original = fs::metadata(&fixture.path)
            .and_then(|metadata| metadata.modified())
            .expect("fixture mbox has a modification time");
        let file = open_for_write(&fixture);
        (&file)
            .write_all(b"Frum")
            .expect("same-length write succeeds");
        file.set_modified(original)
            .expect("modification time is restored");
        let outcome = fixture.mailbox.verify_unchanged();
        assert!(
            matches!(
                outcome,
                Err(MboxTurboError::MailboxChanged {
                    change: MailboxChange::StatusChanged,
                    ..
                })
            ),
            "the change time still moved"
        );
    }

    #[cfg(unix)]
    #[test]
    fn another_file_renamed_over_the_path_is_reported_as_replaced() {
        let fixture = fixture();
        let other = fixture.path.with_extension("new");
        fs::write(&other, MESSAGE).expect("replacement is written");
        fs::rename(&other, &fixture.path).expect("replacement is renamed over the mailbox");
        let outcome = fixture.mailbox.verify_unchanged();
        assert!(
            matches!(
                outcome,
                Err(MboxTurboError::MailboxChanged {
                    change: MailboxChange::Replaced,
                    ..
                })
            ),
            "the path names a different inode"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_permission_change_is_reported() {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = fixture();
        let mode = fs::metadata(&fixture.path)
            .expect("metadata is read")
            .permissions()
            .mode();
        fs::set_permissions(&fixture.path, fs::Permissions::from_mode(mode ^ 0o100))
            .expect("permissions are changed");
        let outcome = fixture.mailbox.verify_unchanged();
        assert!(
            matches!(
                outcome,
                Err(MboxTurboError::MailboxChanged {
                    change: MailboxChange::Permissions,
                    ..
                })
            ),
            "the mode differs from the one at open"
        );
    }
}
