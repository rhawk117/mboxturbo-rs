//! An open mailbox holds shared OFD and `flock` locks on its mbox file, so a cooperating writer
//! that asks for an exclusive lock is refused until the mailbox is dropped. On Windows it opens
//! the file with a read-only share mode, so no other handle can write it meanwhile.

#[cfg(test)]
#[cfg(unix)]
mod locking {
    // The open-file-description lock exists only where libc defines F_OFD_SETLK; the library
    // gates it on the same targets.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "illumos",
        target_vendor = "apple"
    ))]
    mod ofd {
        use std::fs::File;
        use std::io;
        use std::os::fd::AsRawFd as _;

        use mboxturbo::{LockState, MboxTurboError};

        use super::{exclusive_flock, fixture, open, refused_as_busy, refused_open, writer};

        fn exclusive_ofd_lock(file: &File) -> io::Result<()> {
            let request = libc::flock {
                l_type: libc::c_short::try_from(libc::F_WRLCK).map_err(io::Error::other)?,
                l_whence: libc::c_short::try_from(libc::SEEK_SET).map_err(io::Error::other)?,
                l_start: 0,
                l_len: 0,
                l_pid: 0,
            };
            #[expect(
                unsafe_code,
                reason = "fcntl needs an open descriptor and a valid flock record for the call"
            )]
            // SAFETY: `file` is borrowed for the call, so its descriptor is open, and `request` is
            // a fully initialised record on this stack frame that F_OFD_SETLK only
            // reads.
            let status =
                unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &raw const request) };
            if status == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        #[test]
        fn a_mailbox_on_a_local_filesystem_holds_its_locks() {
            let fixture = fixture();
            let mailbox = open(&fixture.path);
            assert_eq!(
                mailbox.lock_state(),
                LockState::Held,
                "a temporary directory supports both lock styles"
            );
        }

        #[test]
        fn an_open_mailbox_refuses_an_exclusive_ofd_lock() {
            let fixture = fixture();
            let _mailbox = open(&fixture.path);
            let attempt = exclusive_ofd_lock(&writer(&fixture.path));
            assert!(
                refused_as_busy(&attempt),
                "the shared OFD lock refuses a writer's exclusive one: {attempt:?}"
            );
        }

        #[test]
        fn an_exclusive_ofd_lock_elsewhere_refuses_the_open() {
            let fixture = fixture();
            let holder = writer(&fixture.path);
            exclusive_ofd_lock(&holder).expect("the writer takes an exclusive OFD lock");
            let error = refused_open(&fixture.path);
            assert!(
                matches!(&error, MboxTurboError::MailboxLocked { path, .. } if *path == fixture.path),
                "the open fails at once naming the locked mbox: {error:?}"
            );
        }

        #[test]
        fn dropping_the_mailbox_releases_both_locks() {
            let fixture = fixture();
            drop(open(&fixture.path));
            // Separate descriptions: on macOS both lock kinds share one table, so the
            // probe's own OFD lock would refuse its flock.
            let ofd = exclusive_ofd_lock(&writer(&fixture.path));
            assert!(
                ofd.is_ok(),
                "the OFD lock is gone with the mailbox: {ofd:?}"
            );
            let whole_file = exclusive_flock(&writer(&fixture.path));
            assert!(
                whole_file.is_ok(),
                "the flock is gone with the mailbox: {whole_file:?}"
            );
        }

        #[test]
        fn closing_another_handle_in_the_same_process_keeps_both_locks() {
            let fixture = fixture();
            let _mailbox = open(&fixture.path);
            // A classic POSIX F_SETLK lock would be dropped by this close.
            drop(File::open(&fixture.path).expect("another handle on the mbox opens"));
            let probe = writer(&fixture.path);
            let ofd = exclusive_ofd_lock(&probe);
            assert!(
                refused_as_busy(&ofd),
                "the OFD lock survives another handle closing: {ofd:?}"
            );
            let whole_file = exclusive_flock(&probe);
            assert!(
                refused_as_busy(&whole_file),
                "the flock survives another handle closing: {whole_file:?}"
            );
        }
    }

    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd as _;
    use std::path::{Path, PathBuf};

    use mboxturbo::{Mailbox, MboxTurboError};
    use tempfile::TempDir;

    const MESSAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\n";

    struct Fixture {
        _directory: TempDir,
        path: PathBuf,
    }

    fn fixture() -> Fixture {
        let directory = TempDir::new().expect("temporary directory is created");
        let path = directory.path().join("box.mbox");
        fs::write(&path, MESSAGE).expect("fixture mbox is written");
        Fixture {
            _directory: directory,
            path,
        }
    }

    #[expect(
        unsafe_code,
        reason = "the tests never write the mbox while the mailbox lives; they only lock it"
    )]
    fn open(path: &Path) -> Mailbox {
        // SAFETY: no test writes or truncates the mbox while the returned mailbox lives.
        unsafe { Mailbox::open(path) }.expect("fixture mbox opens")
    }

    #[expect(
        unsafe_code,
        reason = "the open is expected to fail on the lock, before anything is mapped"
    )]
    fn refused_open(path: &Path) -> MboxTurboError {
        // SAFETY: no test writes or truncates the mbox, and a refused open maps nothing.
        unsafe { Mailbox::open(path) }.expect_err("a locked mbox does not open")
    }

    fn writer(path: &Path) -> File {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .expect("a second description of the mbox opens for writing")
    }

    fn exclusive_flock(file: &File) -> io::Result<()> {
        #[expect(unsafe_code, reason = "flock needs an open descriptor for the call")]
        // SAFETY: `file` is borrowed for the call, so its descriptor is open.
        let status = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn refused_as_busy(attempt: &io::Result<()>) -> bool {
        attempt
            .as_ref()
            .err()
            .and_then(io::Error::raw_os_error)
            .is_some_and(|errno| [libc::EAGAIN, libc::EACCES, libc::EWOULDBLOCK].contains(&errno))
    }

    #[test]
    fn an_open_mailbox_refuses_an_exclusive_flock() {
        let fixture = fixture();
        let _mailbox = open(&fixture.path);
        let attempt = exclusive_flock(&writer(&fixture.path));
        assert!(
            refused_as_busy(&attempt),
            "the shared flock refuses a writer's exclusive one: {attempt:?}"
        );
    }

    #[test]
    fn dropping_the_mailbox_releases_its_flock() {
        let fixture = fixture();
        drop(open(&fixture.path));
        let whole_file = exclusive_flock(&writer(&fixture.path));
        assert!(
            whole_file.is_ok(),
            "the flock is gone with the mailbox: {whole_file:?}"
        );
    }

    #[test]
    fn closing_another_handle_in_the_same_process_keeps_the_flock() {
        let fixture = fixture();
        let _mailbox = open(&fixture.path);
        drop(File::open(&fixture.path).expect("another handle on the mbox opens"));
        let whole_file = exclusive_flock(&writer(&fixture.path));
        assert!(
            refused_as_busy(&whole_file),
            "the flock survives another handle closing: {whole_file:?}"
        );
    }

    #[test]
    fn an_exclusive_flock_elsewhere_refuses_the_open() {
        let fixture = fixture();
        let holder = writer(&fixture.path);
        exclusive_flock(&holder).expect("the writer takes an exclusive flock");
        let error = refused_open(&fixture.path);
        assert!(
            matches!(&error, MboxTurboError::MailboxLocked { path, .. } if *path == fixture.path),
            "the open fails at once naming the locked mbox: {error:?}"
        );
    }
}

#[cfg(test)]
#[cfg(windows)]
mod windows_locking {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::{Path, PathBuf};

    use mboxturbo::{LockState, Mailbox, MboxTurboError};
    use tempfile::TempDir;

    const MESSAGE: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\n";
    // winerror.h ERROR_SHARING_VIOLATION.
    const ERROR_SHARING_VIOLATION: i32 = 32;

    struct Fixture {
        _directory: TempDir,
        path: PathBuf,
    }

    fn fixture() -> Fixture {
        let directory = TempDir::new().expect("temporary directory is created");
        let path = directory.path().join("box.mbox");
        fs::write(&path, MESSAGE).expect("fixture mbox is written");
        Fixture {
            _directory: directory,
            path,
        }
    }

    #[expect(
        unsafe_code,
        reason = "the tests never write the mbox while the mailbox lives; they only probe sharing"
    )]
    fn open(path: &Path) -> Mailbox {
        // SAFETY: no test writes or truncates the mbox while the returned mailbox lives.
        unsafe { Mailbox::open(path) }.expect("fixture mbox opens")
    }

    #[expect(
        unsafe_code,
        reason = "the open is expected to fail on sharing, before anything is mapped"
    )]
    fn refused_open(path: &Path) -> MboxTurboError {
        // SAFETY: no test writes or truncates the mbox, and a refused open maps nothing.
        unsafe { Mailbox::open(path) }.expect_err("a mbox held for writing does not open")
    }

    fn write_open(path: &Path) -> io::Result<File> {
        OpenOptions::new().write(true).open(path)
    }

    #[test]
    fn an_open_mailbox_holds_its_share_mode_lock() {
        let fixture = fixture();
        let mailbox = open(&fixture.path);
        assert_eq!(
            mailbox.lock_state(),
            LockState::Held,
            "Windows reports the read-only share mode as held"
        );
    }

    #[test]
    fn an_open_mailbox_refuses_a_writer_with_a_sharing_violation() {
        let fixture = fixture();
        let _mailbox = open(&fixture.path);
        let attempt = write_open(&fixture.path);
        assert!(
            matches!(
                &attempt,
                Err(error) if error.raw_os_error() == Some(ERROR_SHARING_VIOLATION)
            ),
            "the open mailbox keeps writers out: {attempt:?}"
        );
    }

    #[test]
    fn a_file_held_open_for_writing_refuses_the_open() {
        let fixture = fixture();
        let _holder = write_open(&fixture.path).expect("the writer opens the mbox");
        let error = refused_open(&fixture.path);
        assert!(
            matches!(&error, MboxTurboError::MailboxLocked { path, .. } if *path == fixture.path),
            "the open fails naming the locked mbox: {error:?}"
        );
    }

    #[test]
    fn dropping_the_mailbox_lets_a_writer_open() {
        let fixture = fixture();
        drop(open(&fixture.path));
        let attempt = write_open(&fixture.path);
        assert!(
            matches!(attempt, Ok(_)),
            "the share mode is gone with the mailbox: {attempt:?}"
        );
    }
}
