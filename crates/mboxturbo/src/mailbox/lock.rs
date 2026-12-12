use std::fs::File;
#[cfg(unix)]
use std::io;
use std::path::Path;

use crate::error::MboxTurboError;

/// Whether an open mailbox holds the shared advisory locks that keep cooperating writers out.
///
/// On Linux, Android, illumos and Apple targets, opening a mailbox takes a shared
/// open-file-description lock (`F_OFD_SETLK`) and a shared `flock` lock on the mbox file and keeps
/// both until the mailbox is dropped, so a mail delivery agent that locks the file exclusively
/// with either call is refused while the mailbox is open. On any other Unix target, such as
/// FreeBSD, the open-file-description lock does not exist: opening takes only the shared `flock`
/// lock and the state is [`LockState::Unsupported`]. Advisory locks bind only writers that ask for
/// them; a writer that takes no lock is not stopped, which is why
/// [`Mailbox::verify_unchanged`](crate::Mailbox::verify_unchanged) exists.
///
/// On Windows, the mbox is opened with `FILE_SHARE_READ` only, so no other program can open it for
/// writing or deleting while the mailbox lives, and a file another program already holds open for
/// writing fails to open with
/// [`MboxTurboError::MailboxLocked`](crate::MboxTurboError::MailboxLocked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LockState {
    /// The locks (on Windows, the read-only share mode) are held for as long as the mailbox lives.
    Held,
    /// At least one of the two lock styles is unsupported, so a writer using that style is not
    /// kept out: either the filesystem refused it (`ENOLCK`, `EOPNOTSUPP`, `ENOTSUP` or `EINVAL`),
    /// or the target has no open-file-description lock (Unix other than Linux, Android, illumos
    /// and Apple). Always the state on targets that are neither Unix nor Windows.
    Unsupported,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Busy,
    Other,
    Unsupported,
}

#[cfg(unix)]
pub(crate) fn acquire(file: &File, path: &Path) -> Result<LockState, MboxTurboError> {
    let description = settled(path, shared_ofd_lock(file))?;
    let whole_file = settled(path, shared_flock(file))?;
    if description == LockState::Held && whole_file == LockState::Held {
        Ok(LockState::Held)
    } else {
        Ok(LockState::Unsupported)
    }
}

#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "keeps the signature of the unix build, where another holder refuses the open"
)]
pub(crate) const fn acquire(_file: &File, _path: &Path) -> Result<LockState, MboxTurboError> {
    // On Windows the share mode given at open is the lock, so an open file already holds it.
    if cfg!(windows) {
        Ok(LockState::Held)
    } else {
        Ok(LockState::Unsupported)
    }
}

#[cfg(any(unix, not(any(unix, windows))))]
pub(crate) fn open(path: &Path) -> Result<File, MboxTurboError> {
    File::open(path).map_err(|source| MboxTurboError::io(path, source))
}

/// Opens the mbox for reading while refusing every other handle write or delete access.
#[cfg(windows)]
pub(crate) fn open(path: &Path) -> Result<File, MboxTurboError> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt as _;

    // winnt.h FILE_SHARE_READ: other handles may read, none may write or delete.
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    // winerror.h ERROR_SHARING_VIOLATION and ERROR_LOCK_VIOLATION.
    const SHARING_VIOLATIONS: [i32; 2] = [32, 33];

    OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|source| {
            if source
                .raw_os_error()
                .is_some_and(|code| SHARING_VIOLATIONS.contains(&code))
            {
                MboxTurboError::MailboxLocked {
                    path: path.to_path_buf(),
                    source,
                }
            } else {
                MboxTurboError::io(path, source)
            }
        })
}

#[cfg(unix)]
fn classify(errno: i32) -> Refusal {
    if [libc::EAGAIN, libc::EWOULDBLOCK, libc::EACCES].contains(&errno) {
        Refusal::Busy
    } else if [libc::ENOLCK, libc::EOPNOTSUPP, libc::ENOTSUP, libc::EINVAL].contains(&errno) {
        Refusal::Unsupported
    } else {
        Refusal::Other
    }
}

#[cfg(unix)]
fn settled(path: &Path, attempt: io::Result<()>) -> Result<LockState, MboxTurboError> {
    let Err(source) = attempt else {
        return Ok(LockState::Held);
    };
    match source.raw_os_error().map(classify) {
        Some(Refusal::Unsupported) => Ok(LockState::Unsupported),
        Some(Refusal::Busy) => Err(MboxTurboError::MailboxLocked {
            path: path.to_path_buf(),
            source,
        }),
        Some(Refusal::Other) | None => Err(MboxTurboError::io(path, source)),
    }
}

#[cfg(unix)]
fn shared_flock(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    #[expect(
        unsafe_code,
        reason = "flock takes a raw descriptor, which must stay open for the call; the borrowed \
                  File keeps it open"
    )]
    // SAFETY: `file` is borrowed for the whole call, so its descriptor is open and valid.
    let status = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "illumos",
        target_vendor = "apple"
    ))
))]
fn shared_ofd_lock(_file: &File) -> io::Result<()> {
    // ENOTSUP is what makes `settled` report this half as Unsupported without failing the open.
    Err(io::Error::from_raw_os_error(libc::ENOTSUP))
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "illumos",
    target_vendor = "apple"
))]
fn shared_ofd_lock(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd as _;

    let request = libc::flock {
        l_type: libc::c_short::try_from(libc::F_RDLCK).map_err(io::Error::other)?,
        l_whence: libc::c_short::try_from(libc::SEEK_SET).map_err(io::Error::other)?,
        l_start: 0,
        l_len: 0,
        // Open-file-description locks require a zero pid; the kernel rejects anything else.
        l_pid: 0,
    };
    #[expect(
        unsafe_code,
        reason = "fcntl takes a raw descriptor and a pointer to a flock record, both of which \
                  must stay valid for the call; the borrowed File and the local record do"
    )]
    // SAFETY: `file` is borrowed for the whole call, so its descriptor is open, and `request` is
    // a fully initialised `flock` on this stack frame, which F_OFD_SETLK only reads.
    let status = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_OFD_SETLK, &raw const request) };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use std::io;
    use std::path::Path;

    use super::{LockState, Refusal, classify, settled};
    use crate::error::MboxTurboError;

    #[test]
    fn a_granted_lock_settles_as_held() {
        let state = settled(Path::new("box.mbox"), Ok(())).expect("a granted lock settles");
        assert_eq!(state, LockState::Held, "a granted lock is held");
    }

    #[test]
    fn errnos_of_another_holder_are_busy() {
        for errno in [libc::EAGAIN, libc::EWOULDBLOCK, libc::EACCES] {
            assert_eq!(
                classify(errno),
                Refusal::Busy,
                "errno {errno} means another description holds a conflicting lock"
            );
        }
    }

    #[test]
    fn errnos_of_an_unsupporting_filesystem_are_unsupported() {
        for errno in [libc::ENOLCK, libc::EOPNOTSUPP, libc::ENOTSUP, libc::EINVAL] {
            assert_eq!(
                classify(errno),
                Refusal::Unsupported,
                "errno {errno} means the filesystem cannot lock"
            );
        }
    }

    #[test]
    fn an_unsupported_lock_settles_as_unsupported_not_an_error() {
        let refused = io::Error::from_raw_os_error(libc::ENOLCK);
        let state = settled(Path::new("box.mbox"), Err(refused))
            .expect("an unsupported lock does not fail the open");
        assert_eq!(
            state,
            LockState::Unsupported,
            "the open reports the lock as unsupported"
        );
    }

    #[test]
    fn a_busy_lock_settles_as_mailbox_locked_naming_the_file() {
        let refused = io::Error::from_raw_os_error(libc::EAGAIN);
        let error = settled(Path::new("box.mbox"), Err(refused))
            .expect_err("a lock held by another description fails the open");
        assert!(
            matches!(&error, MboxTurboError::MailboxLocked { path, .. } if path == Path::new("box.mbox")),
            "the error names the locked mailbox: {error:?}"
        );
    }

    #[test]
    fn any_other_errno_is_an_io_error() {
        let refused = io::Error::from_raw_os_error(libc::EIO);
        let error = settled(Path::new("box.mbox"), Err(refused))
            .expect_err("an I/O failure fails the open");
        assert!(
            matches!(error, MboxTurboError::Io { .. }),
            "an errno that is neither busy nor unsupported stays an I/O error: {error:?}"
        );
    }
}
