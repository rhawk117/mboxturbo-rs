use std::fs::{self, File, Metadata};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::error::{MailboxChange, MboxTurboError};

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    changed: (i64, i64),
    device: u64,
    inode: u64,
    mode: u32,
}

#[derive(Debug)]
pub(crate) struct Stability {
    #[cfg(unix)]
    identity: Identity,
    length: u64,
    modified: Option<SystemTime>,
    path: PathBuf,
}

#[cfg(unix)]
impl Identity {
    fn of(metadata: &Metadata) -> Self {
        use std::os::unix::fs::MetadataExt as _;

        Self {
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
        }
    }

    const fn same_file(&self, other: &Self) -> bool {
        self.device == other.device && self.inode == other.inode
    }
}

impl Stability {
    pub(crate) fn capture(metadata: &Metadata, path: &Path) -> Self {
        Self {
            #[cfg(unix)]
            identity: Identity::of(metadata),
            length: metadata.len(),
            modified: modification_time(metadata),
            path: path.to_path_buf(),
        }
    }

    fn changed(&self, change: MailboxChange) -> MboxTurboError {
        MboxTurboError::MailboxChanged {
            path: self.path.clone(),
            change,
        }
    }

    #[cfg(unix)]
    fn compare(&self, current: &Metadata) -> Option<MailboxChange> {
        let now = Identity::of(current);
        if now.mode != self.identity.mode {
            return Some(MailboxChange::Permissions);
        }
        if let Some(change) = self.length_and_time(current) {
            return Some(change);
        }
        (now.changed != self.identity.changed).then_some(MailboxChange::StatusChanged)
    }

    #[cfg(not(unix))]
    fn compare(&self, current: &Metadata) -> Option<MailboxChange> {
        self.length_and_time(current)
    }

    fn length_and_time(&self, current: &Metadata) -> Option<MailboxChange> {
        if current.len() != self.length {
            return Some(MailboxChange::Length {
                before: self.length,
                after: current.len(),
            });
        }
        (modification_time(current) != self.modified).then_some(MailboxChange::Modified)
    }

    pub(crate) fn verify(&self, file: &File) -> Result<(), MboxTurboError> {
        self.verify_path()?;
        let current = file
            .metadata()
            .map_err(|source| MboxTurboError::io(&self.path, source))?;
        self.compare(&current)
            .map_or(Ok(()), |change| Err(self.changed(change)))
    }

    #[cfg(unix)]
    fn verify_path(&self) -> Result<(), MboxTurboError> {
        match fs::metadata(&self.path) {
            Ok(on_disk) if Identity::of(&on_disk).same_file(&self.identity) => Ok(()),
            Ok(_) => Err(self.changed(MailboxChange::Replaced)),
            Err(source) if source.kind() == ErrorKind::NotFound => {
                Err(self.changed(MailboxChange::Replaced))
            },
            Err(source) => Err(MboxTurboError::io(&self.path, source)),
        }
    }

    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "keeps the signature of the unix build; Windows refuses writers through the \
                  share mode instead"
    )]
    const fn verify_path(&self) -> Result<(), MboxTurboError> {
        Ok(())
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "a platform or filesystem without mtime support yields None on both sides of the \
              comparison, so the length and, on Unix, the change time still guard the file"
)]
fn modification_time(metadata: &Metadata) -> Option<SystemTime> {
    metadata.modified().ok()
}
