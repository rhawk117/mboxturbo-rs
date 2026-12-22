use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::error::MboxTurboError;
use crate::index::BlockSize;
use crate::mailbox::{Mailbox, Mapped};

const SIDECAR_SUFFIX: &str = ".mbxidx";

/// Where [`MailboxBuilder::open`] keeps the message index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexPolicy {
    /// An index held in memory only. Nothing is read from or written to disk.
    Memory,
    /// The index file at this path, with the semantics of [`Mailbox::open_cached`]: a missing
    /// or stale file is rebuilt and written, while a damaged header or a failed write is an
    /// error for the caller.
    Path(PathBuf),
    /// The file `<mbox path>.mbxidx` beside the mbox, so `/a/mail.mbox` is indexed by
    /// `/a/mail.mbox.mbxidx`. It is reused while it matches the mbox and rebuilt when it is
    /// missing, stale or damaged.
    ///
    /// Anyone who can write the mbox's directory controls this path, so the file is trusted only
    /// when it is a regular file owned by the same user as the mbox (on Unix) and the path still
    /// names the file that was opened. A symlink, FIFO, directory, socket or foreign-owned file
    /// is never opened for mapping: it is treated as missing and replaced by a rebuilt index,
    /// without following the link. An opener who does not own the mbox gets no cache: the
    /// sidecar it would write is refused on every later open, so every open rebuilds. Windows
    /// applies the regular-file check only. When it cannot be written, for example in a
    /// read-only directory, the open still succeeds with an index held in memory only.
    #[default]
    Sidecar,
}

/// Whether a [`Mailbox`] checks the spans its index stores against the mapped bytes.
///
/// A saved index is accepted when the mbox's fingerprint (length, modification time and the
/// first and last 4 KiB) still matches, which a file rewritten in place can survive. With
/// [`BoundaryCheck::Verified`] every span handed out is checked to start at a message start and
/// end at one, and a mismatch at either end of a span rebuilds the index. The check has three
/// limits:
///
/// - A rewrite that leaves both ends of every stored span on message starts is not detected.
/// - An iterator created before a rebuild keeps the stored message count, so it can yield empty
///   trailing slices or stop before messages the rescan added.
/// - A span handed out before a concurrent rebuild is not checked again.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum BoundaryCheck {
    /// Serve the stored spans without reading any mailbox bytes to validate them.
    ///
    /// Safe only for a mailbox that is never rewritten in place while its index is kept, such
    /// as a static archive. Otherwise a rewritten mailbox yields stale slices and no error.
    Trusted,
    /// Check each span against the mapped bytes before handing it out. This is the default.
    #[default]
    Verified,
}

/// Where the index a [`Mailbox`] serves came from.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexSource {
    /// The index was read from, or just written to, this file.
    File(PathBuf),
    /// The index exists only in memory.
    Memory,
}

/// Whether opening a [`Mailbox`] loaded its index from a file or had to build one.
///
/// This records the state decided at open. A damaged block rebuilt later, on a lookup, does not
/// change it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IndexOrigin {
    /// The index was read from a file that matched the mbox.
    Loaded,
    /// The index was built by this open: the file was missing, stale or damaged, or the index
    /// is held in memory only.
    Rebuilt,
}

impl IndexOrigin {
    /// The name the origin has in events: `loaded` or `rebuilt`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Loaded => "loaded",
            Self::Rebuilt => "rebuilt",
        }
    }
}

/// Opens a [`Mailbox`] with a chosen index location and block size.
///
/// The default is the [`IndexPolicy::Sidecar`] policy with the default block size, which is what
/// [`Mailbox::open`] uses.
#[derive(Clone, Debug, Default)]
pub struct MailboxBuilder {
    block_size: BlockSize,
    check: BoundaryCheck,
    policy: IndexPolicy,
}

impl MailboxBuilder {
    /// Sets the block size of an index this open builds. An index loaded from a file keeps the
    /// block size it was written with.
    #[must_use]
    pub const fn block_size(mut self, size: BlockSize) -> Self {
        self.block_size = size;
        self
    }

    /// Chooses whether the opened mailbox checks the spans its index stores against the mapped
    /// bytes. The default is [`BoundaryCheck::Verified`]; [`BoundaryCheck::Trusted`] skips the
    /// check for a static archive and returns stale slices, with no error, if the mailbox is
    /// rewritten in place while its index is kept.
    #[must_use]
    pub const fn boundary_check(mut self, check: BoundaryCheck) -> Self {
        self.check = check;
        self
    }

    /// Chooses where the index is kept.
    #[must_use]
    pub fn index(mut self, policy: IndexPolicy) -> Self {
        self.policy = policy;
        self
    }

    /// A builder with the sidecar index policy and the default block size.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Maps the mbox at `path` and attaches its index according to the policy.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::Io`] when the mbox cannot be opened or mapped, and
    /// [`MboxTurboError::MailboxLocked`] at once, without waiting, when a writer holds an
    /// exclusive lock on it. With [`IndexPolicy::Path`], also when the index file cannot be read
    /// or the rebuilt index cannot be written, and [`MboxTurboError::CorruptIndex`] when its
    /// header is damaged. The sidecar and memory policies never fail on the index.
    ///
    /// # Safety
    ///
    /// The file at `path` must not be written to or truncated by this or any other process
    /// while the returned mailbox, or any message borrowed from it, is alive; the map reads the
    /// file in place, so a concurrent change is undefined behavior.
    ///
    /// The same holds for the index sidecar the open maps: the default `<path>.mbxidx` or the
    /// file under [`IndexPolicy::Path`]. What is detected and what ends the process with the
    /// SIGBUS handler's message is described under "File stability" in the
    /// [crate documentation](crate).
    #[expect(
        unsafe_code,
        reason = "the caller promises the files stay unchanged while the mailbox lives"
    )]
    pub unsafe fn open<P>(&self, path: P) -> Result<Mailbox, MboxTurboError>
    where
        P: AsRef<Path>,
    {
        let mbox = path.as_ref();
        // SAFETY: the caller of this function upholds the same no-write, no-truncate contract.
        let mapped = unsafe { Mapped::open(mbox) }?;
        let opened = match &self.policy {
            IndexPolicy::Memory => {
                let index = mapped.build(self.block_size);
                Ok(mapped.into_mailbox_from_rebuilt_index(index, IndexSource::Memory))
            },
            IndexPolicy::Path(index_path) => self.open_at(mapped, index_path),
            IndexPolicy::Sidecar => self.open_sidecar(mapped, mbox),
        };
        opened.map(|mailbox| mailbox.checking(self.check))
    }

    fn open_at(&self, mapped: Mapped, index_path: &Path) -> Result<Mailbox, MboxTurboError> {
        let source = IndexSource::File(index_path.to_path_buf());
        match mapped.load(index_path) {
            Ok(index) => Ok(mapped.into_mailbox_from_loaded_index(index, source)),
            Err(error) if error.calls_for_rebuild() => {
                let index = mapped.build(self.block_size);
                index.save(index_path)?;
                Ok(mapped.into_mailbox_from_rebuilt_index(index, source))
            },
            Err(error) => Err(error),
        }
    }

    fn open_sidecar(&self, mapped: Mapped, mbox: &Path) -> Result<Mailbox, MboxTurboError> {
        let sidecar_file = sidecar_path(mbox);
        let sidecar = sidecar_file.as_path();
        // Any load failure, a refusal included, intentionally falls back to a rebuild: the
        // sidecar is a cache, and a refused one is replaced below.
        if let Ok(index) = mapped.load_sidecar(sidecar, mbox) {
            let source = IndexSource::File(sidecar.to_path_buf());
            return Ok(mapped.into_mailbox_from_loaded_index(index, source));
        }
        let index = mapped.build(self.block_size);
        let source = match index.save(sidecar) {
            Ok(()) => IndexSource::File(sidecar.to_path_buf()),
            Err(MboxTurboError::Io { .. }) => IndexSource::Memory,
            Err(error) => return Err(error),
        };
        Ok(mapped.into_mailbox_from_rebuilt_index(index, source))
    }
}

pub(crate) fn sidecar_path(mbox: &Path) -> PathBuf {
    let mut name = OsString::from(mbox);
    name.push(SIDECAR_SUFFIX);
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use super::{BlockSize, IndexPolicy, IndexSource, MailboxBuilder, sidecar_path};
    use crate::test_open;

    const MBOX: &[u8] = b"From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\n\
From b@example.com Tue Jan  2 00:00:00 2024\nSubject: two\n\nbody\n\
From c@example.com Wed Jan  3 00:00:00 2024\nSubject: three\n\nbody\n";

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("temp directory is created");
        let path = directory.path().join("mail.mbox");
        fs::write(&path, MBOX).expect("fixture mbox is written");
        (directory, path)
    }

    fn entries(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(directory)
            .expect("directory is listed")
            .map(|entry| {
                entry
                    .expect("directory entry is read")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn the_sidecar_name_appends_to_the_whole_file_name() {
        assert_eq!(
            sidecar_path(Path::new("/a/mail.mbox")),
            PathBuf::from("/a/mail.mbox.mbxidx"),
            "the suffix is appended, not swapped for the extension"
        );
    }

    #[test]
    fn open_leaves_a_sidecar_that_the_next_open_serves() {
        let (_directory, path) = fixture();
        let sidecar = sidecar_path(&path);
        let first = test_open::open(&path).expect("first open succeeds");
        assert_eq!(
            first.index_source(),
            IndexSource::File(sidecar.clone()),
            "a writable directory gets its sidecar"
        );
        assert!(sidecar.is_file(), "the sidecar exists after the first open");
        let before = fs::read(&sidecar).expect("sidecar is read");
        let second = test_open::open(&path).expect("second open succeeds");
        assert_eq!(
            second.index_source(),
            IndexSource::File(sidecar.clone()),
            "the second open reports the sidecar"
        );
        assert_eq!(second.len(), 3, "the served index counts every message");
        assert_eq!(
            fs::read(&sidecar).expect("sidecar is read again"),
            before,
            "the second open did not change the sidecar"
        );
    }

    #[cfg(unix)]
    #[test]
    fn serving_the_sidecar_does_not_rewrite_it() {
        use std::os::unix::fs::MetadataExt as _;

        let (_directory, path) = fixture();
        let sidecar = sidecar_path(&path);
        let _first = test_open::open(&path).expect("first open succeeds");
        let inode = |file: &Path| fs::metadata(file).expect("sidecar has metadata").ino();
        let written = inode(&sidecar);
        let _second = test_open::open(&path).expect("second open succeeds");
        assert_eq!(
            inode(&sidecar),
            written,
            "a rewrite would rename a new file over the sidecar and change its inode"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_sidecar_is_replaced_by_a_regular_file_instead_of_followed() {
        use std::os::unix::fs::symlink;

        let (directory, path) = fixture();
        let sidecar = sidecar_path(&path);
        let _first = test_open::open(&path).expect("first open writes a valid sidecar");
        let target = directory.path().join("elsewhere.idx");
        fs::rename(&sidecar, &target).expect("the valid sidecar is moved aside");
        symlink(&target, &sidecar).expect("the sidecar becomes a symlink");
        let _second = test_open::open(&path).expect("a symlinked sidecar still opens");
        assert!(
            fs::symlink_metadata(&sidecar)
                .expect("sidecar has metadata")
                .is_file(),
            "a followed symlink would stay a symlink; the rebuild replaces it with a file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_sidecar_opens_promptly_with_an_index_built_from_the_mbox() {
        use std::process::Command;
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        let (_directory, path) = fixture();
        let sidecar = sidecar_path(&path);
        let status = Command::new("mkfifo")
            .arg(&sidecar)
            .status()
            .expect("the mkfifo command runs and reports its status");
        assert!(status.success(), "mkfifo creates the FIFO");
        let (sender, receiver) = mpsc::channel();
        let owned = path;
        let worker = thread::spawn(move || {
            let count = test_open::open(&owned)
                .expect("a FIFO sidecar still opens")
                .len();
            sender
                .send(count)
                .expect("the test still receives the count");
        });
        let count = receiver
            .recv_timeout(Duration::from_secs(30))
            .expect("the open returns within 30 seconds rather than blocking on the FIFO");
        worker.join().expect("the open thread finishes");
        assert_eq!(count, 3, "the index is built from the mbox");
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_directory_opens_in_memory_and_stays_untouched() {
        use std::os::unix::fs::PermissionsExt as _;

        struct Restore<'dir>(&'dir Path);
        impl Drop for Restore<'_> {
            fn drop(&mut self) {
                fs::set_permissions(self.0, fs::Permissions::from_mode(0o755))
                    .expect("directory permissions are restored");
            }
        }

        let (directory, path) = fixture();
        let _restore = Restore(directory.path());
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o555))
            .expect("directory is made read-only");
        let probe = directory.path().join("probe");
        if fs::write(&probe, b"").is_ok() {
            fs::remove_file(&probe).expect("probe file is removed");
            return;
        }
        let mailbox = test_open::open(&path).expect("a read-only directory still opens");
        assert_eq!(
            mailbox.index_source(),
            IndexSource::Memory,
            "an unwritable sidecar leaves an in-memory index"
        );
        assert_eq!(mailbox.len(), 3, "the in-memory index serves every message");
        assert_eq!(
            entries(directory.path()),
            vec!["mail.mbox".to_owned()],
            "no sidecar or temp file is left behind"
        );
    }

    #[test]
    fn the_memory_policy_never_writes() {
        let (directory, path) = fixture();
        let mailbox =
            test_open::open_with(&MailboxBuilder::new().index(IndexPolicy::Memory), &path)
                .expect("memory policy opens");
        assert_eq!(
            mailbox.index_source(),
            IndexSource::Memory,
            "the memory policy reports memory"
        );
        assert_eq!(mailbox.len(), 3, "the memory index counts every message");
        assert_eq!(
            entries(directory.path()),
            vec!["mail.mbox".to_owned()],
            "the directory holds only the mbox"
        );
    }

    #[test]
    fn the_path_policy_writes_the_given_path() {
        let (directory, path) = fixture();
        let index_path = directory.path().join("named.idx");
        let mailbox = test_open::open_with(
            &MailboxBuilder::new().index(IndexPolicy::Path(index_path.clone())),
            &path,
        )
        .expect("path policy opens");
        assert_eq!(
            mailbox.index_source(),
            IndexSource::File(index_path.clone()),
            "the named file is the source"
        );
        assert_eq!(
            entries(directory.path()),
            vec!["mail.mbox".to_owned(), "named.idx".to_owned()],
            "only the named index is written, with no sidecar"
        );
        let reopened = test_open::open_cached(&path, &index_path).expect("named index reopens");
        assert_eq!(reopened.len(), 3, "the written index serves every message");
    }

    #[test]
    fn a_block_size_of_1024_is_written_to_the_header() {
        let (directory, path) = fixture();
        let index_path = directory.path().join("blocks.idx");
        let size = BlockSize::new(1024).expect("1024 is a valid block size");
        let _mailbox = test_open::open_with(
            &MailboxBuilder::new()
                .index(IndexPolicy::Path(index_path.clone()))
                .block_size(size),
            &path,
        )
        .expect("builder opens with a block size");
        let bytes = fs::read(&index_path).expect("index file is read");
        assert_eq!(
            bytes.get(12),
            Some(&10),
            "the header's block shift is log2(1024)"
        );
    }

    #[cfg(unix)]
    #[test]
    #[expect(
        clippy::filetype_is_file,
        reason = "the symlink must have become a regular file, not a directory or another link"
    )]
    fn a_sidecar_symlink_is_replaced_and_its_target_left_alone() {
        use std::os::unix::fs::symlink;

        let (directory, path) = fixture();
        let target = directory.path().join("target.bin");
        fs::write(&target, b"not an index").expect("target is written");
        let sidecar = sidecar_path(&path);
        symlink(&target, &sidecar).expect("symlink is created");
        let mailbox = test_open::open(&path).expect("open replaces the link");
        assert_eq!(
            mailbox.index_source(),
            IndexSource::File(sidecar.clone()),
            "the rebuilt sidecar is the source"
        );
        assert!(
            fs::symlink_metadata(&sidecar)
                .expect("sidecar has metadata")
                .file_type()
                .is_file(),
            "the link became a regular file"
        );
        assert_eq!(
            fs::read(&target).expect("target is read"),
            b"not an index",
            "the link's target is unchanged"
        );
    }

    #[test]
    fn block_size_accepts_only_powers_of_two_from_2_to_65536() {
        for refused in [0, 1, 3, 1000, 0x2_0000] {
            assert_eq!(BlockSize::new(refused), None, "{refused} is refused");
        }
        for accepted in [2, 1024, 0x1_0000] {
            assert_eq!(
                BlockSize::new(accepted).map(BlockSize::entries),
                Some(accepted),
                "{accepted} round-trips through entries"
            );
        }
    }
}
