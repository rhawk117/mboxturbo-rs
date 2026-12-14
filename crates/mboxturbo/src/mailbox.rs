mod builder;
mod date_bounds;
mod lock;
pub(crate) mod selection;
mod stability;

use std::ops::{Deref, Range};
use std::path::Path;
#[cfg(test)]
use std::time::SystemTime;

use rayon::prelude::*;

pub use self::builder::{BoundaryCheck, IndexOrigin, IndexPolicy, IndexSource, MailboxBuilder};
pub use self::date_bounds::DateBounds;
pub use self::lock::LockState;
pub use self::selection::Selection;
use self::stability::Stability;
use crate::error::MboxTurboError;
use crate::index::{BlockSize, Cursor, Fingerprint, MessageIndex, MessageIndexView};
use crate::mapped_file::{Advice, FileSpan, MappedFile};
use crate::message::MboxMessage;
#[cfg(unix)]
use crate::sigbus;

const SEPARATOR: &[u8; 5] = b"From ";

const SEPARATOR_AFTER_LINE: &[u8; 6] = b"\nFrom ";

/// Whether the one-line message printed when a mapped mailbox is truncated can be relied on.
///
/// Read through [`Mailbox::crash_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CrashMessage {
    /// Installing the handler failed, so such a fault kills the process without the line.
    Failed,
    /// The SIGBUS handler is installed: a fault on a truncated mapping prints one line naming the
    /// mailbox before the process dies.
    Installed,
    /// The target has no SIGBUS handler, so there is no message to rely on and nothing failed.
    Unsupported,
}

impl CrashMessage {
    fn of_process() -> Self {
        #[cfg(unix)]
        {
            if sigbus::installed() {
                Self::Installed
            } else {
                Self::Failed
            }
        }
        #[cfg(not(unix))]
        {
            Self::Unsupported
        }
    }
}

pub(crate) struct Row<'bytes> {
    bytes: &'bytes [u8],
    position: usize,
    span: Range<usize>,
}

impl<'bytes> Row<'bytes> {
    pub(crate) const fn bytes(&self) -> &'bytes [u8] {
        self.bytes
    }

    pub(crate) const fn into_span(self) -> Range<usize> {
        self.span
    }

    pub(crate) const fn new(position: usize, span: Range<usize>, bytes: &'bytes [u8]) -> Self {
        Self {
            bytes,
            position,
            span,
        }
    }

    pub(crate) const fn position(&self) -> usize {
        self.position
    }
}

#[derive(Debug)]
struct Walk<'index> {
    checked: Option<Range<usize>>,
    cursor: Cursor<'index>,
}

impl<'index> Walk<'index> {
    const fn new(cursor: Cursor<'index>) -> Self {
        Self {
            checked: None,
            cursor,
        }
    }
}

/// An mbox file mapped read-only, with the byte offset of every message.
///
/// The file must not be modified or truncated while the mailbox is alive. The same holds for an
/// index file passed to [`Mailbox::open_cached`], which this crate only ever replaces by renaming
/// a new file over it. Every [`MboxMessage`] taken from the mailbox borrows from it, so it cannot
/// outlive it.
#[derive(Debug)]
pub struct Mailbox {
    check: BoundaryCheck,
    contents: Mapped,
    index: MessageIndex,
    origin: IndexOrigin,
    source: IndexSource,
}

/// The result of [`Mailbox::date_range`]: the selected positions and the undated count.
///
/// Converts into [`Selection::Positions`](crate::Selection::Positions) with `Selection::from`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DateRange {
    /// Positions, ascending, of the messages inside the requested range.
    pub positions: Vec<usize>,
    /// Messages with no index date. They are excluded from `positions` whenever a bound was given.
    pub undated: usize,
}

impl From<DateRange> for Selection {
    fn from(range: DateRange) -> Self {
        Self::Positions(range.positions)
    }
}

#[derive(Debug)]
pub(crate) struct Mapped {
    contents: MappedFile,
    crash_message: CrashMessage,
    fingerprint: Fingerprint,
    lock: LockState,
    stability: Stability,
}

impl Deref for Mapped {
    type Target = MappedFile;

    fn deref(&self) -> &MappedFile {
        &self.contents
    }
}

impl Mapped {
    pub(crate) fn build(&self, block_size: BlockSize) -> MessageIndex {
        MessageIndex::build_in_blocks(self, block_size)
    }

    pub(crate) const fn fingerprint(&self) -> Fingerprint {
        self.fingerprint
    }

    pub(crate) fn load(&self, index_path: &Path) -> Result<MessageIndex, MboxTurboError> {
        MessageIndex::load(index_path, self.fingerprint)
    }

    pub(crate) fn load_sidecar(
        &self,
        sidecar: &Path,
        mbox: &Path,
    ) -> Result<MessageIndex, MboxTurboError> {
        MessageIndex::load_trusted(sidecar, mbox, self.fingerprint)
    }

    #[cfg(test)]
    pub(crate) fn new(mapped: MappedFile, modified: Option<SystemTime>) -> Self {
        let metadata = mapped
            .file()
            .metadata()
            .expect("the fixture file reports its metadata");
        let lock = lock::acquire(mapped.file(), Path::new(""))
            .expect("the fixture file takes the shared mailbox locks");
        Self {
            crash_message: CrashMessage::of_process(),
            fingerprint: Fingerprint::new(&mapped, modified),
            contents: mapped,
            lock,
            stability: Stability::capture(&metadata, Path::new("fixture.mbox"))
                .expect("the fixture path is non-empty, so it has an absolute form"),
        }
    }

    #[expect(
        unsafe_code,
        reason = "the caller promises the file stays unchanged while the mapping lives"
    )]
    pub(crate) unsafe fn open(path: &Path) -> Result<Self, MboxTurboError> {
        let file = lock::open(path)?;
        let lock = lock::acquire(&file, path)?;
        let metadata = file
            .metadata()
            .map_err(|source| MboxTurboError::io(path, source))?;
        #[expect(
            clippy::disallowed_methods,
            reason = "a missing modification time becomes mtime 0: the length and sample hash in \
                      the fingerprint still guard a cached index, and a platform or filesystem \
                      without mtime support must still open"
        )]
        let modified = metadata.modified().ok();
        let stability = Stability::capture(&metadata, path)?;
        // SAFETY: the caller of this function upholds the same no-write, no-truncate contract.
        let opened = unsafe { MappedFile::open_owned(file) };
        let mapped = opened.map_err(|source| MboxTurboError::io(path, source))?;
        Ok(Self {
            crash_message: CrashMessage::of_process(),
            fingerprint: Fingerprint::new(&mapped, modified),
            contents: mapped,
            lock,
            stability,
        })
    }

    pub(crate) fn verify_unchanged(&self) -> Result<(), MboxTurboError> {
        self.stability.verify(self.contents.file())
    }

    pub(crate) const fn with_loaded(self, index: MessageIndex, source: IndexSource) -> Mailbox {
        Mailbox {
            contents: self,
            index,
            source,
            origin: IndexOrigin::Loaded,
            check: BoundaryCheck::Verified,
        }
    }

    pub(crate) const fn with_rebuilt(self, index: MessageIndex, source: IndexSource) -> Mailbox {
        Mailbox {
            contents: self,
            index,
            source,
            origin: IndexOrigin::Rebuilt,
            check: BoundaryCheck::Verified,
        }
    }
}

impl Mailbox {
    #[inline]
    fn as_checked(&self, span: &Range<usize>) -> Option<Range<usize>> {
        (span.end <= self.contents.len()).then(|| span.clone())
    }

    fn bounded(&self, span: Option<Range<usize>>) -> (Range<usize>, &[u8]) {
        span.and_then(|inside| Some((inside.clone(), self.contents.get(inside)?)))
            .unwrap_or((0..0, &[]))
    }

    fn checked_span(&self, position: usize) -> Option<Range<usize>> {
        self.confirmed(position, self.message_index().span(position))
    }

    pub(crate) const fn checking(mut self, check: BoundaryCheck) -> Self {
        self.check = check;
        self
    }

    pub(crate) fn clamped(&self, positions: Range<usize>) -> Range<usize> {
        let end = positions.end.min(self.len());
        positions.start.min(end)..end
    }

    #[inline]
    fn confirmed(&self, position: usize, span: Option<Range<usize>>) -> Option<Range<usize>> {
        let inside = span?;
        self.trusted(inside, None)
            .or_else(|| self.rebuilt(position))
    }

    /// Whether the process-wide handler that turns a SIGBUS from a truncated mapping into one
    /// line naming the mailbox was installed, as of this mailbox's open. The handler is installed
    /// once, when the first mailbox maps its file, and stays for the life of the process.
    /// [`CrashMessage::Failed`] means the handler could not be installed, so a truncated file
    /// kills the process by SIGBUS without the line; the open still succeeded and reads are
    /// unaffected until the file is truncated. [`CrashMessage::Unsupported`] is the value on
    /// targets that have no such handler (every target but Unix), where it is never a failure.
    #[must_use]
    pub const fn crash_message(&self) -> CrashMessage {
        self.contents.crash_message
    }

    /// Unix seconds of the Date header of the message at `position`, as the index recorded it,
    /// or `None` when the message has no parsable Date or `position` is past the last message.
    #[must_use]
    pub fn date(&self, position: usize) -> Option<i64> {
        self.message_index().date(position)
    }

    /// The positions of the messages whose index date `d` satisfies `since <= d < until`, in
    /// ascending order, and the number of messages with no index date.
    ///
    /// The bounds are unix seconds, inclusive for `since` and exclusive for `until`; an open
    /// side has no limit. Both bounds with `since >= until` select nothing. A message without an
    /// index date (no Date header, or one that did not parse) matches no bound, so it is
    /// excluded whenever either bound is given; with neither, every position is returned.
    /// [`DateRange::undated`] counts those messages in every case. Only the index is read,
    /// never the message bytes.
    #[must_use]
    pub fn date_range(&self, bounds: DateBounds) -> DateRange {
        self.dates_among(0..self.len(), bounds)
    }

    pub(crate) fn dates_among(
        &self,
        candidates: impl IntoIterator<Item = usize>,
        bounds: DateBounds,
    ) -> DateRange {
        let mut range = DateRange {
            positions: Vec::new(),
            undated: 0,
        };
        for position in candidates {
            let kept = self.date(position).map_or_else(
                || {
                    range.undated = range.undated.saturating_add(1);
                    bounds.is_unbounded()
                },
                |date| bounds.admits(date),
            );
            if kept {
                range.positions.push(position);
            }
        }
        range
    }

    /// Whether opening this mailbox loaded its index from a file or rebuilt it. A block rebuilt
    /// later by a lookup does not change the answer.
    #[must_use]
    pub const fn index_origin(&self) -> IndexOrigin {
        self.origin
    }

    /// Where the index being served came from: the file it was read from or written to, or
    /// memory. A file is reported only while it matches what is served: after a lookup rebuilt
    /// the index and rewriting the file failed, the file no longer matches what is served
    /// and this reports [`IndexSource::Memory`].
    #[must_use]
    pub fn index_source(&self) -> IndexSource {
        match &self.source {
            IndexSource::File(path) if !matches!(self.index.rewrite_outcome(), Some(Err(_))) => {
                IndexSource::File(path.clone())
            },
            IndexSource::File(_) | IndexSource::Memory => IndexSource::Memory,
        }
    }

    /// Whether the mailbox holds no messages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.message_index().is_empty()
    }

    #[inline]
    fn is_start(&self, offset: usize) -> bool {
        offset.checked_sub(1).map_or_else(
            || self.contents.starts_with(SEPARATOR),
            |before| {
                self.contents
                    .get(before..)
                    .is_some_and(|line| line.starts_with(SEPARATOR_AFTER_LINE))
            },
        )
    }

    /// Raw bytes of every message, in file order.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &[u8]> + DoubleEndedIterator {
        let mut walk = Walk::new(self.message_index().cursor());
        (0..self.len()).map(move |position| self.walk_row(&mut walk, position).1)
    }

    /// The number of messages in the mailbox: the count the index recorded, or the rebuild's count
    /// once a rebuild ran.
    #[must_use]
    pub fn len(&self) -> usize {
        self.message_index().len()
    }

    /// Whether this mailbox holds shared advisory locks on its mbox file, taken at open and
    /// released when the mailbox is dropped. [`LockState::Unsupported`] means the filesystem
    /// refused a lock style as unsupported, the target is a Unix other than Linux, Android,
    /// illumos and Apple (which has no open-file-description lock), or the target is neither Unix
    /// nor Windows, so a cooperating writer using that style is not kept out; the open still
    /// succeeded. On Windows the state is always [`LockState::Held`], because the open itself
    /// refuses other writers.
    #[must_use]
    pub const fn lock_state(&self) -> LockState {
        self.contents.lock
    }

    /// The message at `position`, parsed lazily on first field access.
    #[must_use]
    pub fn message(&self, position: usize) -> Option<MboxMessage<'_>> {
        self.span_at(position)
            .map(|span| MboxMessage::new(position, span))
    }

    /// The index this mailbox serves lookups from, rebuilt in place when a block fails its checks.
    #[must_use]
    pub const fn message_index(&self) -> MessageIndexView<'_> {
        MessageIndexView::new(&self.index, &self.contents)
    }

    /// Every message in file order, each with its position, parsed lazily as
    /// [`Mailbox::message`] does.
    ///
    /// A walk decodes each index block once, where a [`Mailbox::message`] call per position
    /// looks the position up each time. A block that fails its checks is rebuilt during the walk
    /// and no message is lost. A position for which [`Mailbox::message`] answers `None` is
    /// skipped, so the iterator is not an `ExactSizeIterator`; use [`Mailbox::len`] for the
    /// number of positions.
    pub fn messages(&self) -> impl DoubleEndedIterator<Item = MboxMessage<'_>> {
        let mut walk = Walk::new(self.message_index().cursor());
        (0..self.len()).filter_map(move |position| {
            let span = self.walked_span(&mut walk, position)?;
            Some(MboxMessage::new(position, self.contents.span(span)?))
        })
    }

    #[inline]
    fn on_boundaries(&self, span: &Range<usize>, checked: Option<&Range<usize>>) -> bool {
        let length = self.contents.len();
        if span.end > length {
            return true;
        }
        let known = |offset: usize| {
            checked.is_some_and(|boundary| offset == boundary.start || offset == boundary.end)
        };
        (known(span.start) || self.is_start(span.start))
            && (span.end == length || known(span.end) || self.is_start(span.end))
    }

    /// Maps the mbox at `path` and serves its index from the sidecar file `<path>.mbxidx`
    /// beside it, so a later open of the same mbox skips the scan. A missing, stale or damaged
    /// sidecar is rebuilt on all rayon threads and written back. When it cannot be written, for
    /// example in a read-only directory, the open still succeeds with an index held in memory
    /// and leaves nothing behind; [`Mailbox::index_source`] tells which happened.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::Io`] when the mbox cannot be opened or mapped, and
    /// [`MboxTurboError::MailboxLocked`] at once, without waiting, when a writer holds an
    /// exclusive lock on it.
    ///
    /// # Safety
    ///
    /// The file at `path` must not be written to or truncated by this or any other process
    /// while the returned mailbox, or any message borrowed from it, is alive; the map reads the
    /// file in place, so a concurrent change is undefined behavior.
    ///
    /// The same holds for the index sidecar `<path>.mbxidx`, which the mailbox maps too and which
    /// this crate only ever replaces by renaming a new file over it. What is detected and what
    /// ends the process with the SIGBUS handler's message is described under "File stability" in
    /// the [crate documentation](crate).
    #[expect(
        unsafe_code,
        reason = "the caller promises the file stays unchanged while the mailbox lives"
    )]
    pub unsafe fn open<P>(path: P) -> Result<Self, MboxTurboError>
    where
        P: AsRef<Path>,
    {
        // SAFETY: the caller of this function upholds the same no-write, no-truncate contract.
        unsafe { MailboxBuilder::new().open(path) }
    }

    /// Maps the mbox at `path`, reusing the index saved at `index_path` when it still matches
    /// the mailbox. When it is missing or stale, a new index is built and saved there.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::Io`] when either file cannot be read or the new index cannot be written,
    /// [`MboxTurboError::MailboxLocked`] at once when a writer holds an exclusive lock on the mbox,
    /// and [`MboxTurboError::CorruptIndex`] when the header of `index_path` is damaged; that file
    /// is left in place for inspection rather than overwritten. Only the header is checked here:
    /// a damaged block is found by the first lookup that reaches it, which rescans the mailbox
    /// and rewrites `index_path` with the repaired index when its directory is writable.
    ///
    /// # Safety
    ///
    /// The file at `path` must not be written to or truncated by this or any other process
    /// while the returned mailbox, or any message borrowed from it, is alive; the map reads the
    /// file in place, so a concurrent change is undefined behavior.
    ///
    /// The same holds for the index file at `index_path`, which the mailbox maps too. What is
    /// detected and what ends the process with the SIGBUS handler's message is described under
    /// "File stability" in the [crate documentation](crate).
    #[expect(
        unsafe_code,
        reason = "the caller promises the files stay unchanged while the mailbox lives"
    )]
    pub unsafe fn open_cached<P, Q>(path: P, index_path: Q) -> Result<Self, MboxTurboError>
    where
        P: AsRef<Path>,
        Q: AsRef<Path>,
    {
        let builder =
            MailboxBuilder::new().index(IndexPolicy::Path(index_path.as_ref().to_path_buf()));
        // SAFETY: the caller of this function upholds the same no-write, no-truncate contract.
        unsafe { builder.open(path) }
    }

    /// Raw bytes of every message, split across rayon threads.
    #[must_use]
    pub fn par_iter(&self) -> impl IndexedParallelIterator<Item = &[u8]> {
        (0..self.len()).into_par_iter().map_init(
            || Walk::new(self.message_index().cursor()),
            |walk, position| self.walk_row(walk, position).1,
        )
    }

    /// Asks the kernel to start reading the messages at `positions` in the background.
    pub fn prefetch(&self, positions: Range<usize>) {
        if let Some(range) = self.message_index().span_of(positions) {
            #[expect(
                clippy::disallowed_methods,
                reason = "read-ahead is a hint, so a refused request only costs speed and the \
                          later reads of the mapping are unaffected"
            )]
            self.contents
                .advise(Advice::WillNeed, range)
                .unwrap_or_default();
        }
    }

    /// Raw bytes of the message at `position`, including its `From ` separator line.
    #[must_use]
    pub fn raw(&self, position: usize) -> Option<&[u8]> {
        self.span_at(position).map(|span| span.bytes())
    }

    // The checks bracket every read of mapped bytes, so a read that overlapped a change to the
    // file never reaches the caller.
    pub(crate) fn read_unchanged<T>(
        &self,
        read: impl FnOnce(&Self) -> T,
    ) -> Result<T, MboxTurboError> {
        self.contents.verify_unchanged()?;
        let value = read(self);
        self.contents.verify_unchanged()?;
        Ok(value)
    }

    fn rebuilt(&self, position: usize) -> Option<Range<usize>> {
        let index = self.message_index();
        index.force_rebuild();
        index.span(position)
    }

    pub(crate) fn rows(&self, positions: Range<usize>) -> impl Iterator<Item = Row<'_>> {
        let mut walk = Walk::new(self.message_index().cursor());
        self.clamped(positions).map(move |position| {
            let (span, raw) = self.walk_row(&mut walk, position);
            Row::new(position, span, raw)
        })
    }

    #[inline]
    pub(crate) fn span_at(&self, position: usize) -> Option<FileSpan<'_>> {
        self.contents.span(self.checked_span(position)?)
    }

    #[inline]
    fn trusted(&self, span: Range<usize>, checked: Option<&Range<usize>>) -> Option<Range<usize>> {
        (self.check == BoundaryCheck::Trusted || self.on_boundaries(&span, checked)).then_some(span)
    }

    /// Compares the mailbox file with the state it had when this mailbox was opened.
    ///
    /// Reads the metadata of the held file descriptor and of the mailbox path, never the mapped
    /// bytes. On Unix a change is reported for a different length, modification time, change
    /// time or permissions, and when the path no longer names the opened file. Elsewhere only
    /// the length and modification time are compared.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::MailboxChanged`] naming the file and what differed, and
    /// [`MboxTurboError::Io`] when the metadata cannot be read.
    pub fn verify_unchanged(&self) -> Result<(), MboxTurboError> {
        self.contents.verify_unchanged()
    }

    #[inline]
    fn walk_row(&self, walk: &mut Walk<'_>, position: usize) -> (Range<usize>, &[u8]) {
        let span = self.walked_span(walk, position);
        self.bounded(span)
    }

    #[inline]
    fn walked_span(&self, walk: &mut Walk<'_>, position: usize) -> Option<Range<usize>> {
        let span = walk.cursor.span(position).and_then(|inside| {
            self.trusted(inside, walk.checked.as_ref())
                .or_else(|| self.rebuilt(position))
        });
        walk.checked = span.as_ref().and_then(|inside| self.as_checked(inside));
        span
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::fs;
    use std::io::Write as _;
    use std::path::Path;

    use tempfile::{NamedTempFile, TempDir};
    use xxhash_rust::xxh3::xxh3_64;

    use super::{Mailbox, Row};
    use crate::index::BlockSize;
    use crate::test_open;

    const MBOX: &[u8] = b"From a@x Mon Jan  1 00:00:00 2024\nSubject: one\n\nfirst\n\
From b@x Mon Jan  1 00:00:01 2024\nSubject: two\n\nsecond\n\
From c@x Mon Jan  1 00:00:02 2024\nSubject: three\n\nthird\n";

    fn three_message_mailbox() -> (NamedTempFile, Mailbox) {
        let mut file = NamedTempFile::new().expect("temp file is created");
        file.write_all(MBOX).expect("fixture mbox is written");
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        (file, mailbox)
    }

    #[test]
    fn rows_in_range_yield_one_row_per_position_with_its_span_and_bytes() {
        let (_file, mailbox) = three_message_mailbox();
        let rows: Vec<_> = mailbox.rows(0..3).collect();
        let positions: Vec<usize> = rows.iter().map(Row::position).collect();
        assert_eq!(positions, [0, 1, 2], "one row per position, in order");
        let spans: Vec<_> = rows.iter().map(|row| row.span.clone()).collect();
        let indexed: Vec<_> = (0..3)
            .filter_map(|position| mailbox.message_index().span(position))
            .collect();
        assert_eq!(
            spans, indexed,
            "each row span is the index span for its position"
        );
        let row_bytes: Vec<&[u8]> = rows.iter().map(Row::bytes).collect();
        let file_bytes: Vec<&[u8]> = spans.iter().map(|span| &MBOX[span.clone()]).collect();
        assert_eq!(
            row_bytes, file_bytes,
            "each row holds the file bytes under its span"
        );
        assert_eq!(
            (spans[0].start, spans[2].end),
            (0, MBOX.len()),
            "the rows cover the file from its first byte to its last",
        );
    }

    #[test]
    fn positions_past_the_end_are_clamped_to_the_messages_that_exist() {
        let (_file, mailbox) = three_message_mailbox();
        assert_eq!(mailbox.clamped(1..99), 1..3, "end is cut to the length");
    }

    #[test]
    fn a_range_starting_past_the_end_becomes_empty_at_the_end() {
        let (_file, mailbox) = three_message_mailbox();
        assert_eq!(mailbox.clamped(9..12), 3..3, "start must not exceed end");
    }

    #[test]
    fn positions_inside_the_mailbox_are_unchanged() {
        let (_file, mailbox) = three_message_mailbox();
        assert_eq!(mailbox.clamped(1..2), 1..2, "in-range input is kept");
    }

    #[test]
    fn rows_past_the_end_are_clamped_to_the_messages_that_exist() {
        let (_file, mailbox) = three_message_mailbox();
        let positions: Vec<usize> = mailbox.rows(1..10).map(|row| row.position()).collect();
        assert_eq!(positions, [1, 2], "only positions 1 and 2 exist in 1..10");
    }

    #[test]
    fn rows_starting_past_the_end_yield_nothing() {
        let (_file, mailbox) = three_message_mailbox();
        assert_eq!(
            mailbox.rows(5..9).count(),
            0,
            "a range wholly beyond the last message has no rows",
        );
    }

    #[test]
    fn a_position_a_forged_index_claims_yields_an_empty_message() {
        let dir = TempDir::new().expect("a temporary directory is created");
        let mbox = dir.path().join("mbox");
        let cache = dir.path().join("mbox.idx");
        fs::write(&mbox, MBOX).expect("fixture mbox is written");
        drop(test_open::open_cached(&mbox, &cache).expect("the first open builds the cache"));
        let mut bytes = fs::read(&cache).expect("the saved index reads back");
        let count: [u8; 8] = bytes[48..56]
            .try_into()
            .expect("the count field is eight bytes");
        bytes[48..56].copy_from_slice(&(u64::from_le_bytes(count) + 1).to_le_bytes());
        let checksum = xxh3_64(&bytes[..64]);
        bytes[64..72].copy_from_slice(&checksum.to_le_bytes());
        fs::write(&cache, bytes).expect("the forged index is written");
        let mailbox = test_open::open_cached(&mbox, &cache).expect("the forged header is accepted");
        let raws: Vec<&[u8]> = mailbox.iter().collect();
        assert_eq!(
            raws.len(),
            4,
            "iteration covers the claimed count without a panic"
        );
        assert!(
            raws[3].is_empty(),
            "the phantom position yields an empty message"
        );
        assert_eq!(mailbox.len(), 3, "the rebuilt index reports the true count");
    }

    fn long_mbox() -> String {
        let mut contents = String::new();
        for number in 0_u32..120 {
            let body = "x".repeat(150);
            writeln!(
                contents,
                "From a@x Mon Jan  1 00:00:00 2024\nSubject: {number:04}\n\n{body}"
            )
            .expect("writing to a string cannot fail");
        }
        contents
    }

    fn move_message_sixty(mbox: &Path, original: String) {
        let modified = fs::metadata(mbox)
            .and_then(|metadata| metadata.modified())
            .expect("the modification time is readable");
        let marker = original
            .match_indices("From a@x")
            .nth(60)
            .map(|(offset, _)| offset)
            .expect("the fixture holds more than sixty messages");
        let mut rewritten = original.into_bytes();
        rewritten[marker..][..4].copy_from_slice(b"Xrom");
        rewritten[marker.saturating_sub(50)..][..6].copy_from_slice(b"\nFrom ");
        fs::write(mbox, &rewritten).expect("the mailbox is rewritten in place");
        fs::OpenOptions::new()
            .write(true)
            .open(mbox)
            .and_then(|file| file.set_modified(modified))
            .expect("the modification time is restored");
    }

    #[test]
    fn a_stale_span_checked_after_a_rebuild_comes_back_as_the_rebuilt_span() {
        let dir = TempDir::new().expect("a temporary directory is created");
        let mbox = dir.path().join("mbox");
        let cache = dir.path().join("mbox.idx");
        let original = long_mbox();
        fs::write(&mbox, &original).expect("fixture mbox is written");
        drop(test_open::open_cached(&mbox, &cache).expect("the first open builds the cache"));
        move_message_sixty(&mbox, original);
        let mailbox = test_open::open_cached(&mbox, &cache).expect("the stale index loads");
        let stale = mailbox
            .message_index()
            .span(60)
            .expect("the stale index holds position 60");
        assert!(
            !mailbox.on_boundaries(&stale, None),
            "the stored span of position 60 fails the check",
        );
        mailbox.message_index().force_rebuild();
        let rebuilt = mailbox.message_index().span(60);
        assert_ne!(rebuilt, Some(stale.clone()), "the rescan moved position 60");
        assert_eq!(
            mailbox.confirmed(60, Some(stale)),
            rebuilt,
            "the stale span is answered by the rebuilt index after a rebuild",
        );
    }

    #[test]
    fn the_indexed_date_equals_the_parsed_date_and_is_none_when_missing() {
        const DATED: &[u8] =
            b"From a@x Mon Jan  1 00:00:00 2024\nDate: Mon, 1 Jan 2024 10:00:00 +0100\n\
Subject: one\n\nfirst\n\
From b@x Mon Jan  1 00:00:01 2024\nDate: Mon, 1 Jan 2024 10:00:00 -0500\n\
Subject: two\n\nsecond\n\
From c@x Mon Jan  1 00:00:02 2024\nSubject: three\n\nthird\n";
        let mut file = NamedTempFile::new().expect("temp file is created");
        file.write_all(DATED).expect("fixture mbox is written");
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        for position in 0..mailbox.len() {
            let parsed = mailbox
                .message(position)
                .and_then(|message| message.date())
                .map(|date| date.unix_seconds);
            assert_eq!(
                mailbox.date(position),
                parsed,
                "the indexed date is the parsed Date at position {position}"
            );
        }
        assert_eq!(
            mailbox.date(2),
            None,
            "a message without a Date header has no indexed date"
        );
        assert_eq!(
            mailbox.date(mailbox.len()),
            None,
            "a position past the last message has no indexed date"
        );
    }

    #[test]
    fn one_iter_pass_decodes_each_block_once() {
        let messages = 600_usize;
        let mut file = NamedTempFile::new().expect("temp file is created");
        for number in 0..messages {
            write!(
                file,
                "From a@x Mon Jan  1 00:00:00 2024\nSubject: {number}\n\nbody\n"
            )
            .expect("fixture message is written");
        }
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        assert_eq!(mailbox.iter().count(), messages, "one item per message");
        assert_eq!(
            mailbox.message_index().decoded_blocks(),
            messages.div_ceil(BlockSize::default().entries()),
            "a cursor pass decodes each block's starts once, not once per message"
        );
    }

    #[test]
    fn one_messages_pass_decodes_each_block_once() {
        let messages = 600_usize;
        let mut file = NamedTempFile::new().expect("temp file is created");
        for number in 0..messages {
            write!(
                file,
                "From a@x Mon Jan  1 00:00:00 2024\nSubject: {number}\n\nbody\n"
            )
            .expect("fixture message is written");
        }
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        assert_eq!(mailbox.messages().count(), messages, "one item per message");
        assert_eq!(
            mailbox.message_index().decoded_blocks(),
            messages.div_ceil(BlockSize::default().entries()),
            "a walk decodes each block's starts once, not once per message"
        );
    }

    fn numbered_mailbox(messages: usize) -> (NamedTempFile, Mailbox) {
        let mut file = NamedTempFile::new().expect("temp file is created");
        for number in 0..messages {
            write!(
                file,
                "From a@x Mon Jan  1 00:00:00 2024\nSubject: {number}\n\nbody\n"
            )
            .expect("fixture message is written");
        }
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        (file, mailbox)
    }

    #[test]
    fn one_reversed_messages_pass_decodes_each_block_once() {
        let messages = 600_usize;
        let (_file, mailbox) = numbered_mailbox(messages);
        assert_eq!(
            mailbox.messages().rev().count(),
            messages,
            "one item per message"
        );
        assert_eq!(
            mailbox.message_index().decoded_blocks(),
            messages.div_ceil(BlockSize::default().entries()),
            "a backward walk decodes each block's starts once, not once per message"
        );
    }

    #[test]
    fn a_walk_from_both_ends_decodes_each_block_once() {
        let messages = 600_usize;
        let (_file, mailbox) = numbered_mailbox(messages);
        let mut walk = mailbox.messages();
        let mut seen = 0_usize;
        while walk.next().is_some() {
            seen += 1;
            if walk.next_back().is_some() {
                seen += 1;
            }
        }
        assert_eq!(
            seen, messages,
            "the two ends meet with one item per message"
        );
        assert_eq!(
            mailbox.message_index().decoded_blocks(),
            messages.div_ceil(BlockSize::default().entries()),
            "a walk from both ends decodes each block's starts once"
        );
    }
}
