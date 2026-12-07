mod block;
mod build;
mod cache;
mod codec;
mod cursor;
mod date;
mod fingerprint;
mod format;
mod scan;
mod trust;

use std::io::{self, Write as _};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{fmt, iter};

use tempfile::NamedTempFile;

pub use self::block::BlockSize;
use self::build::IndexBuild;
use self::cache::{Cell, Parsed};
pub(crate) use self::cursor::Cursor;
pub use self::fingerprint::Fingerprint;
use self::format::{Layout, Section, Slot};
use crate::error::{Corruption, MboxTurboError};
use crate::mailbox::Mapped;
use crate::mapped_file::MappedFile;
use crate::width::{narrow, widen};

const MAGIC: [u8; 8] = *b"MBOXTIDX";

#[derive(Debug)]
enum Backing {
    Mapped(MappedFile),
    Owned(Vec<u8>),
}

/// Start offset and date of every message in one mailbox, tied to it by its [`Fingerprint`].
///
/// The index holds no handle to the mailbox file. Lookups go through the
/// [`MessageIndexView`] that [`Mailbox::message_index`](crate::Mailbox::message_index) lends,
/// which supplies the mapped file for the rare rebuild.
///
/// Opening a saved index reads only its header. Each block is checked against its checksum the
/// first time a lookup reaches it. A block that fails that check, or that places a message
/// outside the mailbox, makes the index rescan the mailbox once; every later lookup is answered
/// from that rebuild, and the file the index was loaded from is rewritten with it when its
/// directory allows. Lookups therefore never fail: they answer `None` only past the last message.
pub struct MessageIndex {
    dates_entries: Box<[Cell]>,
    #[cfg(test)]
    decoded: AtomicUsize,
    fingerprint: Fingerprint,
    layout: Layout,
    origin: Option<PathBuf>,
    original: Backing,
    replacement: OnceLock<(Vec<u8>, Layout)>,
    rewrite: OnceLock<io::Result<()>>,
    starts_entries: Box<[Cell]>,
}

/// Bytes of an index file by section, as reported by [`MessageIndexView::bytes`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub struct IndexBytes {
    /// Payload bytes of every dates block.
    pub dates: u64,
    /// Bytes of the starts and dates directories together.
    pub directory: u64,
    /// Bytes of the file header.
    pub header: u64,
    /// Payload bytes of every starts block.
    pub starts: u64,
}

impl IndexBytes {
    /// The four sections added up, which is the length of the index file they describe.
    #[must_use]
    pub const fn total(self) -> u64 {
        self.dates
            .saturating_add(self.directory)
            .saturating_add(self.header)
            .saturating_add(self.starts)
    }
}

#[derive(Debug)]
enum Rejection {
    Corrupt(Corruption),
    Stale,
}

impl From<Corruption> for Rejection {
    fn from(corruption: Corruption) -> Self {
        Self::Corrupt(corruption)
    }
}

impl Rejection {
    fn at(self, path: &Path) -> MboxTurboError {
        let index_path = path.to_path_buf();
        match self {
            Self::Corrupt(corruption) => MboxTurboError::CorruptIndex {
                path: index_path,
                corruption,
            },
            Self::Stale => MboxTurboError::StaleIndex { path: index_path },
        }
    }
}

impl Backing {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Mapped(mapped) => mapped,
            Self::Owned(owned) => owned,
        }
    }
}

impl fmt::Debug for MessageIndex {
    #[expect(
        clippy::renamed_function_params,
        reason = "the trait calls it `f`, a one-letter name the min_ident_chars lint bans"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MessageIndex")
            .field("fingerprint", &self.fingerprint)
            .field("layout", self.active().1)
            .field("origin", &self.origin)
            .field("rebuilt", &self.replacement.get().is_some())
            .finish_non_exhaustive()
    }
}

impl PartialEq for MessageIndex {
    /// Two indexes are equal when they describe the same mailbox with the same bytes, whether
    /// mapped from a file, built in memory or rebuilt.
    fn eq(&self, other: &Self) -> bool {
        self.fingerprint == other.fingerprint && self.active().0 == other.active().0
    }
}

impl Eq for MessageIndex {}

/// A [`MessageIndex`] borrowed together with the mapped mbox it describes, which a lookup needs
/// only when a block fails its checks and the index rescans the mailbox.
///
/// Two views are equal when their indexes are, whatever mailbox file each borrows.
#[derive(Clone, Copy, Debug)]
pub struct MessageIndexView<'mbox> {
    file: &'mbox Mapped,
    index: &'mbox MessageIndex,
}

impl PartialEq for MessageIndexView<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
    }
}

impl Eq for MessageIndexView<'_> {}

#[derive(Debug)]
struct Want {
    positions: Range<usize>,
    section: Section,
}

#[derive(Clone, Copy, Debug)]
struct Probe {
    entry: Parsed,
    position: usize,
    within: usize,
}

#[derive(Debug)]
enum Entries {
    One(Parsed),
    Two { first: Parsed, last: Parsed },
}

#[derive(Debug)]
struct Reach<'lookup> {
    bytes: &'lookup [u8],
    entries: Entries,
    layout: &'lookup Layout,
}

impl<'lookup> Reach<'lookup> {
    fn date(&self, position: usize) -> codec::DateLookup {
        let (Some(payload), Some((_, within))) = (
            self.payload(self.first(), position),
            self.layout.place(position),
        ) else {
            return codec::DateLookup::Refused;
        };
        self.first().frame().date(payload, within)
    }

    const fn first(&self) -> &Parsed {
        match &self.entries {
            Entries::One(first) | Entries::Two { first, .. } => first,
        }
    }

    #[inline]
    fn payload(&self, entry: &Parsed, position: usize) -> Option<&'lookup [u8]> {
        let (block, _) = self.layout.place(position)?;
        let len = codec::payload_len(self.layout.block_len(block)?, entry.frame().width)?;
        entry.payload(self.bytes, len)
    }

    #[inline]
    fn span(&self, position: usize, mailbox: usize) -> Option<Range<usize>> {
        let following = position.checked_add(1)?;
        let (start, end) = if self.layout.is_last(position) {
            let end = narrow(self.layout.fingerprint.len())?;
            (self.start(self.first(), position)?, end)
        } else {
            match &self.entries {
                Entries::One(_) => self.start_pair(position)?,
                Entries::Two { first, last } => {
                    (self.start(first, position)?, self.start(last, following)?)
                },
            }
        };
        Layout::bounded(start, end, mailbox)
    }

    #[inline]
    fn start(&self, entry: &Parsed, position: usize) -> Option<usize> {
        narrow(entry.frame().start(
            self.payload(entry, position)?,
            self.layout.place(position)?.1,
        )?)
    }

    #[inline]
    fn start_pair(&self, position: usize) -> Option<(usize, usize)> {
        let payload = self.payload(self.first(), position)?;
        let (_, within) = self.layout.place(position)?;
        let (start, next) = self.first().frame().start_pair(payload, within)?;
        Some((narrow(start)?, narrow(next)?))
    }
}

#[expect(
    clippy::multiple_inherent_impl,
    reason = "the loaders live beside the trust check they depend on in `trust`"
)]
impl MessageIndex {
    fn active(&self) -> (&[u8], &Layout) {
        self.replacement.get().map_or_else(
            || (self.original.bytes(), &self.layout),
            |(bytes, layout)| (bytes.as_slice(), layout),
        )
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn build(source: &Mapped) -> Self {
        Self::build_in_blocks(source, BlockSize::default())
    }

    #[must_use]
    pub(crate) fn build_in_blocks(source: &Mapped, block_size: BlockSize) -> Self {
        let (bytes, layout) = IndexBuild::new(source).block_size(block_size).encode();
        Self::new(Backing::Owned(bytes), layout, None)
    }

    #[cfg(test)]
    pub(crate) fn decoded_blocks(&self) -> usize {
        self.decoded.load(Ordering::Relaxed)
    }

    fn end_of(&self, block: usize) -> Option<usize> {
        let next = block.checked_add(1)?;
        if self.layout.is_last(self.layout.last_in_block(block)?) {
            return narrow(self.layout.fingerprint.len());
        }
        let entry = self.entry(Section::Starts, next)?;
        narrow(entry.start(self.original.bytes(), 0)?)
    }

    fn entries(&self, section: Section) -> &[Cell] {
        match section {
            Section::Dates => &self.dates_entries,
            Section::Starts => &self.starts_entries,
        }
    }

    #[inline]
    fn entry(&self, section: Section, block: usize) -> Option<Parsed> {
        let cell = self.entries(section).get(block)?;
        cell.load()
            .or_else(|| self.parse(Slot { block, section }, cell))
    }

    fn new(original: Backing, layout: Layout, origin: Option<PathBuf>) -> Self {
        Self {
            #[cfg(test)]
            decoded: AtomicUsize::new(0),
            dates_entries: cells(layout.blocks()),
            fingerprint: layout.fingerprint,
            layout,
            origin,
            original,
            replacement: OnceLock::new(),
            rewrite: OnceLock::new(),
            starts_entries: cells(layout.blocks()),
        }
    }

    #[cold]
    fn parse(&self, slot: Slot, cell: &Cell) -> Option<Parsed> {
        let bytes = self.original.bytes();
        let (entry, payload) = self.layout.entry_at(bytes, slot)?;
        if !codec::verify(&entry, bytes.get(payload.clone())?) {
            return None;
        }
        let parsed = Parsed::new((entry, payload));
        cell.store(parsed)?;
        Some(parsed)
    }

    #[inline]
    fn reach(&self, section: Section, needed: &Range<usize>) -> Option<Reach<'_>> {
        let (first_block, last_block) = blocks_of(&self.layout, needed)?;
        let first = self.entry(section, first_block)?;
        let entries = if last_block == first_block {
            Entries::One(first)
        } else {
            Entries::Two {
                first,
                last: self.entry(section, last_block)?,
            }
        };
        Some(Reach {
            bytes: self.original.bytes(),
            entries,
            layout: &self.layout,
        })
    }

    fn rebuild(&self, mailbox: &Mapped) -> (Vec<u8>, Layout) {
        let (bytes, layout) = IndexBuild::new(mailbox)
            .block_size(self.layout.block_size)
            .encode();
        if let Some(origin) = &self.origin {
            #[expect(
                unused_results,
                reason = "the outcome is kept in `rewrite` for rewrite_outcome; a failed rewrite \
                          leaves lookups answered from memory, which is still correct"
            )]
            self.rewrite
                .get_or_init(|| write_atomically(origin, &bytes));
        }
        (bytes, layout)
    }

    fn rebuilt(&self, mailbox: &Mapped) -> (&[u8], &Layout) {
        let (bytes, layout) = self.replacement.get_or_init(|| self.rebuild(mailbox));
        (bytes, layout)
    }

    pub(crate) fn rewrite_outcome(&self) -> Option<Result<(), &io::Error>> {
        self.rewrite.get().map(|outcome| outcome.as_ref().copied())
    }

    pub(crate) fn save(&self, path: &Path) -> Result<(), MboxTurboError> {
        write_atomically(path, self.active().0).map_err(|source| MboxTurboError::io(path, source))
    }

    #[cfg(test)]
    pub(crate) fn verified_blocks(&self, section: Section) -> usize {
        self.entries(section)
            .iter()
            .filter(|cell| cell.is_filled())
            .count()
    }

    #[inline(never)]
    fn verified_edge(&self, probe: Probe) -> Option<(u64, u64)> {
        let Probe {
            entry,
            position,
            within,
        } = probe;
        let bytes = self.original.bytes();
        let start = entry.start(bytes, within)?;
        if self.layout.is_last(position) {
            return Some((start, self.layout.fingerprint.len()));
        }
        let following = position.checked_add(1)?;
        let (block, _) = self.layout.place(following)?;
        let next = self.starts_entries.get(block)?.load()?;
        Some((start, next.start(bytes, 0)?))
    }

    #[inline]
    fn verified_span(&self, position: usize, mailbox: usize) -> Option<Range<usize>> {
        let count = self.layout.count;
        if self.replacement.get().is_some() || position >= count {
            return None;
        }
        let (block, within) = self.layout.place(position)?;
        let entry = self.starts_entries.get(block)?.load()?;
        let (first, next) = self.verified_starts(Probe {
            entry,
            position,
            within,
        })?;
        Layout::bounded(narrow(first)?, narrow(next)?, mailbox)
    }

    #[inline]
    fn verified_starts(&self, probe: Probe) -> Option<(u64, u64)> {
        let Probe {
            entry,
            position,
            within,
        } = probe;
        let ends_block = self.layout.place(position.checked_add(1)?)?.1 == 0;
        if self.layout.is_last(position) || ends_block {
            self.verified_edge(probe)
        } else {
            entry.start_pair(self.original.bytes(), within)
        }
    }
}

impl<'mbox> MessageIndexView<'mbox> {
    /// Size of the index by section, over the rebuild once one ran.
    ///
    /// Entries are read without checking their blocks, so this rebuilds only when a directory
    /// entry is refused: a refused entry is never counted as a smaller section.
    ///
    /// # Panics
    ///
    /// Only if a directory entry of the freshly encoded rebuild were refused. The encoder writes
    /// every entry and sizes every payload itself, so the rebuild's entries are always within
    /// its directories and the rebuild always measures.
    #[must_use]
    pub fn bytes(&self) -> IndexBytes {
        #[expect(
            clippy::expect_used,
            reason = "a rebuild's entries were just written by the encoder, so none is refused"
        )]
        let sections = measured(self.index.active()).unwrap_or_else(|| {
            measured(self.index.rebuilt(self.file))
                .expect("a rebuilt index has no refused directory entry")
        });
        sections
    }

    #[cold]
    #[inline(never)]
    pub(crate) fn checked_span(&self, position: usize) -> Option<Range<usize>> {
        let mailbox = self.file.len();
        let needed = position..position.saturating_add(2);
        let want = Want {
            positions: needed,
            section: Section::Starts,
        };
        self.lookup(&want, |reach| reach.span(position, mailbox))
    }

    pub(crate) const fn cursor(self) -> Cursor<'mbox> {
        Cursor::new(self)
    }

    /// Date of the message at `position` in unix seconds, or `None` when it has no parsable Date
    /// header or `position` is past the last message. A Date of exactly the Unix epoch is
    /// `Some(0)`.
    #[must_use]
    pub fn date(&self, position: usize) -> Option<i64> {
        let needed = position..position.saturating_add(1);
        let want = Want {
            positions: needed,
            section: Section::Dates,
        };
        let found = self.lookup(&want, |reach| match reach.date(position) {
            codec::DateLookup::Refused => None,
            answer @ (codec::DateLookup::Dated(_) | codec::DateLookup::Undated) => Some(answer),
        });
        match found {
            Some(codec::DateLookup::Dated(date)) => Some(date),
            Some(codec::DateLookup::Refused | codec::DateLookup::Undated) | None => None,
        }
    }

    fn decode(&self, block: usize, bounds: &mut Vec<u64>) -> Option<()> {
        #[cfg(test)]
        #[expect(unused_results, reason = "the previous count is not needed")]
        self.index.decoded.fetch_add(1, Ordering::Relaxed);
        let entry = self.index.entry(Section::Starts, block)?;
        let count = self.index.layout.block_len(block)?;
        let len = codec::payload_len(count, entry.frame().width)?;
        let payload = entry.payload(self.index.original.bytes(), len)?;
        bounds.clear();
        bounds.resize(count, 0);
        codec::starts(entry.frame(), payload, bounds)?;
        bounds.push(widen(self.index.end_of(block)?));
        let inside = bounds
            .first()
            .zip(bounds.last())
            .and_then(|(&first, &end)| {
                Layout::bounded(narrow(first)?, narrow(end)?, self.file.len())
            });
        if inside.is_none() || !bounds.is_sorted() {
            bounds.clear();
        }
        Some(())
    }

    #[cfg(test)]
    pub(crate) fn decoded_blocks(&self) -> usize {
        self.index.decoded.load(Ordering::Relaxed)
    }

    /// Identity of the mailbox this index describes.
    #[must_use]
    pub const fn fingerprint(&self) -> Fingerprint {
        self.index.fingerprint
    }

    pub(crate) fn force_rebuild(&self) {
        let _rebuilt = self.index.rebuilt(self.file);
    }

    /// Whether the mailbox holds no messages.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of messages, as counted by the rebuild once one ran.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.active().1.count
    }

    #[inline]
    fn lookup<T, F>(&self, want: &Want, read: F) -> Option<T>
    where
        F: Fn(&Reach<'_>) -> Option<T>,
    {
        let index = self.index;
        if let Some((bytes, layout)) = index.replacement.get() {
            return unchecked((bytes, layout), want, read);
        }
        if want.positions.start >= index.layout.count {
            return None;
        }
        index
            .reach(want.section, &want.positions)
            .and_then(|reach| read(&reach))
            .or_else(|| unchecked(index.rebuilt(self.file), want, read))
    }

    pub(crate) const fn new(index: &'mbox MessageIndex, file: &'mbox Mapped) -> Self {
        Self { file, index }
    }

    /// Writes the index to `path` atomically, staging a temporary file beside it and renaming
    /// it into place, so readers and existing mappings see the old file or the new one, never a
    /// partial write. After a rebuild the rebuilt bytes are written.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::Io`] when the temporary file cannot be created, written, synced, or
    /// renamed into place.
    pub fn save(&self, path: &Path) -> Result<(), MboxTurboError> {
        self.index.save(path)
    }

    /// Byte range of the message at `position`, from its start to the next message's start or
    /// to the end of the mailbox for the last message, or `None` past the last message.
    #[must_use]
    #[inline]
    pub fn span(&self, position: usize) -> Option<Range<usize>> {
        self.index
            .verified_span(position, self.file.len())
            .or_else(|| self.checked_span(position))
    }

    /// Byte range covering the messages at `positions`, clamped to the messages that exist.
    #[must_use]
    pub fn span_of(&self, positions: Range<usize>) -> Option<Range<usize>> {
        let first = self.span(positions.start)?;
        let last = positions
            .end
            .checked_sub(1)
            .and_then(|end| self.span(end.min(self.len().checked_sub(1)?)))?;
        (first.start < last.end).then_some(first.start..last.end)
    }
}

#[inline]
fn blocks_of(layout: &Layout, needed: &Range<usize>) -> Option<(usize, usize)> {
    let count = layout.count;
    if needed.start >= count {
        return None;
    }
    let last = needed.end.min(count).checked_sub(1)?.max(needed.start);
    Some((layout.place(needed.start)?.0, layout.place(last)?.0))
}

fn cells(blocks: usize) -> Box<[Cell]> {
    iter::repeat_with(Cell::empty).take(blocks).collect()
}

fn measured((bytes, layout): (&[u8], &Layout)) -> Option<IndexBytes> {
    let directory = layout
        .blocks()
        .saturating_mul(2)
        .saturating_mul(format::ENTRY_LEN);
    Some(IndexBytes {
        dates: section_bytes(layout, bytes, Section::Dates)?,
        directory: widen(directory),
        header: widen(format::HEADER_LEN),
        starts: section_bytes(layout, bytes, Section::Starts)?,
    })
}

fn section_bytes(layout: &Layout, bytes: &[u8], section: Section) -> Option<u64> {
    (0..layout.blocks()).try_fold(0_u64, |total, block| {
        let (entry, _) = layout.entry_at(bytes, Slot { block, section })?;
        let payload = codec::payload_len(layout.block_len(block)?, entry.width)?;
        total.checked_add(widen(payload))
    })
}

fn unchecked<T, F>((bytes, layout): (&[u8], &Layout), want: &Want, read: F) -> Option<T>
where
    F: Fn(&Reach<'_>) -> Option<T>,
{
    let section = want.section;
    let (first_block, last_block) = blocks_of(layout, &want.positions)?;
    let first = Parsed::new(layout.entry_at(
        bytes,
        Slot {
            block: first_block,
            section,
        },
    )?);
    let entries = if first_block == last_block {
        Entries::One(first)
    } else {
        Entries::Two {
            first,
            last: Parsed::new(layout.entry_at(
                bytes,
                Slot {
                    block: last_block,
                    section,
                },
            )?),
        }
    };
    read(&Reach {
        bytes,
        entries,
        layout,
    })
}

fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let mut staged = NamedTempFile::new_in(directory.unwrap_or_else(|| Path::new(".")))?;
    staged.write_all(bytes)?;
    staged.as_file().sync_all()?;
    staged
        .persist(path)
        .map(|_persisted| ())
        .map_err(|failure| failure.error)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::ops::{Deref, Range};
    use std::path::PathBuf;
    use std::{io, thread};

    use proptest::collection::vec;
    use proptest::prelude::*;
    use tempfile::TempDir;

    use super::{
        BlockSize, Cursor, Fingerprint, IndexBytes, Mapped, MessageIndex, MessageIndexView,
        Section, format, scan,
    };
    use crate::error::MboxTurboError;
    use crate::test_open;
    use crate::width::{narrow, widen};

    const MESSAGES: usize = 600;

    #[derive(Debug)]
    struct Index {
        file: Mapped,
        index: MessageIndex,
    }

    impl Index {
        fn bytes(&self) -> IndexBytes {
            self.view().bytes()
        }

        fn cursor(&self) -> Cursor<'_> {
            self.view().cursor()
        }

        fn date(&self, position: usize) -> Option<i64> {
            self.view().date(position)
        }

        fn span(&self, position: usize) -> Option<Range<usize>> {
            self.view().span(position)
        }

        fn span_of(&self, positions: Range<usize>) -> Option<Range<usize>> {
            self.view().span_of(positions)
        }

        fn view(&self) -> MessageIndexView<'_> {
            MessageIndexView::new(&self.index, &self.file)
        }
    }

    impl PartialEq for Index {
        fn eq(&self, other: &Self) -> bool {
            self.index == other.index
        }
    }

    impl Deref for Index {
        type Target = MessageIndex;

        fn deref(&self) -> &MessageIndex {
            &self.index
        }
    }

    struct Fixture {
        contents: Vec<u8>,
        dir: TempDir,
        fingerprint: Fingerprint,
        mailbox: Mapped,
    }

    impl Fixture {
        fn built(&self) -> Index {
            Index {
                file: remap(&self.dir),
                index: MessageIndex::build(&self.mailbox),
            }
        }

        fn damage(&self, byte: usize) {
            let path = self.index_path();
            let mut bytes = fs::read(&path).expect("the saved index reads back");
            bytes[byte] ^= 0xFF;
            fs::write(&path, bytes).expect("the damaged index is written back");
        }

        fn entry_at(&self, block: usize) -> usize {
            let bytes = fs::read(self.index_path()).expect("the saved index reads back");
            let layout =
                format::Layout::parse(&bytes, self.fingerprint).expect("the saved header is valid");
            let directory = narrow(layout.dir_offset).expect("the offset fits usize");
            let skipped = block
                .checked_mul(format::ENTRY_LEN)
                .expect("test blocks are few");
            plus(directory, skipped)
        }

        fn expected(&self) -> Vec<Range<usize>> {
            let starts = scan::find_message_starts(&self.contents);
            let ends = starts.iter().skip(1).copied().chain([self.contents.len()]);
            starts
                .iter()
                .copied()
                .zip(ends)
                .map(|(start, end)| start..end)
                .collect()
        }

        fn index_path(&self) -> PathBuf {
            self.dir.path().join("mbox.idx")
        }

        fn loaded(&self) -> Index {
            Index {
                file: remap(&self.dir),
                index: MessageIndex::load(&self.index_path(), self.fingerprint)
                    .expect("the saved index loads"),
            }
        }

        fn new() -> Self {
            let dir = TempDir::new().expect("a temporary directory is created");
            let contents = contents();
            let path = dir.path().join("mbox");
            fs::write(&path, &contents).expect("the fixture mailbox is written");
            let file = File::open(&path).expect("the fixture mailbox reopens");
            let mailbox = Mapped::new(test_open::map(&file), None);
            Self {
                fingerprint: Fingerprint::new(&contents, None),
                contents,
                dir,
                mailbox,
            }
        }

        fn saved(&self) -> Vec<u8> {
            self.built()
                .save(&self.index_path())
                .expect("the index is saved");
            fs::read(self.index_path()).expect("the saved index reads back")
        }

        fn spans(index: &Index) -> Vec<Range<usize>> {
            (0..MESSAGES)
                .filter_map(|position| index.span(position))
                .collect()
        }
    }

    struct Disk {
        dir: TempDir,
        expected: Vec<Range<usize>>,
        fingerprint: Fingerprint,
        good: Vec<u8>,
        shift: u8,
    }

    impl Disk {
        fn damaged(&self, block: usize) -> Vec<u8> {
            let layout = format::Layout::parse(&self.good, self.fingerprint)
                .expect("the saved header is valid");
            let entry = plus(
                narrow(layout.dir_offset).expect("the offset fits usize"),
                block
                    .checked_mul(format::ENTRY_LEN)
                    .expect("test blocks are few"),
            );
            let mut bytes = self.good.clone();
            bytes[plus(entry, 16)] ^= 0xFF;
            bytes
        }

        fn load(&self, bytes: &[u8]) -> Index {
            let path = self.dir.path().join("mbox.idx");
            fs::write(&path, bytes).expect("the index file is written");
            Index {
                file: remap(&self.dir),
                index: MessageIndex::load(&path, self.fingerprint).expect("the index loads"),
            }
        }

        fn new(contents: &[u8], shift: u8) -> Self {
            let dir = TempDir::new().expect("a temporary directory is created");
            let path = dir.path().join("mbox");
            fs::write(&path, contents).expect("the mailbox is written");
            let file = File::open(&path).expect("the mailbox reopens");
            let mailbox = Mapped::new(test_open::map(&file), None);
            let fingerprint = Fingerprint::new(contents, None);
            let block_size = BlockSize::from_shift(shift).expect("the shift is within the range");
            let good = MessageIndex::build_in_blocks(&mailbox, block_size)
                .active()
                .0
                .to_vec();
            let starts = scan::find_message_starts(contents);
            let ends = starts.iter().skip(1).copied().chain([contents.len()]);
            let expected = starts
                .iter()
                .copied()
                .zip(ends)
                .map(|(start, end)| start..end)
                .collect();
            Self {
                dir,
                expected,
                fingerprint,
                good,
                shift,
            }
        }
    }

    fn remap(dir: &TempDir) -> Mapped {
        let file = File::open(dir.path().join("mbox")).expect("the mailbox reopens");
        Mapped::new(test_open::map(&file), None)
    }

    fn plus(left: usize, right: usize) -> usize {
        left.checked_add(right).expect("test offsets are small")
    }

    fn contents() -> Vec<u8> {
        (0..MESSAGES)
            .flat_map(|number| {
                let date = if number.rem_euclid(7) == 0 {
                    String::new()
                } else {
                    let minute = number.rem_euclid(60);
                    format!("Date: Mon, 01 Jan 2024 12:{minute:02}:00 +0000\n")
                };
                let body = "x".repeat(number.rem_euclid(40));
                format!("From a@b\n{date}Subject: {number}\n\n{body}\n").into_bytes()
            })
            .collect()
    }

    fn payload_at(fixture: &Fixture, block: usize) -> usize {
        let bytes = fs::read(fixture.index_path()).expect("the saved index reads back");
        let field = plus(fixture.entry_at(block), 8);
        let word: [u8; 8] = bytes[field..plus(field, 8)]
            .try_into()
            .expect("an entry field is eight bytes");
        narrow(u64::from_le_bytes(word)).expect("the payload offset fits usize")
    }

    #[cfg(unix)]
    fn inode(fixture: &Fixture) -> u64 {
        use std::os::unix::fs::MetadataExt as _;

        fs::metadata(fixture.index_path())
            .expect("the index file exists")
            .ino()
    }

    #[cfg(unix)]
    fn assert_one_rebuild(fixture: &Fixture, byte: usize) {
        fixture.damage(byte);
        let index = fixture.loaded();
        let damaged = inode(fixture);
        let expected = fixture.expected();
        assert_eq!(
            index.span(300),
            Some(expected[300].clone()),
            "the damaged block is rebuilt"
        );
        assert!(
            matches!(index.rewrite_outcome(), Some(Ok(()))),
            "the rebuild rewrote the file it was loaded from"
        );
        let rewritten = inode(fixture);
        assert_ne!(
            rewritten, damaged,
            "the rewrite renamed a new file into place"
        );
        assert_eq!(
            Fixture::spans(&index),
            expected,
            "every span comes from the rebuild"
        );
        assert_eq!(
            inode(fixture),
            rewritten,
            "later lookups do not rebuild again"
        );
    }

    #[test]
    fn a_loaded_index_equals_the_index_it_was_saved_from() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        assert_eq!(fixture.loaded(), fixture.built(), "load(save(x)) == x");
    }

    #[test]
    fn a_cursor_walking_forward_decodes_each_starts_block_once() {
        let fixture = Fixture::new();
        let index = fixture.built();
        let mut cursor = index.cursor();
        let walked: Vec<_> = (0..MESSAGES)
            .filter_map(|position| cursor.span(position))
            .collect();
        assert_eq!(walked, fixture.expected(), "the cursor answers every span");
        assert_eq!(index.decoded_blocks(), 3, "600 messages fill three blocks");
    }

    #[test]
    fn a_cursor_walking_backward_decodes_each_starts_block_once() {
        let fixture = Fixture::new();
        let index = fixture.built();
        let mut cursor = index.cursor();
        let walked: Vec<_> = (0..MESSAGES)
            .rev()
            .filter_map(|position| cursor.span(position))
            .collect();
        let mut expected = fixture.expected();
        expected.reverse();
        assert_eq!(walked, expected, "the cursor answers every span in reverse");
        assert_eq!(index.decoded_blocks(), 3, "each block is decoded once");
    }

    #[test]
    fn a_cursor_alternating_between_two_blocks_decodes_each_of_them_once() {
        let fixture = Fixture::new();
        let index = fixture.built();
        let mut cursor = index.cursor();
        for position in 0..10 {
            let _front = cursor.span(position);
            let _back = cursor.span(MESSAGES - 1 - position);
        }
        assert_eq!(
            index.decoded_blocks(),
            2,
            "the two cached blocks serve both ends"
        );
    }

    #[test]
    fn a_cursor_answers_none_past_the_last_message() {
        let fixture = Fixture::new();
        let index = fixture.built();
        assert_eq!(
            index.cursor().span(MESSAGES),
            None,
            "no message sits past the end"
        );
    }

    #[test]
    fn a_damaged_directory_entry_is_measured_from_the_rebuild() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        let clean = fixture.loaded().bytes();
        let high_byte = plus(fixture.entry_at(0), 15);
        fixture.damage(high_byte);
        let index = fixture.loaded();
        let (bytes, layout) = index.active();
        assert_eq!(
            super::section_bytes(layout, bytes, Section::Starts),
            None,
            "the damaged payload offset lies outside the file, so the entry is refused"
        );
        assert_eq!(
            index.bytes(),
            clean,
            "the refused entry is measured from the rebuild, not skipped"
        );
        assert!(
            index.replacement.get().is_some(),
            "the measurement ran the rebuild"
        );
    }

    #[test]
    fn a_cursor_over_a_damaged_block_answers_from_the_rebuild() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        fixture.damage(payload_at(&fixture, 1));
        let index = fixture.loaded();
        let mut cursor = index.cursor();
        let walked: Vec<_> = (0..MESSAGES)
            .filter_map(|position| cursor.span(position))
            .collect();
        assert_eq!(
            walked,
            fixture.expected(),
            "the damaged block is answered by the rescan"
        );
    }

    #[test]
    fn spans_cover_each_message_and_the_last_runs_to_the_end() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        let index = fixture.loaded();
        assert_eq!(
            Fixture::spans(&index),
            fixture.expected(),
            "each span runs to the next start or to the end of the mailbox"
        );
        assert_eq!(
            index.span(MESSAGES),
            None,
            "a position past the last message has no span"
        );
    }

    #[test]
    fn ranges_of_messages_span_from_the_first_start_to_the_last_end() {
        let fixture = Fixture::new();
        let index = fixture.built();
        let expected = fixture.expected();
        assert_eq!(
            index.span_of(0..MESSAGES),
            Some(0..fixture.contents.len()),
            "a range over every message spans the whole mailbox"
        );
        assert_eq!(
            index.span_of(599..900),
            Some(expected[599].clone()),
            "a range running past the last message is clamped to the mailbox end"
        );
        assert_eq!(index.span_of(3..3), None, "an empty range covers no bytes");
    }

    #[test]
    fn a_message_without_a_date_has_none() {
        let index = Fixture::new().built();
        assert_eq!(index.date(7), None, "message 7 has no Date header");
    }

    #[test]
    fn a_date_header_is_read_as_unix_seconds() {
        let index = Fixture::new().built();
        assert_eq!(
            index.date(1),
            Some(1_704_110_460),
            "Mon, 01 Jan 2024 12:01:00 +0000 in unix seconds"
        );
    }

    #[test]
    fn a_position_past_the_last_message_has_no_date() {
        let index = Fixture::new().built();
        assert_eq!(index.date(MESSAGES), None, "only 600 messages exist");
    }

    #[test]
    fn an_index_for_a_different_mailbox_is_stale() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        let other = Fingerprint::new(b"From z\n", None);
        let result = MessageIndex::load(&fixture.index_path(), other);
        assert!(
            matches!(result, Err(MboxTurboError::StaleIndex { .. })),
            "a fingerprint mismatch is stale"
        );
    }

    #[test]
    fn saving_replaces_the_target_and_leaves_no_temporary_file() {
        let fixture = Fixture::new();
        let first = fixture.saved();
        let second = fixture.saved();
        let mut names: Vec<_> = fs::read_dir(fixture.dir.path())
            .expect("the fixture directory lists")
            .map(|entry| entry.expect("a directory entry reads").file_name())
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["mbox", "mbox.idx"],
            "the staged file was renamed into place"
        );
        assert_eq!(
            first, second,
            "saving the same index twice writes the same bytes"
        );
    }

    #[test]
    fn a_lookup_verifies_its_block_once() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        let index = fixture.loaded();
        assert_eq!(
            index.verified_blocks(Section::Starts),
            0,
            "loading checks no block"
        );
        let _first = index.span(0);
        assert_eq!(
            index.verified_blocks(Section::Starts),
            1,
            "the first lookup checks block 0"
        );
        let _second = index.span(1);
        assert_eq!(
            index.verified_blocks(Section::Starts),
            1,
            "a second lookup into block 0 checks nothing new"
        );
    }

    #[test]
    fn a_date_lookup_verifies_only_its_dates_block() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        let index = fixture.loaded();
        let _date = index.date(300);
        assert_eq!(
            (
                index.verified_blocks(Section::Dates),
                index.verified_blocks(Section::Starts)
            ),
            (1, 0),
            "a date reads the dates directory alone"
        );
    }

    #[test]
    fn a_clean_lookup_does_not_rewrite_the_file() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        let index = fixture.loaded();
        let _span = index.span(300);
        assert!(
            index.rewrite_outcome().is_none(),
            "a sound block needs no rebuild"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_payload_corruption_triggers_exactly_one_rebuild() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        assert_one_rebuild(&fixture, payload_at(&fixture, 1));
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_entry_corruption_triggers_exactly_one_rebuild() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        assert_one_rebuild(&fixture, plus(fixture.entry_at(1), 16));
    }

    #[test]
    fn a_rebuild_rewrites_the_file_a_clean_build_would_save() {
        let fixture = Fixture::new();
        let clean = fixture.saved();
        fixture.damage(payload_at(&fixture, 1));
        let _span = fixture.loaded().span(300);
        assert_eq!(
            fs::read(fixture.index_path()).expect("the rewritten index reads back"),
            clean,
            "the rewrite holds the bytes of a fresh build"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_directory_rebuilds_in_memory() {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        fixture.damage(plus(fixture.entry_at(1), 16));
        let index = fixture.loaded();
        let directory = fixture.dir.path();
        fs::set_permissions(directory, fs::Permissions::from_mode(0o500))
            .expect("the directory is made read-only");
        let spans = Fixture::spans(&index);
        let failed = index.rewrite_outcome().map(|outcome| outcome.is_err());
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
            .expect("the directory is made writable again for cleanup");
        assert_eq!(
            spans,
            fixture.expected(),
            "lookups are answered from the rebuild in memory"
        );
        assert_eq!(
            failed,
            Some(true),
            "the rewrite into a read-only directory failed"
        );
    }

    fn walk(index: &Index, expected: &[Range<usize>], first: usize) {
        for step in 0..MESSAGES {
            let position = plus(step, first).rem_euclid(MESSAGES);
            assert_eq!(
                index.span(position),
                expected.get(position).cloned(),
                "span {position} starting from {first}"
            );
        }
    }

    #[test]
    fn lookups_from_many_threads_during_a_rebuild_return_correct_spans() {
        let fixture = Fixture::new();
        let _bytes = fixture.saved();
        fixture.damage(payload_at(&fixture, 1));
        let index = fixture.loaded();
        let expected = fixture.expected();
        thread::scope(|scope| {
            for first in (0..MESSAGES).step_by(75) {
                let (shared, spans) = (&index, &expected);
                let _worker = scope.spawn(move || walk(shared, spans, first));
            }
        });
    }

    #[test]
    fn a_checksummed_span_past_the_mailbox_triggers_a_rebuild() {
        let fixture = Fixture::new();
        let mut starts: Vec<u64> = scan::find_message_starts(&fixture.contents)
            .into_iter()
            .map(widen)
            .collect();
        starts[599] = widen(plus(fixture.contents.len(), 10));
        let dates = vec![None; starts.len()];
        let bytes = format::Writer::in_memory(fixture.fingerprint, BlockSize::default())
            .and_then(|writer| writer.encode(&starts, &dates))
            .map(io::Cursor::into_inner)
            .expect("the forged starts encode with valid checksums");
        fs::write(fixture.index_path(), bytes).expect("the forged index is written");
        assert_eq!(
            fixture.loaded().span(598),
            Some(fixture.expected()[598].clone()),
            "a span ending past the mailbox is answered from the rebuild"
        );
    }

    pub(super) fn dated_mailbox(messages: usize) -> Vec<u8> {
        (0..messages)
            .flat_map(|number| {
                let date = if number.rem_euclid(2) == 0 {
                    let second = number.rem_euclid(60);
                    format!("Date: Mon, 01 Jan 2024 12:00:{second:02} +0000\n")
                } else {
                    String::new()
                };
                let body = "y".repeat(number.rem_euclid(97));
                format!("From a@b\n{date}Subject: {number}\n\n{body}\n").into_bytes()
            })
            .collect()
    }

    #[test]
    fn the_sections_add_up_to_the_length_of_the_built_index() {
        let contents = dated_mailbox(1_000);
        let dir = TempDir::new().expect("a temporary directory is created");
        let path = dir.path().join("mbox");
        fs::write(&path, &contents).expect("the dated mailbox is written");
        let file = File::open(&path).expect("the dated mailbox reopens");
        let mailbox = Mapped::new(test_open::map(&file), None);
        let index = Index {
            index: MessageIndex::build_in_blocks(
                &mailbox,
                BlockSize::from_shift(5).expect("5 is within the range"),
            ),
            file: mailbox,
        };
        let sections = index.bytes();
        let served = index.active().0.len();
        let blocks = index.active().1.blocks();
        assert_eq!(
            sections.total(),
            widen(served),
            "header, directories and both payloads cover every served byte: {sections:?}"
        );
        assert_eq!(sections.header, 72, "the header is 72 bytes");
        assert_eq!(
            sections.directory,
            widen(blocks * 2 * 32),
            "each block has a 32-byte entry in two directories"
        );
    }

    fn assert_readers_agree(disk: &Disk, index: &Index) -> Result<(), TestCaseError> {
        let mut cursor = index.cursor();
        for position in 0..=disk.expected.len() {
            let expected = || disk.expected.get(position).cloned();
            prop_assert_eq!(
                index.span(position),
                expected(),
                "span {} first call",
                position
            );
            prop_assert_eq!(
                index.span(position),
                expected(),
                "span {} second call",
                position
            );
            prop_assert_eq!(
                cursor.span(position),
                expected(),
                "cursor span {}",
                position
            );
        }
        Ok(())
    }

    fn bodied_mailbox(bodies: &[usize]) -> Vec<u8> {
        bodies
            .iter()
            .enumerate()
            .flat_map(|(number, &len)| {
                let body = "z".repeat(len);
                format!("From a@b\nSubject: {number}\n\n{body}\n").into_bytes()
            })
            .collect()
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(48))]

        #[test]
        #[expect(
            clippy::disallowed_types,
            reason = "tests: proptest's prop_oneof! wraps strategies in Arc"
        )]
        fn every_reader_answers_the_scanned_span(
            bodies in vec(0_usize..80, 1..=48),
            shift in prop_oneof![1_u8..=4, Just(BlockSize::default().shift())],
        ) {
            let disk = Disk::new(&bodied_mailbox(&bodies), shift);
            for position in 0..=disk.expected.len() {
                let cold = disk.load(&disk.good);
                let expected = || disk.expected.get(position).cloned();
                prop_assert_eq!(cold.span(position), expected(), "cold span {}", position);
                prop_assert_eq!(cold.span(position), expected(), "warm span {}", position);
                prop_assert_eq!(
                    disk.load(&disk.good).cursor().span(position),
                    expected(),
                    "cursor span {} on a fresh index",
                    position
                );
            }
            assert_readers_agree(&disk, &disk.load(&disk.good))?;
        }

        #[test]
        #[expect(
            clippy::disallowed_types,
            reason = "tests: proptest's prop_oneof! wraps strategies in Arc"
        )]
        fn every_reader_answers_the_scanned_span_after_a_rebuild(
            bodies in vec(0_usize..80, 1..=48),
            shift in prop_oneof![1_u8..=4, Just(BlockSize::default().shift())],
            damaged in 0_usize..64,
        ) {
            let disk = Disk::new(&bodied_mailbox(&bodies), shift);
            let layout = format::Layout::parse(&disk.good, disk.fingerprint)
                .expect("the saved header is valid");
            let block = damaged.rem_euclid(layout.blocks());
            let index = disk.load(&disk.damaged(block));
            let first = block.checked_shl(u32::from(disk.shift)).expect("test shifts are small");
            let _span = index.span(first);
            prop_assert!(index.rewrite_outcome().is_some(), "the damaged block forced a rebuild");
            assert_readers_agree(&disk, &index)?;
        }
    }
}
