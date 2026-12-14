#![expect(
    clippy::disallowed_types,
    reason = "the mapping module: this is the only file that maps memory"
)]

use std::fs::File;
use std::ops::{Deref, Range};
#[cfg(all(test, unix))]
use std::sync::Mutex;
use std::{fmt, io};

use memmap2::Mmap;

#[cfg(unix)]
use crate::sigbus::{self, Registration};

/// A non-empty part of the mbox file: its bytes and where they are stored.
///
/// Offsets count from the first byte of the mbox file. The span holds no copy of the bytes: it
/// borrows them, and what it borrows from depends on where it came from.
/// [`MboxMessage::span`](crate::MboxMessage::span),
/// [`MboxMessage::body_span`](crate::MboxMessage::body_span) and
/// [`MboxMessage::from_line`](crate::MboxMessage::from_line) give spans that live as long as the
/// mailbox. Every other span, the ones reached through a [`MimePart`](crate::MimePart), a
/// [`HeaderBlock`](crate::HeaderBlock) or an [`EmbeddedMessage`](crate::EmbeddedMessage), borrows
/// the [`MboxMessage`](crate::MboxMessage) and ends with it.
///
/// A span that must outlive its message cannot be kept as it is: keep [`range`](Self::range),
/// which is plain numbers, and index the mbox file with it later.
///
/// Its `Debug` text is the byte range, never the bytes.
#[derive(Clone, Copy)]
pub struct FileSpan<'file> {
    bytes: &'file [u8],
    start: usize,
}

// On Unix the first MappedFile installs a process-wide SIGBUS handler: a fault on a mapping whose
// file was truncated prints one line naming the file and kills the process by SIGBUS, and every
// other SIGBUS goes to the action that was installed before it.
#[derive(Debug)]
pub(crate) struct MappedFile {
    // Declared first so it drops first: the handler stops naming the file before the mapping is
    // unmapped and the descriptor it fstats is closed.
    #[cfg(unix)]
    _sigbus: Registration,
    file: File,
    #[cfg(all(test, unix))]
    issued: Mutex<Vec<IssuedAdvice>>,
    mmap: Mmap,
}

// The value handed to the OS call, so a test sees what the mapping from `Advice` produced.
#[cfg(all(test, unix))]
type IssuedAdvice = (memmap2::Advice, Range<usize>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Advice {
    Normal,
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "random advice has no caller yet; only the unit tests issue it"
        )
    )]
    Random,
    Sequential,
    WillNeed,
}

impl MappedFile {
    pub(crate) fn advise(&self, advice: Advice, range: Range<usize>) -> io::Result<()> {
        if range.is_empty() || range.end > self.mmap.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "advice range {}..{} is empty or outside the {}-byte mapping",
                    range.start,
                    range.end,
                    self.mmap.len()
                ),
            ));
        }
        self.advise_os(advice, &range)
    }

    #[cfg(unix)]
    fn advise_os(&self, advice: Advice, range: &Range<usize>) -> io::Result<()> {
        let os_advice = match advice {
            Advice::Normal => memmap2::Advice::Normal,
            Advice::Random => memmap2::Advice::Random,
            Advice::Sequential => memmap2::Advice::Sequential,
            Advice::WillNeed => memmap2::Advice::WillNeed,
        };
        #[cfg(test)]
        self.record(os_advice, range.clone());
        self.mmap.advise_range(os_advice, range.start, range.len())
    }

    #[cfg(not(unix))]
    #[expect(
        clippy::unnecessary_wraps,
        clippy::unused_self,
        reason = "keeps the signature of the unix build, where the request can be refused"
    )]
    const fn advise_os(&self, _advice: Advice, _range: &Range<usize>) -> io::Result<()> {
        Ok(())
    }

    pub(crate) const fn file(&self) -> &File {
        &self.file
    }

    #[cfg(all(test, unix))]
    #[expect(
        clippy::expect_used,
        reason = "test-only record; a poisoned lock means a test already panicked"
    )]
    pub(crate) fn issued(&self) -> Vec<IssuedAdvice> {
        self.issued
            .lock()
            .expect("the advice record is not poisoned")
            .clone()
    }

    #[expect(
        unsafe_code,
        reason = "a read-only map is sound only while the file is neither written nor truncated, \
                  which the caller promises"
    )]
    pub(crate) unsafe fn open(file: &File) -> io::Result<Self> {
        // SAFETY: the caller upholds the same no-write, no-truncate contract.
        unsafe { Self::open_owned(file.try_clone()?) }
    }

    #[expect(
        unsafe_code,
        reason = "a read-only map is sound only while the file is neither written nor truncated, \
                  which the caller promises"
    )]
    pub(crate) unsafe fn open_owned(file: File) -> io::Result<Self> {
        // SAFETY: the caller promises the file is neither written nor truncated while the map
        // and every slice borrowed from it live.
        let mmap = unsafe { Mmap::map(&file) }?;
        Ok(Self {
            #[cfg(unix)]
            _sigbus: sigbus::register(&file, &mmap),
            file,
            mmap,
            #[cfg(all(test, unix))]
            issued: Mutex::new(Vec::new()),
        })
    }

    #[cfg(all(test, unix))]
    #[expect(
        clippy::expect_used,
        reason = "test-only record; a poisoned lock means a test already panicked"
    )]
    fn record(&self, advice: memmap2::Advice, range: Range<usize>) {
        self.issued
            .lock()
            .expect("the advice record is not poisoned")
            .push((advice, range));
    }

    pub(crate) fn span(&self, byte_range: Range<usize>) -> Option<FileSpan<'_>> {
        let start = byte_range.start;
        let bytes = self
            .mmap
            .get(byte_range)
            .filter(|bytes| !bytes.is_empty())?;
        Some(FileSpan { bytes, start })
    }
}

impl Deref for MappedFile {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.mmap
    }
}

impl fmt::Debug for FileSpan<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSpan")
            .field("range", &self.range())
            .finish()
    }
}

impl<'file> FileSpan<'file> {
    /// The bytes of the span, borrowed from the mailbox.
    #[must_use]
    pub const fn bytes(&self) -> &'file [u8] {
        self.bytes
    }

    /// The byte range of [`bytes`](Self::bytes) in the mbox file, counted from its first byte.
    ///
    /// The range is never empty, and indexing the file with it gives the same bytes.
    #[must_use]
    pub const fn range(&self) -> Range<usize> {
        self.start..self.start.saturating_add(self.bytes.len())
    }

    pub(crate) fn slice(&self, inside: Range<usize>) -> Option<Self> {
        let start = self.start.checked_add(inside.start)?;
        let bytes = self.bytes.get(inside).filter(|bytes| !bytes.is_empty())?;
        Some(Self { bytes, start })
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write as _};

    use tempfile::NamedTempFile;

    use super::{Advice, MappedFile};

    #[expect(
        unsafe_code,
        reason = "the test owns its temporary file and never writes it while the map lives"
    )]
    fn mapped(bytes: &[u8]) -> MappedFile {
        let mut file = NamedTempFile::new().expect("the temp file is created");
        file.write_all(bytes)
            .expect("the fixture bytes are written");
        // SAFETY: the temporary file is not written or truncated while the map lives.
        unsafe { MappedFile::open(file.as_file()) }.expect("the fixture maps")
    }

    #[test]
    fn an_empty_range_has_no_span() {
        assert!(
            mapped(b"abcdef").span(2..2).is_none(),
            "an empty range selects no bytes"
        );
    }

    #[test]
    #[expect(
        clippy::reversed_empty_ranges,
        reason = "the inverted range is the input under test"
    )]
    fn an_inverted_range_has_no_span() {
        assert!(
            mapped(b"abcdef").span(4..2).is_none(),
            "start past end selects no bytes"
        );
    }

    #[test]
    fn a_range_past_the_end_has_no_span() {
        assert!(
            mapped(b"abcdef").span(3..7).is_none(),
            "one byte beyond the file is refused"
        );
    }

    #[test]
    fn a_range_inside_the_file_yields_its_bytes() {
        let file = mapped(b"abcdef");
        let span = file.span(1..4).expect("the range lies inside the file");
        assert_eq!(span.bytes(), b"bcd", "the span covers exactly its range");
        assert!(file.span(0..6).is_some(), "the whole file is a valid span");
        assert_eq!(span.range(), 1..4, "the range counts from the file start");
        assert_eq!(
            file.get(span.range()),
            Some(span.bytes()),
            "the range indexes the same bytes in the file"
        );
    }

    #[test]
    fn a_slice_counts_from_the_start_of_its_span() {
        let file = mapped(b"abcdef");
        let span = file.span(1..5).expect("the range lies inside the file");
        let inner = span
            .slice(1..3)
            .expect("the inner range lies inside the span");
        assert_eq!(inner.bytes(), b"cd", "the slice holds the inner bytes");
        assert_eq!(
            inner.range(),
            2..4,
            "the slice range counts from the file start"
        );
    }

    #[test]
    fn an_empty_or_outside_slice_is_none() {
        let file = mapped(b"abcdef");
        let span = file.span(1..5).expect("the range lies inside the file");
        assert!(span.slice(2..2).is_none(), "an empty slice has no span");
        assert!(
            span.slice(2..5).is_none(),
            "a slice past the span end has no span"
        );
    }

    #[test]
    fn advice_over_a_range_past_the_end_is_refused() {
        let error = mapped(b"abcdef")
            .advise(Advice::WillNeed, 3..7)
            .expect_err("one byte beyond the mapping is refused, not clamped");
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidInput,
            "the refusal names an invalid request"
        );
    }

    #[cfg(unix)]
    #[test]
    fn advice_over_an_empty_or_inverted_range_is_refused() {
        let file = mapped(b"abcdef");
        assert!(
            file.advise(Advice::Normal, 2..2).is_err(),
            "an empty range is refused"
        );
        #[expect(
            clippy::reversed_empty_ranges,
            reason = "the inverted range is the input under test"
        )]
        let inverted = 4..2;
        assert!(
            file.advise(Advice::Normal, inverted).is_err(),
            "an inverted range is refused"
        );
        assert!(
            file.issued().is_empty(),
            "a refused range reaches no madvise"
        );
    }

    #[cfg(unix)]
    #[test]
    fn every_advice_kind_is_accepted_over_a_range_inside_the_mapping() {
        let file = mapped(b"abcdef");
        let kinds = [
            Advice::Normal,
            Advice::Random,
            Advice::Sequential,
            Advice::WillNeed,
        ];
        for kind in kinds {
            file.advise(kind, 1..5)
                .expect("an in-range advice request succeeds");
        }
        let issued: Vec<memmap2::Advice> =
            file.issued().into_iter().map(|(kind, _)| kind).collect();
        assert_eq!(
            issued,
            [
                memmap2::Advice::Normal,
                memmap2::Advice::Random,
                memmap2::Advice::Sequential,
                memmap2::Advice::WillNeed,
            ],
            "each kind reaches the OS call as its own memmap2 advice, in order"
        );
    }
}
