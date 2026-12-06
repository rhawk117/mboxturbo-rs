use std::fs::File;
use std::io;
use std::ops::{Deref, Range};

#[cfg(unix)]
use memmap2::Advice;
use memmap2::Mmap;

#[derive(Clone, Copy, Debug)]
pub(crate) struct FileSpan<'file> {
    bytes: &'file [u8],
    #[cfg(unix)]
    file: &'file MappedFile,
    #[cfg(unix)]
    start: usize,
}

#[derive(Debug)]
pub(crate) struct MappedFile {
    mmap: Mmap,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ReadAheadPattern {
    Normal,
    Sequential,
}

impl MappedFile {
    #[cfg(unix)]
    #[expect(
        clippy::disallowed_methods,
        reason = "the advice is advisory, so a refused request only costs speed and the later \
                  reads of the mapping are unaffected"
    )]
    pub(crate) fn advise(&self, pattern: ReadAheadPattern) {
        let advice = match pattern {
            ReadAheadPattern::Normal => Advice::Normal,
            ReadAheadPattern::Sequential => Advice::Sequential,
        };
        self.mmap.advise(advice).unwrap_or_default();
    }

    #[cfg(not(unix))]
    pub(crate) const fn advise(&self, _pattern: ReadAheadPattern) {}

    #[expect(
        unsafe_code,
        reason = "a read-only map is sound only while the file is neither written nor truncated, \
                  which the caller promises"
    )]
    pub(crate) unsafe fn open(file: &File) -> io::Result<Self> {
        // SAFETY: the caller promises the file is neither written nor truncated while the map
        // and every slice borrowed from it live.
        let mmap = unsafe { Mmap::map(file) }?;
        Ok(Self { mmap })
    }

    pub(crate) fn span(&self, byte_range: Range<usize>) -> Option<FileSpan<'_>> {
        #[cfg(unix)]
        let start = byte_range.start;
        let bytes = self
            .mmap
            .get(byte_range)
            .filter(|bytes| !bytes.is_empty())?;
        Some(FileSpan {
            bytes,
            #[cfg(unix)]
            file: self,
            #[cfg(unix)]
            start,
        })
    }
}

impl Deref for MappedFile {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.mmap
    }
}

impl<'file> FileSpan<'file> {
    pub(crate) const fn bytes(&self) -> &'file [u8] {
        self.bytes
    }

    #[cfg(unix)]
    #[expect(
        clippy::disallowed_methods,
        reason = "read-ahead is advisory, so a refused request only costs speed and the later \
                  reads of the mapping are unaffected"
    )]
    pub(crate) fn read_ahead(&self) {
        self.file
            .mmap
            .advise_range(Advice::WillNeed, self.start, self.bytes.len())
            .unwrap_or_default();
    }

    #[cfg(not(unix))]
    pub(crate) const fn read_ahead(&self) {}
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use tempfile::NamedTempFile;

    use super::MappedFile;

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
    }
}
