//! Where the parser's offsets land in a message's stored bytes.

use std::ops::Range;

use mail_parser::Source;

use crate::mapped_file::FileSpan;
use crate::message::fields::strip_separator;

/// How the parser's offsets map onto the entry's raw bytes: the parser saw the bytes after the
/// separator line, the entry keeps the line.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout {
    len: usize,
    shift: usize,
}

impl Layout {
    pub(crate) fn locate(&self, source: Source, parsed: Range<u32>) -> Option<Range<usize>> {
        if !matches!(source, Source::Raw) {
            return None;
        }
        let (Ok(first), Ok(last)) = (usize::try_from(parsed.start), usize::try_from(parsed.end))
        else {
            return None;
        };
        let begin = first.checked_add(self.shift)?;
        let finish = last.checked_add(self.shift)?;
        (begin <= finish && finish <= self.len).then_some(begin..finish)
    }

    pub(crate) fn new(raw: &[u8]) -> Self {
        Self {
            len: raw.len(),
            shift: raw.len().saturating_sub(strip_separator(raw).len()),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Placement<'mail> {
    layout: Layout,
    message: FileSpan<'mail>,
    source: Source,
}

impl<'mail> Placement<'mail> {
    pub(crate) fn locate(&self, parsed: Range<u32>) -> Option<FileSpan<'mail>> {
        let stored = self.layout.locate(self.source, parsed)?;
        self.message.slice(stored)
    }

    pub(crate) const fn message_bytes(&self) -> &'mail [u8] {
        self.message.bytes()
    }

    pub(crate) fn new(message: FileSpan<'mail>, source: Source) -> Self {
        Self {
            layout: Layout::new(message.bytes()),
            message,
            source,
        }
    }

    pub(crate) const fn with_source(self, source: Source) -> Self {
        Self { source, ..self }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WITH_FROM: &[u8] = b"From a@b Mon Jan  1 00:00:00 2024\nSubject: x\n\nbody\n";
    const WITHOUT_FROM: &[u8] = b"Subject: x\n\nbody\n";

    #[test]
    fn a_range_is_shifted_by_the_separator_line() {
        let layout = Layout::new(WITH_FROM);
        let shift = WITH_FROM.len() - WITHOUT_FROM.len();
        assert_eq!(
            layout.locate(Source::Raw, 12..16),
            Some(12 + shift..16 + shift),
            "the parser never saw the From line, so its offsets move past it"
        );
    }

    #[test]
    fn a_message_without_a_separator_line_is_not_shifted() {
        let layout = Layout::new(WITHOUT_FROM);
        assert_eq!(
            layout.locate(Source::Raw, 12..16),
            Some(12..16),
            "no From line means parser offsets are stored offsets"
        );
    }

    #[test]
    fn a_range_past_the_end_has_no_span() {
        let layout = Layout::new(WITH_FROM);
        let past_end = u32::try_from(WITHOUT_FROM.len()).expect("fixture length fits u32") + 1;
        assert_eq!(
            layout.locate(Source::Raw, 0..past_end),
            None,
            "the shifted end passes the stored length"
        );
    }

    #[test]
    fn an_inverted_range_has_no_span() {
        let layout = Layout::new(WITHOUT_FROM);
        let (start, end) = (8, 4);
        assert_eq!(
            layout.locate(Source::Raw, start..end),
            None,
            "a start after the end is not a span"
        );
    }

    #[test]
    fn decoded_bytes_have_no_span() {
        let layout = Layout::new(WITHOUT_FROM);
        assert_eq!(
            layout.locate(Source::Decoded(0), 0..4),
            None,
            "decoded offsets do not index the stored bytes"
        );
    }
}
