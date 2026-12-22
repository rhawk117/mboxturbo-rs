use std::io;

use rayon::prelude::*;

use super::format::{IndexFileWriter, Layout};
use super::scan::{self, Parallelism};
use super::{BlockSize, date};
use crate::mailbox::Mapped;
use crate::mapped_file::Advice;
use crate::width::widen;

pub(crate) struct IndexBuild<'map> {
    block_size: BlockSize,
    parallelism: Parallelism,
    source: &'map Mapped,
}

// Resets to normal advice rather than restoring an earlier policy: the mapping has no other policy.
struct AdviseNormalOnDrop<'map>(&'map Mapped);

struct IndexedMessageStream<'sink> {
    carry: Option<usize>,
    contents: &'sink [u8],
    dates: Vec<Option<i64>>,
    parallelism: Parallelism,
    per_block: usize,
    starts: Vec<u64>,
    writer: IndexFileWriter<&'sink mut io::Cursor<Vec<u8>>>,
}

impl Drop for AdviseNormalOnDrop<'_> {
    #[expect(
        clippy::disallowed_methods,
        reason = "advice is a hint, so a refused request only costs speed and the later reads of \
                  the mapping are unaffected"
    )]
    fn drop(&mut self) {
        self.0
            .advise(Advice::Normal, 0..self.0.len())
            .unwrap_or_default();
    }
}

impl<'map> IndexBuild<'map> {
    pub(crate) const fn block_size(mut self, block_size: BlockSize) -> Self {
        self.block_size = block_size;
        self
    }

    #[expect(
        clippy::expect_used,
        reason = "the scanner's starts ascend below the mailbox length and a file the writer \
                  finished for the source's fingerprint has a header that parses for it; that is \
                  all the writer into a `Vec` refuses"
    )]
    pub(crate) fn encode(&self) -> (Vec<u8>, Layout) {
        let windows = scan::windows(self.source, self.parallelism);
        let bytes = self.stream(windows).expect("scanned starts encode");
        let layout = Layout::parse(&bytes, self.source.fingerprint())
            .expect("a freshly encoded header parses");
        (bytes, layout)
    }

    pub(crate) fn new(source: &'map Mapped) -> Self {
        let parallelism = if rayon::current_thread_index().is_some() {
            Parallelism::Sequential
        } else {
            Parallelism::Parallel
        };
        Self {
            block_size: BlockSize::default(),
            parallelism,
            source,
        }
    }

    #[cfg(test)]
    pub(crate) const fn parallelism(mut self, parallelism: Parallelism) -> Self {
        self.parallelism = parallelism;
        self
    }

    fn stream<I>(&self, windows: I) -> io::Result<Vec<u8>>
    where
        I: IntoIterator<Item = Vec<usize>>,
    {
        let _advise_normal_when_the_build_ends =
            AdviseNormalOnDrop::sequential_until_dropped(self.source);
        let mut sink = io::Cursor::new(Vec::new());
        let writer = IndexFileWriter::new(&mut sink, self.source.fingerprint(), self.block_size)?;
        let mut stream = IndexedMessageStream {
            carry: None,
            contents: self.source,
            dates: Vec::new(),
            parallelism: self.parallelism,
            per_block: self.block_size.entries(),
            starts: Vec::new(),
            writer,
        };
        for window in windows {
            stream.feed(window)?;
        }
        stream.flush_final_block()?;
        Ok(sink.into_inner())
    }
}

impl<'map> AdviseNormalOnDrop<'map> {
    #[expect(
        clippy::disallowed_methods,
        reason = "advice is a hint, so a refused request only costs speed and the later reads of \
                  the mapping are unaffected"
    )]
    fn sequential_until_dropped(source: &'map Mapped) -> Self {
        source
            .advise(Advice::Sequential, 0..source.len())
            .unwrap_or_default();
        Self(source)
    }
}

impl IndexedMessageStream<'_> {
    fn feed(&mut self, window: Vec<usize>) -> io::Result<()> {
        let run: Vec<usize> = self.carry.take().into_iter().chain(window).collect();
        let Some((&last, head)) = run.split_last() else {
            return Ok(());
        };
        self.dates
            .extend(dates_before_last(self.contents, &run, self.parallelism)?);
        self.starts.extend(head.iter().map(|&start| widen(start)));
        self.carry = Some(last);
        self.flush_full()
    }

    fn flush_final_block(mut self) -> io::Result<()> {
        if let Some(last) = self.carry.take() {
            self.dates
                .push(message_date(self.contents, last, self.contents.len())?);
            self.starts.push(widen(last));
        }
        self.flush_full()?;
        if !self.starts.is_empty() {
            self.writer.push(&self.starts, &self.dates)?;
        }
        self.writer.seal().map(|_count| ())
    }

    fn flush_full(&mut self) -> io::Result<()> {
        let starts = self.starts.chunks_exact(self.per_block);
        let dates = self.dates.chunks_exact(self.per_block);
        let full = self.starts.len().saturating_sub(starts.remainder().len());
        for (block_starts, block_dates) in starts.zip(dates) {
            self.writer.push(block_starts, block_dates)?;
        }
        self.starts.drain(..full).for_each(drop);
        self.dates.drain(..full).for_each(drop);
        Ok(())
    }
}

fn dates_before_last(
    contents: &[u8],
    run: &[usize],
    parallelism: Parallelism,
) -> io::Result<Vec<Option<i64>>> {
    let date = |(&start, &end): (&usize, &usize)| message_date(contents, start, end);
    match parallelism {
        Parallelism::Parallel => run
            .par_iter()
            .zip(run.par_iter().skip(1))
            .map(date)
            .collect(),
        Parallelism::Sequential => run.iter().zip(run.iter().skip(1)).map(date).collect(),
    }
}

fn message_date(contents: &[u8], start: usize, end: usize) -> io::Result<Option<i64>> {
    contents
        .get(start..end)
        .map(date::extract)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "a message starts past the end"))
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::{fs, io, iter, thread};

    use tempfile::TempDir;

    use super::super::codec::DateLookup;
    use super::super::tests::dated_mailbox;
    use super::super::{date, format};
    use super::scan::{self, Parallelism};
    use super::{BlockSize, IndexBuild, IndexFileWriter};
    use crate::index::Fingerprint;
    use crate::mailbox::Mapped;
    use crate::test_open;
    use crate::width::widen;

    fn mapped(dir: &TempDir, contents: &[u8]) -> Mapped {
        let path = dir.path().join("mbox");
        fs::write(&path, contents).expect("the fixture mailbox is written");
        let file = File::open(&path).expect("the fixture mailbox reopens");
        Mapped::new(test_open::map(&file), None)
    }

    fn reference(contents: &[u8], fingerprint: Fingerprint, block_size: BlockSize) -> Vec<u8> {
        let starts = scan::find_message_starts(contents);
        let dates: Vec<Option<i64>> = starts
            .iter()
            .enumerate()
            .map(|(position, &start)| {
                let end = starts
                    .get(position.saturating_add(1))
                    .copied()
                    .unwrap_or(contents.len());
                date::extract(&contents[start..end])
            })
            .collect();
        let wide: Vec<u64> = starts.iter().map(|&start| widen(start)).collect();
        IndexFileWriter::in_memory(fingerprint, block_size)
            .and_then(|writer| writer.encode(&wide, &dates))
            .map(io::Cursor::into_inner)
            .expect("the reference encodes")
    }

    #[test]
    fn a_build_over_forced_small_windows_matches_the_whole_vector_encoding() {
        let contents = dated_mailbox(10_000);
        let dir = TempDir::new().expect("a temporary directory is created");
        let source = mapped(&dir, &contents);
        let fingerprint = source.fingerprint();
        for (segment, per_window, shift) in [(4096, 1, 8), (999, 3, 8), (50_000, 2, 5), (1, 7, 1)] {
            let block_size = BlockSize::from_shift(shift).expect("shift is within the range");
            let windows = scan::windows_of_geometry(
                &contents,
                scan::Geometry::new(segment, per_window),
                Parallelism::Parallel,
            );
            let streamed = IndexBuild::new(&source)
                .block_size(block_size)
                .parallelism(Parallelism::Parallel)
                .stream(windows)
                .expect("the streaming build encodes");
            assert_eq!(
                streamed,
                reference(&contents, fingerprint, block_size),
                "segment {segment} x {per_window} windows at shift {shift} equals the reference"
            );
        }
    }

    #[test]
    fn a_block_straddling_a_window_boundary_decodes_to_the_per_position_spans() {
        let contents = dated_mailbox(10_000);
        let dir = TempDir::new().expect("a temporary directory is created");
        let source = mapped(&dir, &contents);
        let fingerprint = source.fingerprint();
        let windows = scan::windows_of_geometry(
            &contents,
            scan::Geometry::new(3000, 1),
            Parallelism::Parallel,
        );
        let bytes = IndexBuild::new(&source)
            .parallelism(Parallelism::Parallel)
            .stream(windows)
            .expect("the build encodes");
        let layout = format::Layout::parse(&bytes, fingerprint).expect("the header parses");
        let starts = scan::find_message_starts(&contents);
        for position in 0..starts.len() {
            let span = layout
                .span(&bytes, position)
                .expect("every position has a span");
            let end = starts
                .get(position.saturating_add(1))
                .copied()
                .unwrap_or(contents.len());
            assert_eq!(
                span,
                starts[position]..end,
                "position {position} decodes its span"
            );
        }
    }

    #[test]
    fn every_streamed_date_equals_the_extractor_including_the_last_message_of_each_window() {
        let contents = dated_mailbox(10_000);
        let dir = TempDir::new().expect("a temporary directory is created");
        let source = mapped(&dir, &contents);
        let fingerprint = source.fingerprint();
        let windows: Vec<Vec<usize>> = scan::windows_of_geometry(
            &contents,
            scan::Geometry::new(3000, 1),
            Parallelism::Parallel,
        )
        .collect();
        let bytes = IndexBuild::new(&source)
            .parallelism(Parallelism::Parallel)
            .stream(windows)
            .expect("the build encodes");
        let layout = format::Layout::parse(&bytes, fingerprint).expect("the header parses");
        let starts = scan::find_message_starts(&contents);
        for position in 0..starts.len() {
            let end = starts.get(position.saturating_add(1)).copied();
            let message = &contents[starts[position]..end.unwrap_or(contents.len())];
            assert_eq!(
                layout.date(&bytes, position),
                DateLookup::from(date::extract(message)),
                "position {position} carries the extractor's date"
            );
        }
    }

    #[test]
    fn an_empty_mailbox_streams_to_the_reference_empty_index() {
        let dir = TempDir::new().expect("a temporary directory is created");
        let source = mapped(&dir, b"");
        let fingerprint = source.fingerprint();
        let streamed = IndexBuild::new(&source)
            .parallelism(Parallelism::Parallel)
            .stream(scan::windows(b"", Parallelism::Parallel))
            .expect("an empty mailbox encodes");
        assert_eq!(
            streamed,
            reference(b"", fingerprint, BlockSize::default()),
            "no messages yield the reference empty file"
        );
    }

    #[test]
    fn a_start_past_the_end_of_the_mailbox_is_invalid_data() {
        let contents = dated_mailbox(10);
        let dir = TempDir::new().expect("a temporary directory is created");
        let source = mapped(&dir, &contents);
        let error = IndexBuild::new(&source)
            .parallelism(Parallelism::Sequential)
            .stream([vec![contents.len() + 1]])
            .expect_err("a start past the end cannot be dated");
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "the out-of-range start is reported as invalid data"
        );
    }

    fn panicking_windows() -> impl Iterator<Item = Vec<usize>> {
        iter::once(vec![0]).chain(iter::from_fn(|| {
            panic!("the window source fails mid-stream")
        }))
    }

    #[cfg(unix)]
    #[test]
    fn a_build_that_panics_mid_stream_still_ends_with_normal_advice() {
        let contents = dated_mailbox(10);
        let dir = TempDir::new().expect("a temporary directory is created");
        let source = mapped(&dir, &contents);
        let outcome = thread::scope(|scope| {
            scope
                .spawn(|| {
                    IndexBuild::new(&source)
                        .parallelism(Parallelism::Sequential)
                        .stream(panicking_windows())
                })
                .join()
        });
        assert!(outcome.is_err(), "the build thread panicked");
        let issued = source.issued();
        assert_eq!(
            issued.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
            [memmap2::Advice::Sequential, memmap2::Advice::Normal],
            "sequential advice is followed by normal advice even after a panic"
        );
        assert_eq!(
            issued.last().map(|(_, range)| range.clone()),
            Some(0..contents.len()),
            "the closing advice covers the whole mapping"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_build_that_fails_mid_stream_still_ends_with_normal_advice() {
        let contents = dated_mailbox(10);
        let dir = TempDir::new().expect("a temporary directory is created");
        let source = mapped(&dir, &contents);
        let error = IndexBuild::new(&source)
            .parallelism(Parallelism::Sequential)
            .stream([vec![0], vec![contents.len() + 1]])
            .expect_err("a start past the end fails the build partway");
        assert_eq!(
            error.kind(),
            io::ErrorKind::InvalidData,
            "the build failed after the sequential advice was issued"
        );
        let issued = source.issued();
        assert_eq!(
            issued.iter().map(|(kind, _)| *kind).collect::<Vec<_>>(),
            [memmap2::Advice::Sequential, memmap2::Advice::Normal],
            "sequential advice is followed by normal advice after a failed build"
        );
        assert_eq!(
            issued.last().map(|(_, range)| range.clone()),
            Some(0..contents.len()),
            "the closing advice covers the whole mapping"
        );
    }
}
