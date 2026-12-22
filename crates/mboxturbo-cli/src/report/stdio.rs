use std::io::{self, BufWriter, Write};
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

const CAPACITY: usize = 64 * 1024;

static STDIO: LazyLock<Mutex<Console<io::Stdout, io::Stderr>>> =
    LazyLock::new(|| Mutex::new(Console::new(io::stdout(), io::stderr(), CAPACITY)));

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Stream {
    Stderr,
    Stdout,
}

impl Stream {
    const fn failed(self, source: io::Error) -> WriteError {
        WriteError {
            source,
            stream: self,
        }
    }
}

#[derive(Debug)]
pub(crate) struct WriteError {
    pub source: io::Error,
    pub stream: Stream,
}

#[derive(Debug)]
pub(crate) struct Console<O: Write, E: Write> {
    err: BufWriter<E>,
    out: BufWriter<O>,
}

impl<O: Write, E: Write> Console<O, E> {
    pub(crate) fn flush_both_streams(&mut self) -> Result<(), WriteError> {
        let out = self.flush_out();
        let err = self.flush_err();
        out.and(err)
    }

    fn flush_err(&mut self) -> Result<(), WriteError> {
        self.err
            .flush()
            .map_err(|source| Stream::Stderr.failed(source))
    }

    fn flush_out(&mut self) -> Result<(), WriteError> {
        self.out
            .flush()
            .map_err(|source| Stream::Stdout.failed(source))
    }

    fn new(out: O, err: E, capacity: usize) -> Self {
        Self {
            err: BufWriter::with_capacity(capacity, err),
            out: BufWriter::with_capacity(capacity, out),
        }
    }

    pub(crate) fn write(&mut self, bytes: &[u8]) -> Result<(), WriteError> {
        self.out
            .write_all(bytes)
            .map_err(|source| Stream::Stdout.failed(source))
    }

    pub(crate) fn write_err(&mut self, bytes: &[u8]) -> Result<(), WriteError> {
        self.err
            .write_all(bytes)
            .map_err(|source| Stream::Stderr.failed(source))
    }

    pub(crate) fn write_err_unbuffered(&mut self, bytes: &[u8]) -> Result<(), WriteError> {
        self.write_err(bytes)?;
        self.flush_err()
    }

    pub(crate) fn write_unbuffered(&mut self, bytes: &[u8]) -> Result<(), WriteError> {
        self.write(bytes)?;
        self.flush_out()
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StderrWriter;

impl Write for StderrWriter {
    fn flush(&mut self) -> io::Result<()> {
        stdio().flush_err().map_err(|error| error.source)
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        stdio().write_err(buf).map_err(|error| error.source)?;
        Ok(buf.len())
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct StdoutWriter;

impl Write for StdoutWriter {
    fn flush(&mut self) -> io::Result<()> {
        stdio().flush_out().map_err(|error| error.source)
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        stdio().write(buf).map_err(|error| error.source)?;
        Ok(buf.len())
    }
}

fn stdio() -> MutexGuard<'static, Console<io::Stdout, io::Stderr>> {
    STDIO.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn flush_both_streams() -> Result<(), WriteError> {
    stdio().flush_both_streams()
}

pub(crate) fn write(bytes: &[u8]) -> Result<(), WriteError> {
    stdio().write(bytes)
}

pub(crate) fn write_err(bytes: &[u8]) -> Result<(), WriteError> {
    stdio().write_err(bytes)
}

pub(crate) fn write_err_unbuffered(bytes: &[u8]) -> Result<(), WriteError> {
    stdio().write_err_unbuffered(bytes)
}

pub(crate) fn write_unbuffered(bytes: &[u8]) -> Result<(), WriteError> {
    stdio().write_unbuffered(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Closed;

    impl Write for Closed {
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    fn console(capacity: usize) -> Console<Vec<u8>, Vec<u8>> {
        Console::new(Vec::new(), Vec::new(), capacity)
    }

    #[test]
    fn a_write_that_fits_is_held_until_drain() {
        let mut console = console(8);
        console.write(b"abc").expect("a vector accepts writes");
        assert!(console.out.get_ref().is_empty(), "3 of 8 bytes are held");
        console
            .flush_both_streams()
            .expect("a vector accepts writes");
        assert_eq!(
            console.out.get_ref(),
            b"abc",
            "flush_both_streams shows the held bytes"
        );
    }

    #[test]
    fn a_write_that_overflows_the_buffer_shows_what_was_held_and_holds_itself() {
        let mut console = console(8);
        console.write(b"abcdef").expect("a vector accepts writes");
        console.write(b"ghij").expect("a vector accepts writes");
        assert_eq!(
            console.out.get_ref(),
            b"abcdef",
            "6 + 4 bytes overflow 8: the first 6 are shown, the last 4 held"
        );
    }

    #[test]
    fn a_write_as_long_as_the_capacity_is_shown_at_once() {
        let mut console = console(4);
        console.write(b"abcd").expect("a vector accepts writes");
        assert_eq!(
            console.out.get_ref(),
            b"abcd",
            "4 bytes fill a 4-byte buffer"
        );
    }

    #[test]
    fn an_unbuffered_write_appears_after_the_bytes_held_before_it() {
        let mut console = console(64);
        console.write(b"held ").expect("a vector accepts writes");
        console
            .write_unbuffered(b"now")
            .expect("a vector accepts writes");
        assert_eq!(console.out.get_ref(), b"held now", "order is kept");
    }

    #[test]
    fn the_two_streams_are_buffered_apart() {
        let mut console = console(64);
        console.write(b"out").expect("a vector accepts writes");
        console
            .write_err_unbuffered(b"err")
            .expect("a vector accepts writes");
        assert_eq!(console.err.get_ref(), b"err", "stderr is shown");
        assert!(
            console.out.get_ref().is_empty(),
            "showing stderr leaves stdout held"
        );
    }

    #[test]
    fn drain_shows_stderr_even_when_stdout_is_closed() {
        let mut console = Console::new(Closed, Vec::new(), 64);
        console.write(b"lost").expect("the bytes are only held");
        console
            .write_err(b"failure")
            .expect("the bytes are only held");
        let error = console
            .flush_both_streams()
            .expect_err("a closed stdout fails the flush_both_streams");
        assert_eq!(error.stream, Stream::Stdout, "the failure names stdout");
        assert_eq!(console.err.get_ref(), b"failure", "stderr is still drained");
    }

    #[test]
    fn a_failed_write_names_the_stream_it_went_to() {
        let mut console = Console::new(Vec::new(), Closed, 64);
        let error = console
            .write_err_unbuffered(b"line")
            .expect_err("a closed stderr refuses the line");
        assert_eq!(error.stream, Stream::Stderr, "the failure names stderr");
    }
}
