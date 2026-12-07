use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Instant;
use std::{fs, io};

use clap::{Args, ValueEnum};
use mboxturbo::{
    CancelToken, Column, Compression, CsvExporter, DateBounds, Destination, DestinationKind,
    EmlExporter, Export, ExportSummary, Exporter, Filter, FormulaEscaping, IndexOrigin,
    IpcExporter, JsonlExporter, Mailbox, MboxExporter, MboxTurboError, Narrowing, Overwrite,
    ParquetExporter, Pipeline, Predicate, Progress,
};

use crate::input::open::open;
use crate::input::{dates, select};
use crate::process::failure::{Failure, signal_failure, stderr_failure, stdout_failure};
use crate::process::signals::Interrupts;
use crate::report::events::{self, Counts, File, Report, Start, Summary, Throttle};
use crate::report::progress::{self, Bar, Feedback};
use crate::report::stdio::{StderrWriter, StdoutWriter, WriteError};

const BATCH_SIZE: usize = 4096;
const STDOUT: &str = "-";

/// The arguments of `mboxturbo export`.
#[derive(Debug, Args)]
pub(crate) struct ExportArgs {
    /// Columns to write, comma-separated; `header:<Name>` selects any header [default: every
    /// column that needs no body parsing].
    #[arg(long, value_delimiter = ',', value_name = "NAME,...")]
    columns: Option<Vec<String>>,
    /// The output format.
    #[arg(long, value_enum)]
    format: Format,
    /// Keep the message index in this file instead of beside the mailbox.
    #[arg(long, value_name = "PATH")]
    index: Option<PathBuf>,
    /// The filters that narrow the export.
    #[command(flatten)]
    limits: Box<Limits>,
    /// The mbox file to export.
    mailbox: PathBuf,
    /// Where to write: a file, a directory for eml, or `-` for standard output.
    #[arg(short, long, value_name = "OUT")]
    output: PathBuf,
    /// Replace the output if it already exists.
    #[arg(long)]
    overwrite: bool,
    /// Messages to export: a 0-based position `N` or a half-open range `A..B`, comma-separated;
    /// repeatable [default: every message].
    #[arg(long, value_name = "SPEC")]
    select: Vec<String>,
    /// A file of selections, one SPEC per line; blank lines are ignored.
    #[arg(long, value_name = "FILE")]
    select_file: Option<PathBuf>,
}

/// The filters of `export` that decide by what a message holds rather than where it is.
#[derive(Debug, Args)]
struct Limits {
    /// Keep only messages dated at or after this moment: an RFC 3339 timestamp with an offset or
    /// a date `YYYY-MM-DD` (midnight UTC). Messages with no date are excluded.
    #[arg(long, value_name = "WHEN")]
    since: Option<Box<str>>,
    /// Keep only messages dated before this moment, in the same forms as `--since`. Messages
    /// with no date are excluded.
    #[arg(long, value_name = "WHEN")]
    until: Option<Box<str>>,
    /// A file holding the predicate in its JSON form, as for `--where`.
    #[arg(long, value_name = "PATH")]
    where_file: Option<PathBuf>,
    /// Keep only messages matching this predicate, given in its JSON form such as
    /// `{"op":"contains","header":"subject","value":"invoice"}`.
    #[arg(long = "where", value_name = "JSON", conflicts_with = "where_file")]
    where_json: Option<String>,
}

impl ExportArgs {
    const fn overwrite_policy(&self) -> Overwrite {
        if self.overwrite {
            Overwrite::Replace
        } else {
            Overwrite::Refuse
        }
    }
}

/// The output formats.
#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Format {
    /// An Arrow IPC stream.
    Arrow,
    /// Comma-separated values.
    Csv,
    /// One `.eml` file per message in a directory.
    Eml,
    /// One JSON object per line.
    Jsonl,
    /// A single mbox file.
    Mbox,
    /// A Parquet file.
    Parquet,
}

impl Format {
    fn exporter(self, messages: usize) -> Box<dyn Exporter> {
        match self {
            Self::Arrow => Box::new(IpcExporter::new()),
            Self::Csv => Box::new(CsvExporter::new(FormulaEscaping::default())),
            Self::Eml => Box::new(EmlExporter::new(messages)),
            Self::Jsonl => Box::new(JsonlExporter::new()),
            Self::Mbox => Box::new(MboxExporter::new()),
            Self::Parquet => Box::new(ParquetExporter::new(Compression::default())),
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Arrow => "arrow",
            Self::Csv => "csv",
            Self::Eml => "eml",
            Self::Jsonl => "jsonl",
            Self::Mbox => "mbox",
            Self::Parquet => "parquet",
        }
    }
}

struct Restrictions {
    bounds: DateBounds,
    filter: Option<Filter>,
    ranges: Vec<Range<usize>>,
}

impl Restrictions {
    fn narrowing(&self, args: &ExportArgs, mailbox: &Mailbox) -> Result<Narrowing<'_>, Failure> {
        let mut narrowing = Narrowing::new();
        if !self.bounds.is_unbounded() {
            narrowing = narrowing.dates(self.bounds);
        }
        if let Some(positions) = chosen_positions(args, &self.ranges, mailbox)? {
            narrowing = narrowing.positions(positions);
        }
        if let Some(filter) = &self.filter {
            narrowing = narrowing.filter(filter);
        }
        Ok(narrowing)
    }
}

struct Reported<'run> {
    args: &'run ExportArgs,
    count: usize,
    feedback: Feedback,
    origin: IndexOrigin,
    report: Report,
    undated: Option<usize>,
    watch: &'run Watch,
}

struct Watch {
    cancel: CancelToken,
    interrupts: Interrupts,
}

#[derive(Clone, Copy)]
struct Tick {
    counts: Counts,
    now: Instant,
}

struct Observer<'run> {
    bar: Option<Bar<StderrWriter>>,
    cancel: CancelToken,
    failure: &'run OnceLock<io::Error>,
    throttle: Option<Throttle>,
}

impl<'run> Observer<'run> {
    fn draw(&mut self, tick: Tick) {
        if let Some(bar) = &mut self.bar
            && bar.update(tick.counts, tick.now).is_err()
        {
            self.bar = None;
        }
    }

    fn emit(&mut self, tick: Tick) {
        self.emit_with(tick, events::progress);
    }

    fn emit_with(&mut self, tick: Tick, write: impl FnOnce(Counts) -> Result<(), WriteError>) {
        let Some(throttle) = &mut self.throttle else {
            return;
        };
        if !throttle.admit(tick.now) {
            return;
        }
        // An event only ever goes to standard output, so the stream need not be kept.
        if let Err(error) = write(tick.counts)
            && self.failure.set(error.source).is_ok()
        {
            self.cancel.cancel();
        }
    }

    fn new(
        reported: &Reported<'_>,
        failure: &'run OnceLock<io::Error>,
        cancel: CancelToken,
    ) -> Self {
        let now = Instant::now();
        Self {
            bar: reported
                .feedback
                .draws()
                .then(|| Bar::new(StderrWriter, now)),
            cancel,
            failure,
            throttle: (reported.report == Report::Events)
                .then(|| Throttle::new(events::PROGRESS_INTERVAL)),
        }
    }

    fn observe(&mut self, progress: Progress) {
        let tick = Tick {
            counts: Counts::from(progress),
            now: Instant::now(),
        };
        self.draw(tick);
        self.emit(tick);
    }
}

pub(crate) fn run(args: &ExportArgs, report: Report, feedback: Feedback) -> Result<(), Failure> {
    refuse_events_on_stdout(args, report)?;
    let cancel = CancelToken::new();
    let interrupts = Interrupts::watch(cancel.clone()).map_err(signal_failure)?;
    let watch = Watch { cancel, interrupts };
    let columns = columns(args.format, args.columns.as_deref())?;
    let destination = destination(args.format, &args.output)?;
    let restrictions = restrictions(args)?;
    let mailbox = open(&args.mailbox, args.index.as_deref(), report)?;
    let selected = restrictions
        .narrowing(args, &mailbox)?
        .select(&mailbox, Some(&watch.cancel))
        .map_err(|error| scan_failure(error, args, &watch))?;
    let pipeline = Pipeline::new(columns, BATCH_SIZE);
    let mut exporter = args.format.exporter(mailbox.len());
    let origin = mailbox.index_origin();
    let export = Export::new(&pipeline, &mailbox, destination)
        .cancel_token(watch.cancel.clone())
        .selection(selected.selection)
        .overwrite(args.overwrite_policy());
    let reported = Reported {
        args,
        count: selected.count,
        feedback,
        origin,
        report,
        undated: selected.excluded_undated,
        watch: &watch,
    };
    progress::note_origin(feedback, origin)?;
    run_export(export, &mut *exporter, &reported)
}

fn restrictions(args: &ExportArgs) -> Result<Restrictions, Failure> {
    Ok(Restrictions {
        ranges: select::parse_all(&args.select)?,
        bounds: dates::bounds(args.limits.since.as_deref(), args.limits.until.as_deref())?,
        filter: filter(args)?,
    })
}

fn refuse_events_on_stdout(args: &ExportArgs, report: Report) -> Result<(), Failure> {
    if report == Report::Events && args.output.as_os_str() == STDOUT {
        return Err(Failure::Usage(
            "--json cannot be used with `-o -`: standard output carries the events".to_owned(),
        ));
    }
    Ok(())
}

fn run_export(
    export: Export<'_>,
    exporter: &mut dyn Exporter,
    reported: &Reported<'_>,
) -> Result<(), Failure> {
    if reported.report == Report::Events {
        write_start(reported)?;
    }
    let failure = OnceLock::new();
    let mut observer = Observer::new(reported, &failure, reported.watch.cancel.clone());
    let result = export
        .on_progress(move |progress| observer.observe(progress))
        .commit(exporter);
    if reported.feedback.draws() {
        Bar::new(StderrWriter, Instant::now())
            .clear()
            .map_err(stderr_failure)?;
    }
    if let Some(write_failure) = progress_failure(failure) {
        return Err(write_failure);
    }
    let summary = result.map_err(|error| core_failure(error, &reported.watch.interrupts))?;
    finish(reported, &summary)
}

fn progress_failure(slot: OnceLock<io::Error>) -> Option<Failure> {
    slot.into_inner().map(stdout_failure)
}

fn write_start(reported: &Reported<'_>) -> Result<(), WriteError> {
    events::start(&Start {
        command: "export",
        format: reported.args.format.name(),
        mailbox: &reported.args.mailbox,
        output: &reported.args.output,
        selected: reported.count,
    })?;
    events::index(reported.origin)
}

fn core_failure(error: MboxTurboError, interrupts: &Interrupts) -> Failure {
    let signalled = interrupts
        .code()
        .filter(|_| matches!(error, MboxTurboError::Cancelled { .. }));
    match signalled {
        Some(code) => Failure::Interrupted {
            error: Box::new(error),
            code,
        },
        None => Failure::other(Box::new(error)),
    }
}

fn finish(reported: &Reported<'_>, summary: &ExportSummary) -> Result<(), Failure> {
    // Standard output is refused for `--json`, so an event run always committed a path; a text
    // run to standard output names it `-`.
    let path = summary.path.as_deref().unwrap_or(&reported.args.output);
    if reported.report == Report::Events {
        finish_events(reported, summary, path)?;
    }
    let line = progress::summary_line(summary, path, reported.undated);
    progress::print_summary(reported.feedback, &line).map_err(Failure::from)
}

fn finish_events(
    reported: &Reported<'_>,
    summary: &ExportSummary,
    path: &Path,
) -> Result<(), WriteError> {
    events::progress(Counts {
        bytes: summary.bytes,
        messages: summary.messages,
        total: summary.messages,
    })?;
    events::file(&File {
        bytes: summary.bytes,
        format: reported.args.format.name(),
        messages: summary.messages,
        path,
    })?;
    events::summary(&Summary {
        bytes: summary.bytes,
        elapsed: summary.elapsed,
        messages: summary.messages,
        path,
        excluded_undated: reported.undated,
    })
}

fn columns(format: Format, requested: Option<&[String]>) -> Result<Vec<Column>, Failure> {
    let whole = match format {
        Format::Eml => Some(vec![
            Column::Raw,
            Column::Position,
            Column::MessageId,
            Column::Date,
        ]),
        Format::Mbox => Some(vec![Column::Raw, Column::Position]),
        Format::Arrow | Format::Csv | Format::Jsonl | Format::Parquet => None,
    };
    if let Some(fixed) = whole {
        if requested.is_some() {
            return Err(Failure::Usage(format!(
                "--columns cannot be used with {}, which writes whole messages",
                format.name()
            )));
        }
        return Ok(fixed);
    }
    let Some(names) = requested else {
        return Ok(Column::defaults());
    };
    Column::parse_all(names).map_err(|error| Failure::Usage(error.to_string()))
}

fn streams(format: Format) -> bool {
    format
        .exporter(0)
        .accepts_destination_kind(DestinationKind::Stream)
}

fn destination(format: Format, output: &Path) -> Result<Destination, Failure> {
    if output.as_os_str() != STDOUT {
        return Ok(match format {
            Format::Eml => Destination::Directory(output.to_path_buf()),
            Format::Arrow | Format::Csv | Format::Jsonl | Format::Mbox | Format::Parquet => {
                Destination::File(output.to_path_buf())
            },
        });
    }
    if streams(format) {
        return Ok(Destination::Stream(Box::new(StdoutWriter)));
    }
    Err(Failure::Usage(format!(
        "{} output cannot be written to standard output, so `-o -` is not allowed",
        format.name()
    )))
}

fn scan_failure(error: MboxTurboError, args: &ExportArgs, watch: &Watch) -> Failure {
    let named = if let MboxTurboError::Cancelled { written, .. } = error {
        MboxTurboError::Cancelled {
            target: (args.output.as_os_str() != STDOUT).then(|| args.output.clone()),
            written,
        }
    } else {
        error
    };
    core_failure(named, &watch.interrupts)
}

fn filter(args: &ExportArgs) -> Result<Option<Filter>, Failure> {
    let text = match (&args.limits.where_json, &args.limits.where_file) {
        (Some(json), _) => json.clone(),
        (None, Some(path)) => fs::read_to_string(path).map_err(|source| {
            Failure::other(Box::new(MboxTurboError::Io {
                path: path.clone(),
                source,
            }))
        })?,
        (None, None) => return Ok(None),
    };
    let predicate = Predicate::from_json(&text).map_err(|error| Failure::other(Box::new(error)))?;
    Filter::new(&predicate)
        .map(Some)
        .map_err(|error| Failure::other(Box::new(error)))
}

fn chosen_positions(
    args: &ExportArgs,
    chosen: &[Range<usize>],
    mailbox: &Mailbox,
) -> Result<Option<Vec<usize>>, Failure> {
    if args.select.is_empty() && args.select_file.is_none() {
        return Ok(None);
    }
    // `select::positions` consumes its ranges while `Restrictions` keeps `chosen` for later calls.
    let mut ranges = chosen.to_vec();
    if let Some(path) = &args.select_file {
        ranges.extend(select_file(path)?);
        if ranges.is_empty() {
            return Err(Failure::Usage(format!(
                "{} selects no messages",
                path.display()
            )));
        }
    }
    Ok(Some(select::positions(ranges, mailbox.len())?))
}

fn select_file(path: &Path) -> Result<Vec<Range<usize>>, Failure> {
    let text = fs::read_to_string(path).map_err(|source| {
        Failure::other(Box::new(MboxTurboError::Io {
            path: path.to_path_buf(),
            source,
        }))
    })?;
    let lines: Vec<String> = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(str::to_owned)
        .collect();
    Ok(select::parse_all(&lines)?)
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::report::stdio::Stream;

    #[derive(Debug, Parser)]
    struct Line {
        #[command(flatten)]
        args: ExportArgs,
    }

    struct FullDisk;

    impl io::Write for FullDisk {
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            Err(io::Error::from_raw_os_error(28_i32))
        }
    }

    fn cancelled_failure(output: &str) -> Failure {
        let line = Line::try_parse_from(["export", "mail.mbox", "--format", "csv", "-o", output])
            .expect("the export arguments parse");
        let cancel = CancelToken::new();
        let interrupts = Interrupts::watch(cancel.clone()).expect("the signal handlers install");
        let watch = Watch { cancel, interrupts };
        let error = MboxTurboError::Cancelled {
            target: None,
            written: 0,
        };
        scan_failure(error, &line.args, &watch)
    }

    #[test]
    fn a_cancelled_scan_names_the_output_path() {
        let failure = cancelled_failure("out/mail.csv");
        let Failure::Core { error, .. } = failure else {
            panic!("a cancelled scan is a library failure, got {failure:?}");
        };
        assert!(
            matches!(
                &*error,
                MboxTurboError::Cancelled { target: Some(target), .. }
                    if target == Path::new("out/mail.csv")
            ),
            "the error names the -o target, got: {error:?}"
        );
    }

    #[test]
    fn a_cancelled_scan_names_a_stream_for_dash() {
        let failure = cancelled_failure("-");
        let Failure::Core { error, .. } = failure else {
            panic!("a cancelled scan is a library failure, got {failure:?}");
        };
        assert!(
            matches!(&*error, MboxTurboError::Cancelled { target: None, .. }),
            "the error names no target for -o -, got: {error:?}"
        );
    }

    #[test]
    fn a_progress_write_failure_keeps_its_raw_os_error() {
        let failure_slot = OnceLock::new();
        let mut observer = Observer {
            bar: None,
            cancel: CancelToken::new(),
            failure: &failure_slot,
            throttle: Some(Throttle::new(events::PROGRESS_INTERVAL)),
        };
        let counts = Counts {
            bytes: 0,
            messages: 0,
            total: 1,
        };
        let now = Instant::now();
        observer.emit_with(Tick { counts, now }, |_| {
            io::Write::write_all(&mut FullDisk, b"{}\n").map_err(|source| WriteError {
                source,
                stream: Stream::Stdout,
            })
        });
        let failure = progress_failure(failure_slot).expect("a failed write is recorded");
        let Failure::Core { error, .. } = failure else {
            panic!("a progress write failure is a library failure, got {failure:?}");
        };
        assert!(
            matches!(
                &*error,
                MboxTurboError::Io { source, .. } if source.raw_os_error() == Some(28_i32)
            ),
            "OWN-12: the error was rebuilt from its kind and lost raw_os_error, got: {error:?}"
        );
    }
}
