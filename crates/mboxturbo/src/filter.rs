//! A pass over a mailbox that keeps the messages whose headers satisfy a [`Predicate`].

mod predicates;

use std::borrow::Cow;
use std::ops::Range;
#[cfg(feature = "test-probes")]
use std::sync::atomic::{AtomicU64, Ordering};

use mboxturbo_headers::{AuthMethod, TrustSet};
use regex::{Regex, RegexBuilder};

pub use self::predicates::{Predicate, VerdictMethod};
use crate::error::{MboxTurboError, PredicateFault};
use crate::export::CancelToken;
use crate::mailbox::selection::checked_positions;
pub use crate::mailbox::{DateBounds, Selection};
use crate::mailbox::{DateRange, Mailbox};
use crate::message::fields::{raw_headers, unfold};
#[cfg(test)]
use crate::pipeline::Probe;
use crate::pipeline::scoped::{Run, Schedule, run_ordered};
use crate::structured::verdict::{AUTHENTICATION_RESULTS, RECEIVED, decide_results, verdict_is};
#[cfg(feature = "test-probes")]
use crate::width::widen;

const REGEX_SIZE_LIMIT: usize = 1 << 20;

const SCAN_CHUNK: usize = 4096;

type Header<'bytes> = (&'bytes [u8], &'bytes [u8]);

#[derive(Debug, Clone, Copy)]
pub(crate) enum Compare {
    Contains,
    Equals,
    StartsWith,
}

#[derive(Debug)]
pub(crate) enum Compiled {
    All(Vec<Self>),
    Any(Vec<Self>),
    Exists(String),
    Negated(Box<Self>),
    Pattern {
        header: String,
        regex: Regex,
    },
    Text {
        compare: Compare,
        header: String,
        value: String,
    },
    Verdict {
        method: AuthMethod<'static>,
        word: String,
    },
}

/// Keeps the messages of a mailbox whose headers satisfy a predicate.
///
/// Only the headers the predicate names are read, plus `Authentication-Results` and `Received`
/// when it holds a [`Predicate::Verdict`]; the rest of each message is not parsed.
#[derive(Debug)]
pub struct Filter {
    #[cfg(feature = "test-probes")]
    collected: AtomicU64,
    compiled: Compiled,
    names: Vec<String>,
    #[cfg(test)]
    probe: Option<Box<dyn Probe>>,
    trust: Option<TrustSet>,
}

impl Compiled {
    pub(crate) fn build(predicate: &Predicate, path: &str) -> Result<Self, MboxTurboError> {
        match predicate {
            Predicate::And { args } => Self::conjunction(args, path),
            Predicate::Contains { header, value } => Ok(text(Compare::Contains, header, value)),
            Predicate::Equals { header, value } => Ok(text(Compare::Equals, header, value)),
            Predicate::Exists { header } => Ok(Self::Exists(header.clone())),
            Predicate::Not { arg } => Self::build(arg, &join(path, "not")).map(Self::negate),
            Predicate::Or { args } => list("or", args, path).map(Self::Any),
            Predicate::Regex { header, pattern } => Ok(Self::Pattern {
                header: header.clone(),
                regex: compile(pattern, &join(path, "regex"))?,
            }),
            Predicate::StartsWith { header, value } => Ok(text(Compare::StartsWith, header, value)),
            Predicate::Verdict { method, equals } => Ok(Self::Verdict {
                method: method.auth_method(),
                word: equals.clone(),
            }),
        }
    }

    fn conjunction(args: &[Predicate], path: &str) -> Result<Self, MboxTurboError> {
        list("and", args, path).map(Self::All)
    }

    fn holds(&self, headers: &[Header<'_>], trust: Option<&TrustSet>) -> bool {
        match self {
            Self::All(parts) => parts.iter().all(|part| part.holds(headers, trust)),
            Self::Any(parts) => parts.iter().any(|part| part.holds(headers, trust)),
            Self::Text {
                compare,
                header,
                value,
            } => values(headers, header).any(|text| compare.holds(&text, value)),
            Self::Exists(header) => values(headers, header).next().is_some(),
            Self::Negated(part) => !part.holds(headers, trust),
            Self::Pattern { header, regex } => {
                values(headers, header).any(|text| regex.is_match(&text))
            },
            Self::Verdict { method, word } => {
                trust.is_some()
                    && verdict_is(
                        &decide_results(headers.iter().copied(), trust),
                        method,
                        word,
                    )
            },
        }
    }

    fn negate(part: Self) -> Self {
        Self::Negated(Box::new(part))
    }
}

impl Compare {
    fn holds(self, text: &str, operand: &str) -> bool {
        match self {
            Self::Contains => text.contains(operand),
            Self::Equals => text == operand,
            Self::StartsWith => text.starts_with(operand),
        }
    }
}

impl Filter {
    /// A filter for the conjunction of `predicates`, with no trust set, built without copying them.
    ///
    /// It selects what a [`Filter::new`] of [`Predicate::and`] over the same predicates selects.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::InvalidPredicate`] when `predicates` is empty or any predicate is
    /// invalid, with the path [`Predicate::and`] reports. A single predicate is compiled on its
    /// own, so its error path carries no `and[0]` prefix.
    pub fn all(predicates: &[Predicate]) -> Result<Self, MboxTurboError> {
        let mut names = Vec::new();
        for predicate in predicates {
            collect_names(predicate, &mut names);
        }
        let compiled = match predicates {
            [only] => Compiled::build(only, "")?,
            _ => Compiled::conjunction(predicates, "")?,
        };
        Ok(Self::compiled(compiled, names))
    }

    const fn compiled(compiled: Compiled, names: Vec<String>) -> Self {
        Self {
            #[cfg(feature = "test-probes")]
            collected: AtomicU64::new(0),
            compiled,
            names,
            #[cfg(test)]
            probe: None,
            trust: None,
        }
    }

    /// The number of header values handed to the predicate across every pass so far.
    ///
    /// A predicate naming only `Subject` collects one value per message that has the header
    /// and none from `Received` or `Authentication-Results`. This is a test probe and not part
    /// of the stable API.
    #[cfg(feature = "test-probes")]
    #[doc(hidden)]
    #[must_use]
    pub fn headers_collected(&self) -> u64 {
        self.collected.load(Ordering::Relaxed)
    }

    fn matches(&self, message: &[u8]) -> bool {
        let headers: Vec<Header<'_>> = raw_headers(message)
            .filter(|&(name, _)| {
                self.names
                    .iter()
                    .any(|wanted| name.eq_ignore_ascii_case(wanted.as_bytes()))
            })
            .collect();
        #[cfg(feature = "test-probes")]
        let _previous = self
            .collected
            .fetch_add(widen(headers.len()), Ordering::Relaxed);
        self.compiled.holds(&headers, self.trust.as_ref())
    }

    pub(crate) fn matching(
        &self,
        run: Run<'_>,
        candidates: Selection,
    ) -> Result<Vec<usize>, MboxTurboError> {
        let plan = candidates.plan(run.mailbox().len())?;
        let schedule = Schedule::new(plan, run, SCAN_CHUNK);
        let mut matched = Vec::new();
        run_ordered(
            schedule,
            &|ranges| self.scan(run, ranges),
            &mut |found: Vec<usize>| {
                matched.extend(found);
                Ok(0)
            },
        )?;
        Ok(matched)
    }

    /// A filter for `predicate`, with no trust set.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::InvalidPredicate`] when `predicate` has an empty `and` or `or` or a
    /// pattern that does not compile.
    pub fn new(predicate: &Predicate) -> Result<Self, MboxTurboError> {
        let mut names = Vec::new();
        collect_names(predicate, &mut names);
        let compiled = Compiled::build(predicate, "")?;
        Ok(Self::compiled(compiled, names))
    }

    fn scan(&self, run: Run<'_>, ranges: &[Range<usize>]) -> Result<Vec<usize>, MboxTurboError> {
        check_cancelled(run.cancel())?;
        #[cfg(test)]
        if let Some(probe) = &self.probe {
            probe.started(ranges);
        }
        run.mailbox().read_unchanged(|mailbox| {
            let found = ranges
                .iter()
                .flat_map(|range| mailbox.rows(range.clone()))
                .filter(|row| self.matches(row.bytes()))
                .map(|row| row.position())
                .collect();
            #[cfg(test)]
            if let Some(probe) = &self.probe {
                probe.read(ranges);
            }
            found
        })
    }

    /// This filter deciding verdicts by `trust`.
    #[must_use]
    pub fn trust(mut self, trust: TrustSet) -> Self {
        self.trust = Some(trust);
        self
    }
}

/// What narrows a mailbox: positions, then date bounds, then a [`Filter`].
///
/// Each step scans only what the steps before it kept, so a filter reads the headers of the
/// remaining candidates alone.
#[derive(Debug, Clone, Default)]
#[must_use]
pub struct Narrowing<'filter> {
    dates: DateBounds,
    filter: Option<&'filter Filter>,
    positions: Vec<Vec<usize>>,
}

/// The messages [`Narrowing::select`] kept.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Narrowed {
    /// How many positions `selection` yields.
    pub count: usize,
    /// The undated messages among the candidates the date step looked at; `None` when neither
    /// bound was given.
    pub excluded_undated: Option<usize>,
    /// [`Selection::All`] when nothing narrows; otherwise [`Selection::Positions`], ascending
    /// and without repeats.
    pub selection: Selection,
}

impl Narrowed {
    /// `None` when every message is kept; otherwise the kept positions, ascending, each once.
    #[must_use]
    pub fn into_positions(self) -> Option<Vec<usize>> {
        match self.selection {
            Selection::All => None,
            Selection::Positions(positions) => Some(positions),
            // `select` never yields ranges, but `Selection` is matched exhaustively in core.
            Selection::Ranges(ranges) => {
                let mut positions: Vec<usize> = ranges.into_iter().flatten().collect();
                positions.sort_unstable();
                positions.dedup();
                Some(positions)
            },
        }
    }
}

impl<'filter> Narrowing<'filter> {
    fn dated(dates: DateBounds, mailbox: &Mailbox, kept: Option<&[usize]>) -> DateRange {
        kept.map_or_else(
            || mailbox.dates_among(0..mailbox.len(), dates),
            |positions| mailbox.dates_among(positions.iter().copied(), dates),
        )
    }

    /// This narrowing keeping only the messages whose index date `bounds` admit. A message with
    /// no index date is dropped once either bound is given.
    pub const fn dates(mut self, bounds: DateBounds) -> Self {
        self.dates = bounds;
        self
    }

    /// This narrowing keeping only the messages that satisfy `filter`.
    pub const fn filter(mut self, filter: &'filter Filter) -> Self {
        self.filter = Some(filter);
        self
    }

    fn intersected(
        lists: Vec<Vec<usize>>,
        len: usize,
    ) -> Result<Option<Vec<usize>>, MboxTurboError> {
        let mut kept: Option<Vec<usize>> = None;
        for given in lists {
            let checked = checked_positions(given, len)?;
            kept = Some(match kept {
                Some(rows) => rows
                    .into_iter()
                    .filter(|row| checked.binary_search(row).is_ok())
                    .collect(),
                None => checked,
            });
        }
        Ok(kept)
    }

    /// A narrowing that keeps every message.
    pub const fn new() -> Self {
        Self {
            dates: DateBounds::new(None, None),
            filter: None,
            positions: Vec::new(),
        }
    }

    /// This narrowing starting from `positions`, in any order, repeats allowed.
    ///
    /// Calling this again keeps only the positions present in every call, so the result is
    /// their intersection in ascending order. [`Narrowing::select`] checks every call's
    /// positions against the mailbox, whatever the intersection holds.
    pub fn positions(mut self, positions: Vec<usize>) -> Self {
        self.positions.push(positions);
        self
    }

    /// The messages of `mailbox` that pass the positions, then the date bounds, then the filter.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::PositionOutOfRange`] for the first given position at or past the
    /// mailbox length, in the order given (calls to [`Narrowing::positions`] checked in turn) and
    /// before the bounds are applied; [`MboxTurboError::Cancelled`], with no target and nothing
    /// written, when `cancel` is cancelled at the start, after the date step, or between scan
    /// chunks; [`MboxTurboError::MailboxChanged`] when the mailbox file changed since it was
    /// opened, checked before and after each scan chunk reads the messages.
    pub fn select(
        self,
        mailbox: &Mailbox,
        cancel: Option<&CancelToken>,
    ) -> Result<Narrowed, MboxTurboError> {
        check_cancelled(cancel)?;
        let mut kept = Self::intersected(self.positions, mailbox.len())?;
        let mut excluded_undated = None;
        if !self.dates.is_unbounded() {
            let range = Self::dated(self.dates, mailbox, kept.as_deref());
            excluded_undated = Some(range.undated);
            kept = Some(range.positions);
        }
        check_cancelled(cancel)?;
        if let Some(filter) = self.filter {
            let candidates = kept.map_or(Selection::All, Selection::Positions);
            kept = Some(filter.matching(Run::new(cancel, mailbox), candidates)?);
        }
        let (count, selection) = kept.map_or((mailbox.len(), Selection::All), |positions| {
            (positions.len(), Selection::Positions(positions))
        });
        Ok(Narrowed {
            count,
            excluded_undated,
            selection,
        })
    }
}

fn check_cancelled(cancel: Option<&CancelToken>) -> Result<(), MboxTurboError> {
    if cancel.is_some_and(CancelToken::is_cancelled) {
        return Err(MboxTurboError::Cancelled {
            target: None,
            written: 0,
        });
    }
    Ok(())
}

fn list(operator: &str, args: &[Predicate], path: &str) -> Result<Vec<Compiled>, MboxTurboError> {
    let own = join(path, operator);
    if args.is_empty() {
        return Err(MboxTurboError::InvalidPredicate {
            path: own,
            fault: Box::new(PredicateFault::EmptyList),
        });
    }
    args.iter()
        .enumerate()
        .map(|(index, arg)| Compiled::build(arg, &format!("{own}[{index}]")))
        .collect()
}

fn compile(pattern: &str, path: &str) -> Result<Regex, MboxTurboError> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dfa_size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|source| MboxTurboError::InvalidPredicate {
            path: path.to_owned(),
            fault: Box::new(PredicateFault::Regex {
                pattern: pattern.to_owned(),
                source,
            }),
        })
}

fn collect_names(predicate: &Predicate, names: &mut Vec<String>) {
    match predicate {
        Predicate::And { args } | Predicate::Or { args } => {
            for arg in args {
                collect_names(arg, names);
            }
        },
        Predicate::Contains { header, .. }
        | Predicate::Equals { header, .. }
        | Predicate::Exists { header }
        | Predicate::Regex { header, .. }
        | Predicate::StartsWith { header, .. } => add_name(header, names),
        Predicate::Not { arg } => collect_names(arg, names),
        Predicate::Verdict { .. } => {
            add_name(AUTHENTICATION_RESULTS, names);
            add_name(RECEIVED, names);
        },
    }
}

fn add_name(name: &str, names: &mut Vec<String>) {
    let lower = name.to_ascii_lowercase();
    if !names.contains(&lower) {
        names.push(lower);
    }
}

fn join(path: &str, segment: &str) -> String {
    if path.is_empty() {
        segment.to_owned()
    } else {
        format!("{path}.{segment}")
    }
}

fn text(compare: Compare, header: &str, value: &str) -> Compiled {
    Compiled::Text {
        compare,
        header: header.to_owned(),
        value: value.to_owned(),
    }
}

fn values<'bytes>(
    headers: &'bytes [Header<'bytes>],
    name: &'bytes str,
) -> impl Iterator<Item = Cow<'bytes, str>> {
    headers
        .iter()
        .filter(move |(candidate, _)| candidate.eq_ignore_ascii_case(name.as_bytes()))
        .map(|&(_, value)| unfold(String::from_utf8_lossy(value)))
}

#[cfg(test)]
mod tests {
    use std::fs::{self, OpenOptions};
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::ops::Range;
    use std::path::{Path, PathBuf};
    use std::sync::mpsc::{self, Sender};
    use std::thread;
    use std::time::Duration;

    use tempfile::NamedTempFile;

    use super::{Filter, Narrowed, Narrowing, Predicate, SCAN_CHUNK, Selection};
    use crate::error::{MailboxChange, MboxTurboError};
    use crate::export::CancelToken;
    use crate::mailbox::Mailbox;
    use crate::pipeline::Probe;
    use crate::test_open;
    use crate::width::widen;

    const MESSAGES: usize = SCAN_CHUNK + 100;

    #[derive(Clone, Copy, Debug)]
    enum Change {
        RewriteKeepingTheModificationTime,
        RewriteWhileRead,
        TruncateToTheFirstWindow,
    }

    #[derive(Debug)]
    struct OnSecondWindow {
        change: Change,
        path: PathBuf,
    }

    impl Probe for OnSecondWindow {
        fn read(&self, ranges: &[Range<usize>]) {
            if second_window(ranges) && matches!(self.change, Change::RewriteWhileRead) {
                drop(overwrite_last_body(&self.path));
            }
        }

        fn started(&self, ranges: &[Range<usize>]) {
            if !second_window(ranges) {
                return;
            }
            match self.change {
                Change::RewriteKeepingTheModificationTime => {
                    rewrite_keeping_the_modification_time(&self.path);
                },
                Change::RewriteWhileRead => {},
                Change::TruncateToTheFirstWindow => truncate_to_the_first_window(&self.path),
            }
        }
    }

    #[derive(Debug)]
    struct CancelAfterFirstWindow {
        started: Sender<()>,
        token: CancelToken,
    }

    impl Probe for CancelAfterFirstWindow {
        fn read(&self, _ranges: &[Range<usize>]) {
            self.token.cancel();
        }

        fn started(&self, _ranges: &[Range<usize>]) {
            self.started
                .send(())
                .expect("the test still holds the receiver");
        }
    }

    fn message(index: usize) -> String {
        format!("From x Mon Jan  1 00:00:00 2024\nSubject: s{index:04}\n\nb\n")
    }

    fn fixture() -> (NamedTempFile, Mailbox) {
        let mut file = NamedTempFile::new().expect("temp file is created");
        for index in 0..MESSAGES {
            file.write_all(message(index).as_bytes())
                .expect("fixture mbox is written");
        }
        let mailbox = test_open::open(file.path()).expect("fixture mbox opens");
        // Coarse filesystem clocks would otherwise stamp the change in the same tick as the open.
        thread::sleep(Duration::from_millis(50));
        (file, mailbox)
    }

    // Same length, so no read can run past the end of the mapping.
    fn overwrite_last_body(path: &Path) -> fs::File {
        let body = MESSAGES.saturating_mul(message(0).len()).saturating_sub(2);
        let mut file = OpenOptions::new()
            .write(true)
            .open(path)
            .expect("fixture mbox opens for writing");
        let _position = file
            .seek(SeekFrom::Start(widen(body)))
            .expect("the body byte of the last message exists");
        file.write_all(b"c")
            .expect("the same-length write lands in place");
        file
    }

    fn rewrite_keeping_the_modification_time(path: &Path) {
        let original = fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .expect("fixture mbox has a modification time");
        overwrite_last_body(path)
            .set_modified(original)
            .expect("the modification time is restored");
    }

    fn second_window(ranges: &[Range<usize>]) -> bool {
        ranges.first().map(|range| range.start) == Some(SCAN_CHUNK)
    }

    fn truncate_to_the_first_window(path: &Path) {
        OpenOptions::new()
            .write(true)
            .open(path)
            .and_then(|file| file.set_len(widen(SCAN_CHUNK.saturating_mul(message(0).len()))))
            .expect("the mbox is cut after the first scan window");
    }

    // One pool thread runs the probe and every scan job, so no job reads while the file is
    // changed, and a job that starts after a truncation is refused before it reads.
    fn filtered(file: &NamedTempFile, mailbox: &Mailbox, change: Change) -> MboxTurboError {
        let mut filter = Filter::new(&Predicate::Exists {
            header: "Subject".to_owned(),
        })
        .expect("an exists predicate compiles");
        filter.probe = Some(Box::new(OnSecondWindow {
            change,
            path: file.path().to_path_buf(),
        }));
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("test thread pool builds");
        // A rewrite during the read targets a lone window, so no other window can fail first
        // and mask a window result that was kept.
        let candidates = match change {
            Change::RewriteWhileRead => {
                Narrowing::new().positions((SCAN_CHUNK..MESSAGES).collect())
            },
            Change::RewriteKeepingTheModificationTime | Change::TruncateToTheFirstWindow => {
                Narrowing::new()
            },
        };
        pool.install(|| candidates.filter(&filter).select(mailbox, None))
            .expect_err("a change to the mailbox fails the filter")
    }

    #[test]
    fn a_window_rewritten_while_it_is_scanned_fails_the_filter_instead_of_reaching_its_result() {
        let (file, mailbox) = fixture();
        let error = filtered(&file, &mailbox, Change::RewriteWhileRead);
        assert!(
            matches!(error, MboxTurboError::MailboxChanged { .. }),
            "the last window was read before the write, yet its positions must not be kept: \
             {error:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_rewrite_with_the_modification_time_restored_between_windows_fails_the_filter() {
        let (file, mailbox) = fixture();
        let error = filtered(&file, &mailbox, Change::RewriteKeepingTheModificationTime);
        assert!(
            matches!(
                error,
                MboxTurboError::MailboxChanged {
                    change: MailboxChange::StatusChanged,
                    ..
                }
            ),
            "the change time still moved: {error:?}"
        );
    }

    #[test]
    fn a_truncation_between_windows_fails_the_filter_before_the_cut_range_is_read() {
        let (file, mailbox) = fixture();
        let error = filtered(&file, &mailbox, Change::TruncateToTheFirstWindow);
        assert!(
            matches!(
                error,
                MboxTurboError::MailboxChanged {
                    change: MailboxChange::Length { .. },
                    ..
                }
            ),
            "the second window is refused at its opening check: {error:?}"
        );
    }

    fn probed(probe: Box<dyn Probe>) -> Filter {
        let mut filter = Filter::new(&Predicate::Exists {
            header: "Subject".to_owned(),
        })
        .expect("an exists predicate compiles");
        filter.probe = Some(probe);
        filter
    }

    fn single_thread_pool() -> rayon::ThreadPool {
        rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("test thread pool builds")
    }

    #[test]
    fn cancelling_after_the_first_window_stops_the_scan_before_the_next_window() {
        let (_file, mailbox) = fixture();
        let token = CancelToken::new();
        let (started, windows) = mpsc::channel();
        let filter = probed(Box::new(CancelAfterFirstWindow {
            started,
            token: token.clone(),
        }));
        let pool = single_thread_pool();
        let error = pool
            .install(|| {
                Narrowing::new()
                    .filter(&filter)
                    .select(&mailbox, Some(&token))
            })
            .expect_err("the token is cancelled while the first window is scanned");
        assert!(
            matches!(error, MboxTurboError::Cancelled { .. }),
            "the scan reports cancellation: {error:?}"
        );
        assert_eq!(
            windows.try_iter().count(),
            1,
            "no window started after the one that was scanned when the token was cancelled"
        );
    }

    #[test]
    fn ranges_flatten_into_ascending_distinct_positions() {
        let narrowed = Narrowed {
            count: 5,
            excluded_undated: None,
            selection: Selection::Ranges(vec![4..6, 0..2, 1..3]),
        };
        assert_eq!(
            narrowed.into_positions(),
            Some(vec![0, 1, 2, 4, 5]),
            "ranges in any order and overlap become sorted distinct positions"
        );
    }
}
