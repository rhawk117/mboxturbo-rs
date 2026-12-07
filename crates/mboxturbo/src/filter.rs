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
pub use crate::mailbox::{DateBounds, Selection};
use crate::mailbox::{DateRange, Mailbox};
use crate::message::fields::{raw_headers, unfold};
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
    trust: Option<TrustSet>,
}

impl Compiled {
    pub(crate) fn build(predicate: &Predicate, path: &str) -> Result<Self, MboxTurboError> {
        match predicate {
            Predicate::And { args } => list("and", args, path).map(Self::All),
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
    /// invalid, with the path [`Predicate::and`] reports.
    pub fn all(predicates: &[Predicate]) -> Result<Self, MboxTurboError> {
        let mut names = Vec::new();
        for predicate in predicates {
            collect_names(predicate, &mut names);
        }
        Ok(Self {
            #[cfg(feature = "test-probes")]
            collected: AtomicU64::new(0),
            compiled: list("and", predicates, "").map(Compiled::All)?,
            names,
            trust: None,
        })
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
        Ok(Self {
            #[cfg(feature = "test-probes")]
            collected: AtomicU64::new(0),
            compiled: Compiled::build(predicate, "")?,
            names,
            trust: None,
        })
    }

    fn scan(&self, run: Run<'_>, ranges: &[Range<usize>]) -> Result<Vec<usize>, MboxTurboError> {
        check_cancelled(run.cancel())?;
        Ok(ranges
            .iter()
            .flat_map(|range| run.mailbox().rows(range.clone()))
            .filter(|&(_, _, raw)| self.matches(raw))
            .map(|(position, ..)| position)
            .collect())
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
    positions: Option<Vec<usize>>,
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

impl<'filter> Narrowing<'filter> {
    fn checked_positions(
        positions: Option<Vec<usize>>,
        len: usize,
    ) -> Result<Option<Vec<usize>>, MboxTurboError> {
        let Some(mut given) = positions else {
            return Ok(None);
        };
        if let Some(&position) = given.iter().find(|&&position| position >= len) {
            return Err(MboxTurboError::PositionOutOfRange { position, len });
        }
        given.sort_unstable();
        given.dedup();
        Ok(Some(given))
    }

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

    /// A narrowing that keeps every message.
    pub const fn new() -> Self {
        Self {
            dates: DateBounds::new(None, None),
            filter: None,
            positions: None,
        }
    }

    /// This narrowing starting from `positions`, in any order, repeats allowed.
    pub fn positions(mut self, positions: Vec<usize>) -> Self {
        self.positions = Some(positions);
        self
    }

    /// The messages of `mailbox` that pass the positions, then the date bounds, then the filter.
    ///
    /// # Errors
    ///
    /// [`MboxTurboError::PositionOutOfRange`] for the first given position at or past the
    /// mailbox length, in the order given and before the bounds are applied;
    /// [`MboxTurboError::Cancelled`], with no target and nothing written, when `cancel` is
    /// cancelled at the start, after the date step, or between scan chunks.
    pub fn select(
        self,
        mailbox: &Mailbox,
        cancel: Option<&CancelToken>,
    ) -> Result<Narrowed, MboxTurboError> {
        check_cancelled(cancel)?;
        let mut kept = Self::checked_positions(self.positions, mailbox.len())?;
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
