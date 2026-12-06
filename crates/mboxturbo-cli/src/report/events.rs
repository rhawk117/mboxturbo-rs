use std::path::Path;
use std::time::{Duration, Instant};

use mboxturbo::{IndexOrigin, Progress, rfc3339};
use serde_json::{Value, json};

use crate::report::stdio::{self, WriteError};

const VERSION: u8 = 1;

pub(crate) const PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Report {
    Events,
    Text,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Counts {
    pub bytes: u64,
    pub messages: u64,
    pub total: u64,
}

impl From<Progress> for Counts {
    fn from(progress: Progress) -> Self {
        Self {
            bytes: progress.bytes,
            messages: progress.messages,
            total: progress.total,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Info {
    pub count: usize,
    pub earliest: Option<i64>,
    pub latest: Option<i64>,
    pub undated: usize,
}

#[derive(Debug)]
pub(crate) struct Start<'run> {
    pub command: &'run str,
    pub format: &'run str,
    pub mailbox: &'run Path,
    pub output: &'run Path,
    pub selected: usize,
}

#[derive(Debug)]
pub(crate) struct File<'run> {
    pub bytes: u64,
    pub format: &'run str,
    pub messages: u64,
    pub path: &'run Path,
}

#[derive(Debug)]
pub(crate) struct Summary<'run> {
    pub bytes: u64,
    pub elapsed: Duration,
    pub excluded_undated: Option<usize>,
    pub messages: u64,
    pub path: &'run Path,
}

#[derive(Debug)]
pub(crate) struct Throttle {
    interval: Duration,
    last: Option<Instant>,
}

impl Throttle {
    pub(crate) fn admit(&mut self, now: Instant) -> bool {
        let due = self
            .last
            .is_none_or(|last| now.saturating_duration_since(last) >= self.interval);
        if due {
            self.last = Some(now);
        }
        due
    }

    pub(crate) const fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: None,
        }
    }
}

pub(crate) fn error(code: u8, message: &str) -> Result<(), WriteError> {
    emit(&json!({ "v": VERSION, "event": "error", "code": code, "message": message }))
}

pub(crate) fn file(file: &File<'_>) -> Result<(), WriteError> {
    emit(&json!({
        "v": VERSION,
        "event": "file",
        "bytes": file.bytes,
        "format": file.format,
        "messages": file.messages,
        "path": file.path.display().to_string(),
    }))
}

pub(crate) fn index(origin: IndexOrigin) -> Result<(), WriteError> {
    emit(&json!({ "v": VERSION, "event": "index", "origin": origin.name() }))
}

pub(crate) fn info(info: &Info) -> Result<(), WriteError> {
    emit(&json!({
        "v": VERSION,
        "event": "info",
        "count": info.count,
        "earliest": info.earliest.map(rfc3339),
        "latest": info.latest.map(rfc3339),
        "undated": info.undated,
    }))
}

pub(crate) fn progress(counts: Counts) -> Result<(), WriteError> {
    emit(&json!({
        "v": VERSION,
        "event": "progress",
        "bytes": counts.bytes,
        "messages": counts.messages,
        "total": counts.total,
    }))
}

pub(crate) fn start(start: &Start<'_>) -> Result<(), WriteError> {
    emit(&json!({
        "v": VERSION,
        "event": "start",
        "command": start.command,
        "format": start.format,
        "mailbox": start.mailbox.display().to_string(),
        "output": start.output.display().to_string(),
        "selected": start.selected,
    }))
}

pub(crate) fn summary(summary: &Summary<'_>) -> Result<(), WriteError> {
    let mut event = json!({
        "v": VERSION,
        "event": "summary",
        "bytes": summary.bytes,
        "elapsed_ms": millis(summary.elapsed),
        "messages": summary.messages,
        "path": summary.path.display().to_string(),
    });
    if let (Some(count), Some(object)) = (summary.excluded_undated, event.as_object_mut()) {
        let _absent = object.insert("excluded_undated".to_owned(), json!(count));
    }
    emit(&event)
}

fn millis(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_mul(1000)
        .saturating_add(u64::from(duration.subsec_millis()))
}

fn emit(event: &Value) -> Result<(), WriteError> {
    stdio::write_unbuffered(format!("{event}\n").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_closer_than_the_interval_are_dropped_and_the_next_interval_admits_one() {
        let base = Instant::now();
        let at = |millis: u64| {
            base.checked_add(Duration::from_millis(millis))
                .expect("a test instant stays in range")
        };
        let mut throttle = Throttle::new(PROGRESS_INTERVAL);
        let admitted: Vec<bool> = [0, 400, 999, 1000, 1500, 2000]
            .into_iter()
            .map(|millis| throttle.admit(at(millis)))
            .collect();
        assert_eq!(
            admitted,
            [true, false, false, true, false, true],
            "at most one event per second, the first always admitted"
        );
    }
}
