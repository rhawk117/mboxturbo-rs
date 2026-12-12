#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal accessors \
              cannot join it"
)]

mod methods;

use std::num::NonZeroUsize;
use std::path::PathBuf;

use mboxturbo::{DateBounds, Overwrite};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{
    PyDateTime, PyDelta, PyDeltaAccess as _, PyDict, PyMapping, PyTuple, PyType, PyTzInfo,
};

use crate::export::CancelToken;
use crate::predicates::Predicate;

const DEFAULT_BATCH_SIZE: NonZeroUsize = match NonZeroUsize::new(8192) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

/// The relays you run, by host, IP range and authserv-id, whose ``Authentication-Results``
/// headers count as evidence for the verdict columns and ``verdict`` predicates. An empty
/// ``TrustedRelays()`` trusts nothing.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug, Clone)]
pub(crate) struct TrustedRelays {
    inner: mboxturbo::TrustSet,
}

impl TrustedRelays {
    pub(crate) const fn trust_set(&self) -> &mboxturbo::TrustSet {
        &self.inner
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SelectionOptions {
    batch_size: NonZeroUsize,
    relays: Option<TrustedRelays>,
}

impl SelectionOptions {
    pub(crate) fn from_python(given: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let mut options = Self::default();
        let Some(mapping) = given else {
            return Ok(options);
        };
        let Ok(entries) = mapping.cast::<PyMapping>() else {
            return Err(PyTypeError::new_err(
                "options must be a ColumnSelectionOptions mapping",
            ));
        };
        for item in entries.items()?.iter() {
            let (key, value): (String, Bound<'_, PyAny>) = item.extract()?;
            options = match key.as_str() {
                "batch_size" => options.with_batch_size(value.extract()?)?,
                "trusted_relays" => options.with_relays(relays_of(&value)?),
                _ => {
                    return Err(PyValueError::new_err(format!(
                        "unknown ColumnSelectionOptions key {key:?}; expected 'batch_size' or \
                         'trusted_relays'"
                    )));
                },
            };
        }
        Ok(options)
    }

    pub(crate) const fn rows_per_batch(&self) -> usize {
        self.batch_size.get()
    }

    pub(crate) fn to_python<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let dict = PyDict::new(py);
        dict.set_item("batch_size", self.batch_size.get())?;
        if let Some(relays) = &self.relays {
            dict.set_item("trusted_relays", relays.clone())?;
        }
        Ok(dict)
    }

    pub(crate) fn trust_set(&self) -> Option<&mboxturbo::TrustSet> {
        self.relays.as_ref().map(TrustedRelays::trust_set)
    }

    pub(crate) fn with_batch_size(self, rows: usize) -> PyResult<Self> {
        let Some(batch_size) = NonZeroUsize::new(rows) else {
            return Err(PyValueError::new_err("batch size must be positive"));
        };
        Ok(Self { batch_size, ..self })
    }

    pub(crate) fn with_relays(self, relays: Option<TrustedRelays>) -> Self {
        Self { relays, ..self }
    }
}

impl Default for SelectionOptions {
    fn default() -> Self {
        Self {
            batch_size: DEFAULT_BATCH_SIZE,
            relays: None,
        }
    }
}

/// Keeps the messages whose index date is at or after ``since`` and before ``until``.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct DatetimeRange {
    bounds: Seconds,
    since: Option<Py<PyDateTime>>,
    until: Option<Py<PyDateTime>>,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Seconds {
    since: Option<i64>,
    until: Option<i64>,
}

impl Seconds {
    pub(crate) const fn bounds(self) -> DateBounds {
        DateBounds::new(self.since, self.until)
    }

    pub(crate) fn intersect(self, other: Self) -> Self {
        Self {
            since: tighter(self.since, other.since, i64::max),
            until: tighter(self.until, other.until, i64::min),
        }
    }
}

impl DatetimeRange {
    pub(crate) const fn seconds(&self) -> Seconds {
        self.bounds
    }
}

/// Keeps the messages every given predicate holds for.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct HeaderFilters {
    predicates: Vec<Predicate>,
}

impl HeaderFilters {
    pub(crate) fn core(&self) -> impl Iterator<Item = &mboxturbo::Predicate> {
        self.predicates.iter().map(Predicate::predicate)
    }
}

/// Keeps only the messages at the given positions.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct Positions {
    positions: Vec<usize>,
}

impl Positions {
    pub(crate) const fn given(&self) -> &[usize] {
        self.positions.as_slice()
    }
}

/// Where and how an export writes, plus the exporter's own ``extra`` options.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug)]
pub(crate) struct MailboxExporterOptions {
    cancel: Option<Py<CancelToken>>,
    extra: Py<PyAny>,
    overwrite: Overwrite,
    path: PathBuf,
    progress: Option<Py<PyAny>>,
}

impl MailboxExporterOptions {
    pub(crate) const fn cancel_token(&self) -> Option<&Py<CancelToken>> {
        self.cancel.as_ref()
    }

    pub(crate) const fn extra_options(&self) -> &Py<PyAny> {
        &self.extra
    }

    pub(crate) const fn overwrite_policy(&self) -> Overwrite {
        self.overwrite
    }

    pub(crate) fn progress_callback(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.progress
            .as_ref()
            .map(|callback| callback.clone_ref(py))
    }

    pub(crate) fn target(&self) -> PathBuf {
        self.path.clone()
    }
}

pub(crate) fn relays_of(value: &Bound<'_, PyAny>) -> PyResult<Option<TrustedRelays>> {
    if value.is_none() {
        return Ok(None);
    }
    let Ok(relays) = value.cast::<TrustedRelays>() else {
        return Err(PyTypeError::new_err(format!(
            "trusted_relays must be TrustedRelays or None, not {}",
            value.get_type().name()?
        )));
    };
    Ok(Some(relays.get().clone()))
}

fn tighter(left: Option<i64>, right: Option<i64>, pick: fn(i64, i64) -> i64) -> Option<i64> {
    match (left, right) {
        (Some(one), Some(two)) => Some(pick(one, two)),
        (one, two) => one.or(two),
    }
}

fn unix_seconds(py: Python<'_>, moment: &Bound<'_, PyDateTime>, name: &str) -> PyResult<i64> {
    if moment.call_method0("utcoffset")?.is_none() {
        return Err(PyTypeError::new_err(format!(
            "{name} must be timezone-aware: give the datetime a tzinfo"
        )));
    }
    let epoch = PyDateTime::from_timestamp(py, 0.0, Some(&PyTzInfo::utc(py)?.to_owned()))?;
    let elapsed = moment.sub(epoch)?.cast_into::<PyDelta>()?;
    let whole = i64::from(elapsed.get_days())
        .saturating_mul(86_400)
        .saturating_add(i64::from(elapsed.get_seconds()));
    Ok(whole.saturating_add(i64::from(elapsed.get_microseconds() > 0)))
}
