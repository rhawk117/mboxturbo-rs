#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope; no \
              signature in this module has that many"
)]
#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal accessors \
              cannot join it"
)]

use std::num::NonZeroUsize;
use std::path::PathBuf;

use mboxturbo::{DateBounds, Overwrite};
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{
    PyDateTime, PyDelta, PyDeltaAccess as _, PyDict, PyMapping, PyTuple, PyType, PyTzInfo,
};

use crate::export::CancelToken;
use crate::predicates::{Predicate, TrustedRelays};

const DEFAULT_BATCH_SIZE: NonZeroUsize = match NonZeroUsize::new(8192) {
    Some(size) => size,
    None => NonZeroUsize::MIN,
};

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

#[pymethods]
impl DatetimeRange {
    /// ``DatetimeRange(since=..., until=...)`` with each bound's ``repr``.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let shown = |moment: Option<&Py<PyDateTime>>| -> PyResult<String> {
            moment.map_or_else(
                || Ok("None".to_owned()),
                |held| Ok(held.bind(py).repr()?.to_string()),
            )
        };
        Ok(format!(
            "DatetimeRange(since={}, until={})",
            shown(self.since.as_ref())?,
            shown(self.until.as_ref())?
        ))
    }

    /// A window from ``since`` (inclusive) to ``until`` (exclusive), either side open when
    /// ``None``; ``TypeError`` for a naive datetime.
    #[new]
    #[pyo3(signature = (since = None, until = None))]
    fn new(
        py: Python<'_>,
        since: Option<Bound<'_, PyDateTime>>,
        until: Option<Bound<'_, PyDateTime>>,
    ) -> PyResult<Self> {
        let bounds = Seconds {
            since: since
                .as_ref()
                .map(|moment| unix_seconds(py, moment, "since"))
                .transpose()?,
            until: until
                .as_ref()
                .map(|moment| unix_seconds(py, moment, "until"))
                .transpose()?,
        };
        Ok(Self {
            bounds,
            since: since.map(Bound::unbind),
            until: until.map(Bound::unbind),
        })
    }

    /// The inclusive lower bound, or ``None`` when open.
    #[getter]
    fn since(&self, py: Python<'_>) -> Option<Py<PyDateTime>> {
        self.since.as_ref().map(|held| held.clone_ref(py))
    }

    /// The exclusive upper bound, or ``None`` when open.
    #[getter]
    fn until(&self, py: Python<'_>) -> Option<Py<PyDateTime>> {
        self.until.as_ref().map(|held| held.clone_ref(py))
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

#[pymethods]
impl HeaderFilters {
    /// ``HeaderFilters(<predicate>, ...)`` with each predicate's ``repr``.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let shown = self
            .predicates
            .iter()
            .map(|predicate| Ok(Bound::new(py, predicate.clone())?.repr()?.to_string()))
            .collect::<PyResult<Vec<_>>>()?;
        Ok(format!("HeaderFilters({})", shown.join(", ")))
    }

    /// Filters on every predicate given; ``ValueError`` when none is given, ``TypeError`` for
    /// an argument that is not a ``Predicate``.
    #[new]
    #[pyo3(signature = (*predicates))]
    fn new(predicates: &Bound<'_, PyTuple>) -> PyResult<Self> {
        let held = predicates
            .iter()
            .map(|given| {
                Ok(given
                    .cast::<Predicate>()
                    .map_err(PyErr::from)?
                    .get()
                    .clone())
            })
            .collect::<PyResult<Vec<_>>>()?;
        if held.is_empty() {
            return Err(PyValueError::new_err(
                "HeaderFilters needs at least one predicate",
            ));
        }
        Ok(Self { predicates: held })
    }

    /// The predicates, in the order given.
    #[getter]
    fn predicates(&self) -> Vec<Predicate> {
        self.predicates.clone()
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

#[pymethods]
impl Positions {
    /// ``Positions(count=N)``, counting the positions given.
    fn __repr__(&self) -> String {
        format!("Positions(count={})", self.positions.len())
    }

    /// Filters on ``positions``, in any order, repeats allowed; ``OverflowError`` for a negative
    /// one. A position past the end raises ``MboxTurboError`` when the filter is applied.
    #[new]
    const fn new(positions: Vec<usize>) -> Self {
        Self { positions }
    }

    /// The positions, in the order given.
    #[getter]
    fn positions(&self) -> Vec<usize> {
        self.positions.clone()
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

#[pymethods]
impl MailboxExporterOptions {
    /// ``MailboxExporterOptions[Extra]`` at runtime is the class itself, so annotations evaluate.
    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, PyType>,
        _item: &Bound<'py, PyAny>,
    ) -> Bound<'py, PyType> {
        cls.clone()
    }

    /// ``MailboxExporterOptions(path='...', overwrite=..., extra=...)``.
    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        Ok(format!(
            "MailboxExporterOptions(path='{}', overwrite={}, extra={})",
            self.path.display(),
            if self.overwrite == Overwrite::Replace {
                "True"
            } else {
                "False"
            },
            self.extra.bind(py).repr()?
        ))
    }

    /// The token that stops the export, or ``None``.
    #[getter]
    fn cancel(&self, py: Python<'_>) -> Option<Py<CancelToken>> {
        self.cancel.as_ref().map(|token| token.clone_ref(py))
    }

    /// The exporter's own options, a mapping.
    #[getter]
    fn extra(&self, py: Python<'_>) -> Py<PyAny> {
        self.extra.clone_ref(py)
    }

    /// Options for an export to ``path``; ``extra`` defaults to an empty dict and must be a
    /// mapping, else ``TypeError``.
    #[new]
    #[pyo3(signature = (path, *, overwrite = false, progress = None, cancel = None, extra = None))]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Python's `overwrite=` keyword is a bool by the requested interface"
    )]
    fn new(
        py: Python<'_>,
        path: PathBuf,
        overwrite: bool,
        progress: Option<Py<PyAny>>,
        cancel: Option<Py<CancelToken>>,
        extra: Option<Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let mapping = match extra {
            Some(given) if given.cast::<PyMapping>().is_err() => {
                return Err(PyTypeError::new_err(format!(
                    "extra must be a mapping, not {}",
                    given.get_type().name()?
                )));
            },
            Some(given) => given.unbind(),
            None => PyDict::new(py).into_any().unbind(),
        };
        Ok(Self {
            cancel,
            extra: mapping,
            overwrite: if overwrite {
                Overwrite::Replace
            } else {
                Overwrite::Refuse
            },
            path,
            progress,
        })
    }

    /// Whether an existing target is replaced.
    #[getter]
    fn overwrite(&self) -> bool {
        self.overwrite == Overwrite::Replace
    }

    /// The target, as a ``pathlib.Path``.
    #[getter]
    fn path(&self) -> PathBuf {
        self.path.clone()
    }

    /// The progress callback, or ``None``.
    #[getter]
    fn progress(&self, py: Python<'_>) -> Option<Py<PyAny>> {
        self.progress_callback(py)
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
