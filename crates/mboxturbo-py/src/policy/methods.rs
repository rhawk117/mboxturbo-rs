#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use pyo3::prelude::*;

use super::{
    CancelToken, DatetimeRange, HeaderFilters, MailboxExporterOptions, Overwrite, PathBuf,
    Positions, Predicate, PyDateTime, PyDict, PyMapping, PyTuple, PyType, PyTypeError,
    PyValueError, Seconds, TrustedRelays, unix_seconds,
};

#[pymethods]
impl TrustedRelays {
    /// Trusts the given hosts (and their subdomains), IP addresses or CIDR ranges and
    /// authserv-ids; a malformed range raises ``ValueError`` naming it and the byte offset.
    #[new]
    #[pyo3(signature = (
        *,
        hosts = Vec::new(),
        ip_ranges = Vec::new(),
        authserv_ids = Vec::new(),
        trust_idless_inside = false
    ))]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "Python's `trust_idless_inside=` keyword is a bool by the requested interface"
    )]
    fn new(
        hosts: Vec<String>,
        ip_ranges: Vec<String>,
        authserv_ids: Vec<String>,
        trust_idless_inside: bool,
    ) -> PyResult<Self> {
        let mut inner = mboxturbo::TrustSet::new();
        for host in hosts {
            let _chain = inner.add_host(&host);
        }
        for range in ip_ranges {
            let _chain = inner.add_ip_range(&range).map_err(|fault| {
                PyValueError::new_err(format!(
                    "invalid IP range {range:?} at byte {}",
                    fault.offset()
                ))
            })?;
        }
        for id in authserv_ids {
            let _chain = inner.add_authserv_id(&id);
        }
        let _chain = inner.trust_idless_inside(trust_idless_inside);
        Ok(Self { inner })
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
