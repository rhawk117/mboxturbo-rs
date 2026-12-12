#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use super::*;

#[pymethods]
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "#[pymethods] receivers must be &self or PyRef; pyo3 cannot take a pyclass by value"
)]
impl CatalogueColumn {
    /// Whether ``other`` is the same member; ``NotImplemented`` for anything but a member.
    fn __eq__(&self, other: &Bound<'_, Self>) -> bool {
        *self == *other.get()
    }

    /// A hash consistent with equality: equal members hash equal.
    fn __hash__(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.hash(&mut hasher);
        hasher.finish()
    }

    /// The catalogue name, as ``select`` accepts it.
    fn __str__(&self) -> Cow<'static, str> {
        self.core().name()
    }

    /// Every catalogue column.
    #[staticmethod]
    fn all(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        Self::group(py, |_| true)
    }

    /// The columns that need the decoded body or attachments: in neither the defaults nor
    /// the opt-in group.
    #[staticmethod]
    fn body(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        let defaults = Column::defaults();
        Self::group(py, |column| {
            !defaults.contains(column) && !column.is_opt_in()
        })
    }

    /// The columns ``select()`` takes with no argument: every column that needs only headers.
    #[staticmethod]
    fn defaults(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        let defaults = Column::defaults();
        Self::group(py, |column| defaults.contains(column))
    }

    /// The columns never selected unless named: ``raw`` plus every structured and verdict one.
    #[staticmethod]
    fn opt_in(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        Self::group(py, Column::is_opt_in)
    }

    /// The columns for security triage: the defaults plus every opt-in column but ``raw``.
    #[staticmethod]
    fn security(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        let defaults = Column::defaults();
        Self::group(py, |column| {
            *column != Column::Raw && (defaults.contains(column) || column.is_opt_in())
        })
    }

    /// The catalogue name, such as ``'subject'`` or ``'verdict_dmarc'``.
    #[getter]
    fn value(&self) -> Cow<'static, str> {
        self.core().name()
    }
}
