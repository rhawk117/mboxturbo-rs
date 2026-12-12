#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]
#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal accessors \
              and helpers cannot join it"
)]

use std::error::Error;

use mboxturbo::VerdictMethod;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyIterator, PyList};

use crate::errors::MboxTurboError;

const METHODS: &str = "dmarc, spf, dkim, compauth";

const DMARC_BIT: u8 = 1;
const SPF_BIT: u8 = 2;
const DKIM_BIT: u8 = 4;
const COMPAUTH_BIT: u8 = 8;

const MEMBERS: [(u8, &str, VerdictMethod); 4] = [
    (DMARC_BIT, "DMARC", VerdictMethod::Dmarc),
    (SPF_BIT, "SPF", VerdictMethod::Spf),
    (DKIM_BIT, "DKIM", VerdictMethod::Dkim),
    (COMPAUTH_BIT, "COMPAUTH", VerdictMethod::Compauth),
];

#[derive(Debug, Clone, Copy)]
enum Operator {
    And,
    Or,
}

/// A condition on message headers or authentication verdicts. Build one with ``header(...)`` or
/// ``verdict(...)`` and combine with ``&``, ``|`` and ``~``. Invalid predicates fail when built.
#[pyclass(frozen, eq, module = "mboxturbo")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Predicate {
    inner: mboxturbo::Predicate,
}

impl Predicate {
    fn combine(&self, rhs: &Bound<'_, PyAny>, operator: Operator) -> PyResult<Option<Self>> {
        let Ok(right) = rhs.cast::<Self>() else {
            return Ok(None);
        };
        let mut args = self.operands(operator);
        args.extend(right.get().operands(operator));
        let combined = match operator {
            Operator::And => mboxturbo::Predicate::and(args),
            Operator::Or => mboxturbo::Predicate::or(args),
        };
        let inner = combined.map_err(|error| invalid(&error))?;
        Ok(Some(Self { inner }))
    }

    fn json(&self) -> PyResult<String> {
        self.inner
            .to_json()
            .map_err(|error| PyValueError::new_err(error.to_string()))
    }

    fn operands(&self, operator: Operator) -> Vec<mboxturbo::Predicate> {
        match (&self.inner, operator) {
            (mboxturbo::Predicate::And { args }, Operator::And)
            | (mboxturbo::Predicate::Or { args }, Operator::Or) => args.clone(),
            (single, Operator::And | Operator::Or) => vec![single.clone()],
        }
    }

    pub(crate) const fn predicate(&self) -> &mboxturbo::Predicate {
        &self.inner
    }
}

#[pymethods]
impl Predicate {
    /// ``self & other``: both hold.
    fn __and__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        combined(py, self.combine(other, Operator::And)?)
    }

    /// ``~self``: the predicate does not hold.
    fn __invert__(&self) -> Self {
        Self {
            inner: mboxturbo::Predicate::Not {
                arg: Box::new(self.inner.clone()),
            },
        }
    }

    /// ``self | other``: at least one holds.
    fn __or__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        combined(py, self.combine(other, Operator::Or)?)
    }

    /// ``Predicate(<json>)``.
    fn __repr__(&self) -> PyResult<String> {
        Ok(format!("Predicate({})", self.json()?))
    }

    /// Parses the JSON form and validates it; a malformed, empty or uncompilable predicate
    /// raises ``MboxTurboError``.
    #[staticmethod]
    fn from_json(json: &str) -> PyResult<Self> {
        let inner = mboxturbo::Predicate::from_json(json).map_err(|error| invalid(&error))?;
        Ok(Self { inner })
    }

    /// The compact JSON form, which ``from_json`` reads back.
    fn to_json(&self) -> PyResult<String> {
        self.json()
    }
}

/// Builds predicates over the values of one header, matched ASCII case-insensitively by name.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug, Clone)]
pub(crate) struct HeaderBuilder {
    name: String,
}

#[pymethods]
impl HeaderBuilder {
    /// A value contains ``value``.
    fn contains(&self, value: &Bound<'_, PyAny>) -> PyResult<Predicate> {
        Ok(Predicate {
            inner: mboxturbo::Predicate::Contains {
                header: self.name.clone(),
                value: text(value)?,
            },
        })
    }

    /// A value equals ``value`` byte for byte.
    fn equals(&self, value: &Bound<'_, PyAny>) -> PyResult<Predicate> {
        Ok(Predicate {
            inner: mboxturbo::Predicate::Equals {
                header: self.name.clone(),
                value: text(value)?,
            },
        })
    }

    /// The message has the header, whatever its value.
    fn exists(&self) -> Predicate {
        Predicate {
            inner: mboxturbo::Predicate::Exists {
                header: self.name.clone(),
            },
        }
    }

    /// A value matches the regular expression ``pattern`` anywhere; one that does not compile
    /// raises ``MboxTurboError`` here.
    fn matches(&self, pattern: &Bound<'_, PyAny>) -> PyResult<Predicate> {
        let inner = mboxturbo::Predicate::regex(&self.name, &text(pattern)?)
            .map_err(|error| invalid(&error))?;
        Ok(Predicate { inner })
    }

    /// A value starts with ``value``.
    fn startswith(&self, value: &Bound<'_, PyAny>) -> PyResult<Predicate> {
        Ok(Predicate {
            inner: mboxturbo::Predicate::StartsWith {
                header: self.name.clone(),
                value: text(value)?,
            },
        })
    }
}

/// Builds predicates over the trusted authentication results of one or more methods.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug, Clone)]
pub(crate) struct VerdictBuilder {
    methods: Vec<VerdictMethod>,
}

impl VerdictBuilder {
    fn each(&self, result: &str) -> Vec<mboxturbo::Predicate> {
        self.methods
            .iter()
            .map(|&method| mboxturbo::Predicate::Verdict {
                method,
                equals: result.to_owned(),
            })
            .collect()
    }
}

#[pymethods]
impl VerdictBuilder {
    /// Every chosen method's trusted result reads ``result``; with one method this is
    /// ``equals``.
    fn all_equal(&self, result: &Bound<'_, PyAny>) -> PyResult<Predicate> {
        let mut each = self.each(&text(result)?);
        let inner = if each.len() == 1 {
            each.remove(0)
        } else {
            mboxturbo::Predicate::and(each).map_err(|error| invalid(&error))?
        };
        Ok(Predicate { inner })
    }

    /// The one chosen method's trusted result reads ``result`` (``pass``, ``fail``,
    /// ``softfail``, ``none`` ...); ``ValueError`` pointing at ``all_equal`` when several
    /// methods were chosen, so "every one matches" is always spelled out.
    fn equals(&self, result: &Bound<'_, PyAny>) -> PyResult<Predicate> {
        let [method] = self.methods.as_slice() else {
            return Err(PyValueError::new_err(format!(
                "verdict() was given {} methods ({}); use .all_equal(result) to require every one",
                self.methods.len(),
                self.methods
                    .iter()
                    .map(|&chosen| word(chosen))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        };
        Ok(Predicate {
            inner: mboxturbo::Predicate::Verdict {
                method: *method,
                equals: text(result)?,
            },
        })
    }
}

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

/// A set of the authentication methods ``verdict`` reads, held in one byte. Start from the class
/// attributes (``DMARC``, ``SPF``, ``DKIM``, ``COMPAUTH``, ``ALL``); ``|`` unites two sets and
/// ``&`` intersects them, iteration yields the single methods in that order, and an empty set is
/// falsy. Not constructible, so it never holds a bit outside those four.
#[pyclass(frozen, eq, module = "mboxturbo")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AuthenticationMethod {
    bits: u8,
}

impl AuthenticationMethod {
    fn members(self) -> impl Iterator<Item = (u8, &'static str, VerdictMethod)> {
        MEMBERS
            .into_iter()
            .filter(move |&(bit, ..)| self.bits & bit != 0)
    }
}

#[pymethods]
#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "#[pymethods] receivers must be &self or PyRef; pyo3 cannot take a pyclass by value"
)]
impl AuthenticationMethod {
    /// Every method below.
    #[classattr]
    const ALL: Self = Self {
        bits: DMARC_BIT | SPF_BIT | DKIM_BIT | COMPAUTH_BIT,
    };
    /// The ``compauth`` result of Microsoft's composite authentication.
    #[classattr]
    const COMPAUTH: Self = Self { bits: COMPAUTH_BIT };
    /// The ``dkim`` result.
    #[classattr]
    const DKIM: Self = Self { bits: DKIM_BIT };
    /// The ``dmarc`` result.
    #[classattr]
    const DMARC: Self = Self { bits: DMARC_BIT };
    /// The ``spf`` result.
    #[classattr]
    const SPF: Self = Self { bits: SPF_BIT };

    /// The methods in both sets; empty when they share none.
    fn __and__(&self, other: &Bound<'_, Self>) -> Self {
        Self {
            bits: self.bits & other.get().bits,
        }
    }

    /// Whether the set names any method.
    const fn __bool__(&self) -> bool {
        self.bits != 0
    }

    /// Whether every method of ``other`` is in this set.
    fn __contains__(&self, other: &Bound<'_, Self>) -> bool {
        other.get().bits & !self.bits == 0
    }

    /// The bits themselves: equal sets hash equal and distinct sets never collide.
    fn __hash__(&self) -> u64 {
        u64::from(self.bits)
    }

    /// The single methods in the set, in ``MEMBERS`` order.
    fn __iter__<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyIterator>> {
        let singles = self.members().map(|(bits, ..)| Self { bits });
        PyList::new(py, singles)?.try_iter()
    }

    /// The number of single methods in the set.
    fn __len__(&self) -> usize {
        self.members().count()
    }

    /// The methods in either set.
    fn __or__(&self, other: &Bound<'_, Self>) -> Self {
        Self {
            bits: self.bits | other.get().bits,
        }
    }

    /// ``<AuthenticationMethod.DMARC|SPF>``, or ``<AuthenticationMethod: empty>``.
    fn __repr__(&self) -> String {
        self.name().map_or_else(
            || "<AuthenticationMethod: empty>".to_owned(),
            |name| format!("<AuthenticationMethod.{name}>"),
        )
    }

    /// The member names joined by ``|`` in ``MEMBERS`` order, such as ``'DMARC|SPF'``; ``None`` for
    /// an empty set.
    #[getter]
    fn name(&self) -> Option<String> {
        let names: Vec<&str> = self.members().map(|(_, name, _)| name).collect();
        (!names.is_empty()).then(|| names.join("|"))
    }
}

fn combined(py: Python<'_>, predicate: Option<Predicate>) -> PyResult<Py<PyAny>> {
    match predicate {
        Some(found) => Ok(found.into_pyobject(py)?.into_any().unbind()),
        None => Ok(py.NotImplemented()),
    }
}

/// A header predicate builder for ``name``; an empty name raises ``ValueError``.
#[pyfunction]
pub(crate) fn header(name: &str) -> PyResult<HeaderBuilder> {
    if name.is_empty() {
        return Err(PyValueError::new_err("header name must not be empty"));
    }
    Ok(HeaderBuilder {
        name: name.to_owned(),
    })
}

/// A verdict predicate builder for ``method``: one method word (``'dmarc'``, ``'spf'``,
/// ``'dkim'``, ``'compauth'``) or an ``AuthenticationMethod`` naming one or more, read in
/// ``MEMBERS`` order. ``ValueError`` for an unknown word or an empty set, ``TypeError`` for
/// anything else.
#[pyfunction]
pub(crate) fn verdict(method: &Bound<'_, PyAny>) -> PyResult<VerdictBuilder> {
    if let Ok(word) = method.extract::<String>() {
        return Ok(VerdictBuilder {
            methods: vec![parse_method(&word)?],
        });
    }
    let Ok(set) = method.cast::<AuthenticationMethod>() else {
        return Err(PyTypeError::new_err(format!(
            "verdict takes an AuthenticationMethod or a method name, not {}",
            method.get_type().name()?
        )));
    };
    let methods: Vec<VerdictMethod> = set.get().members().map(|(.., verdict)| verdict).collect();
    if methods.is_empty() {
        return Err(PyValueError::new_err(
            "verdict needs at least one AuthenticationMethod; an empty set names none",
        ));
    }
    Ok(VerdictBuilder { methods })
}

fn parse_method(word: &str) -> PyResult<VerdictMethod> {
    match word {
        "dmarc" => Ok(VerdictMethod::Dmarc),
        "spf" => Ok(VerdictMethod::Spf),
        "dkim" => Ok(VerdictMethod::Dkim),
        "compauth" => Ok(VerdictMethod::Compauth),
        unknown => Err(PyValueError::new_err(format!(
            "verdict method must be one of {METHODS}, got {unknown:?}"
        ))),
    }
}

fn text(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(bytes) = value.cast::<PyBytes>() {
        return str::from_utf8(bytes.as_bytes())
            .map(str::to_owned)
            .map_err(|error| PyValueError::new_err(format!("bytes are not UTF-8: {error}")));
    }
    value.extract()
}

fn invalid(error: &mboxturbo::MboxTurboError) -> PyErr {
    let mut message = error.to_string();
    let mut cause = Error::source(error);
    while let Some(next) = cause {
        message.push_str(": ");
        message.push_str(&next.to_string());
        cause = next.source();
    }
    MboxTurboError::new_err(message)
}

fn word(method: VerdictMethod) -> String {
    format!("{method:?}").to_ascii_lowercase()
}
