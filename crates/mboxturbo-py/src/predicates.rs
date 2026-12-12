#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal accessors \
              and helpers cannot join it"
)]

mod methods;

use std::error::Error;

use mboxturbo::VerdictMethod;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyIterator, PyList};

pub(crate) use self::methods::{header, verdict};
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
#[pyclass(frozen, module = "mboxturbo")]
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

/// Builds predicates over the values of one header, matched ASCII case-insensitively by name.
#[pyclass(frozen, module = "mboxturbo")]
#[derive(Debug, Clone)]
pub(crate) struct HeaderBuilder {
    name: String,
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

/// A set of the authentication methods ``verdict`` reads, held in one byte. Start from the class
/// attributes (``DMARC``, ``SPF``, ``DKIM``, ``COMPAUTH``, ``ALL``); ``|`` unites two sets and
/// ``&`` intersects them, iteration yields the single methods in that order, and an empty set is
/// falsy. Not constructible, so it never holds a bit outside those four.
#[pyclass(frozen, module = "mboxturbo")]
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

fn combined(py: Python<'_>, predicate: Option<Predicate>) -> PyResult<Py<PyAny>> {
    match predicate {
        Some(found) => Ok(found.into_pyobject(py)?.into_any().unbind()),
        None => Ok(py.NotImplemented()),
    }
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
