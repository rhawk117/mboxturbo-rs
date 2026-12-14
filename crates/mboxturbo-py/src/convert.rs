use pyo3::intern;
use pyo3::prelude::*;
use pyo3::sync::PyOnceLock;
use pyo3::types::{PyBytes, PyDateTime, PyDelta, PyDict, PyString, PyTzInfo};

const FIRST_DATETIME_SECOND: i64 = -62_135_596_800;
const LAST_DATETIME_SECOND: i64 = 253_402_300_799;
const MICROS_PER_SECOND: i64 = 1_000_000;
const SECONDS_PER_DAY: i64 = 86_400;

static UTC_EPOCH: PyOnceLock<Py<PyDateTime>> = PyOnceLock::new();

pub(crate) fn python_repr(py: Python<'_>, value: Option<&str>) -> PyResult<String> {
    value.map_or_else(
        || Ok("None".to_owned()),
        |text| Ok(PyString::new(py, text).repr()?.to_string()),
    )
}

pub(crate) fn email_message<'py>(
    py: Python<'py>,
    raw: Bound<'py, PyBytes>,
) -> PyResult<Bound<'py, PyAny>> {
    let policy = py
        .import(intern!(py, "email.policy"))?
        .getattr(intern!(py, "default"))?;
    let options = PyDict::new(py);
    options.set_item(intern!(py, "policy"), policy)?;
    py.import(intern!(py, "email"))?
        .getattr(intern!(py, "message_from_bytes"))?
        .call((raw,), Some(&options))
}

fn is_within_datetime(unix_seconds: i64) -> bool {
    (FIRST_DATETIME_SECOND..=LAST_DATETIME_SECOND).contains(&unix_seconds)
}

fn offset_seconds_within_datetime(timestamp: mboxturbo::Timestamp) -> Option<i32> {
    let offset = timestamp.offset_minutes.checked_mul(60)?;
    let local = timestamp.unix_seconds.checked_add(i64::from(offset))?;
    (is_within_datetime(timestamp.unix_seconds) && is_within_datetime(local)).then_some(offset)
}

#[expect(
    clippy::as_conversions,
    clippy::cast_precision_loss,
    reason = "a timestamp that offset_seconds_within_datetime accepts is below 2^53, so it \
              converts to f64 exactly"
)]
pub(crate) fn aware_datetime(
    py: Python<'_>,
    timestamp: mboxturbo::Timestamp,
) -> PyResult<Option<Bound<'_, PyDateTime>>> {
    let Some(offset_seconds) = offset_seconds_within_datetime(timestamp) else {
        return Ok(None);
    };
    let offset = PyDelta::new(py, 0, offset_seconds, 0, true)?;
    let zone = PyTzInfo::fixed_offset(py, offset)?;
    PyDateTime::from_timestamp(py, timestamp.unix_seconds as f64, Some(&zone)).map(Some)
}

fn utc_epoch(py: Python<'_>) -> PyResult<&Bound<'_, PyDateTime>> {
    UTC_EPOCH
        .get_or_try_init(py, || {
            PyDateTime::from_timestamp(py, 0.0, Some(&PyTzInfo::utc(py)?.to_owned()))
                .map(Bound::unbind)
        })
        .map(|epoch| epoch.bind(py))
}

pub(crate) fn utc_datetime(py: Python<'_>, unix_micros: i64) -> PyResult<Option<Bound<'_, PyAny>>> {
    let unix_seconds = unix_micros.div_euclid(MICROS_PER_SECOND);
    if !is_within_datetime(unix_seconds) {
        return Ok(None);
    }
    let since_epoch = PyDelta::new(
        py,
        i32::try_from(unix_seconds.div_euclid(SECONDS_PER_DAY))?,
        i32::try_from(unix_seconds.rem_euclid(SECONDS_PER_DAY))?,
        i32::try_from(unix_micros.rem_euclid(MICROS_PER_SECOND))?,
        false,
    )?;
    utc_epoch(py)?.add(since_epoch).map(Some)
}
