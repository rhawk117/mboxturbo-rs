use std::path::PathBuf;

use pyo3::exceptions::{PyException, PyFileExistsError, PyUserWarning, PyValueError};
use pyo3::prelude::*;
use pyo3::{create_exception, intern};

create_exception!(
    mboxturbo,
    MboxTurboError,
    PyException,
    "Base class for mboxturbo errors."
);
create_exception!(
    mboxturbo,
    CorruptIndexError,
    MboxTurboError,
    "An index file exists but is damaged or is not an mboxturbo index."
);
create_exception!(
    mboxturbo,
    StaleIndexError,
    MboxTurboError,
    "An index file was built for a different version of the mailbox."
);
create_exception!(
    mboxturbo,
    MailboxChangedError,
    MboxTurboError,
    "The mailbox file no longer matches the state it had when it was opened. The ``filename`` \
     attribute is the mailbox path."
);
create_exception!(
    mboxturbo,
    MailboxLockedError,
    MboxTurboError,
    "Another open file description holds an exclusive lock on the mailbox file, as a mail delivery \
     agent does while it writes. The ``filename`` attribute is the mailbox path."
);
create_exception!(
    mboxturbo,
    MailboxLockWarning,
    PyUserWarning,
    "The filesystem refused a lock style as unsupported, so a writer using it is not kept out of \
     the mailbox."
);
create_exception!(
    mboxturbo,
    Cancelled,
    MboxTurboError,
    "An export was stopped by a cancel token, Ctrl-C or a raising progress callback."
);

fn with_filename(py: Python<'_>, raised: PyErr, path: PathBuf) -> PyErr {
    let tagged = raised.value(py).setattr(intern!(py, "filename"), path);
    tagged.err().unwrap_or(raised)
}

pub(crate) fn into_py_err(py: Python<'_>, error: mboxturbo::MboxTurboError) -> PyErr {
    let message = error.to_string();
    match error {
        mboxturbo::MboxTurboError::Io { path, source } => {
            with_filename(py, PyErr::from(source), path)
        },
        mboxturbo::MboxTurboError::Stream { source } => PyErr::from(source),
        mboxturbo::MboxTurboError::TargetExists { path }
        | mboxturbo::MboxTurboError::TargetNotReplaceable { path, .. } => {
            with_filename(py, PyFileExistsError::new_err(message), path)
        },
        mboxturbo::MboxTurboError::MailboxChanged { path, .. } => {
            with_filename(py, MailboxChangedError::new_err(message), path)
        },
        mboxturbo::MboxTurboError::MailboxLocked { path, .. } => {
            with_filename(py, MailboxLockedError::new_err(message), path)
        },
        mboxturbo::MboxTurboError::CorruptIndex { .. } => CorruptIndexError::new_err(message),
        mboxturbo::MboxTurboError::StaleIndex { .. } => StaleIndexError::new_err(message),
        mboxturbo::MboxTurboError::Cancelled { .. } => Cancelled::new_err(message),
        // Naming each variant that raises the base class keeps
        // `clippy::wildcard_enum_match_arm` quiet for the wildcard below.
        mboxturbo::MboxTurboError::UnsupportedColumn { .. } => PyValueError::new_err(message),
        mboxturbo::MboxTurboError::Arrow { .. }
        | mboxturbo::MboxTurboError::Encode { .. }
        | mboxturbo::MboxTurboError::InvalidPredicate { .. }
        | mboxturbo::MboxTurboError::Parquet { .. }
        | mboxturbo::MboxTurboError::PositionOutOfRange { .. }
        | mboxturbo::MboxTurboError::UnsupportedDestination { .. } => {
            MboxTurboError::new_err(message)
        },
        // The Python API is frozen (plan invariant I2): the non-exhaustive remainder raises the
        // base class. A new core variant needs an explicit decision about its Python exception,
        // not this fallback.
        _ => MboxTurboError::new_err(message),
    }
}

pub(crate) fn closed() -> PyErr {
    PyValueError::new_err("I/O operation on a closed mailbox")
}
