use std::error::Error as _;
use std::path::PathBuf;
use std::{fmt, io};

use mboxturbo::MboxTurboError;

use crate::input::dates::DateError;
use crate::input::select::SelectError;
use crate::process::exit::{self, Stage};
use crate::report::stdio::{Stream, WriteError};

#[derive(Debug)]
pub(crate) enum Failure {
    Core {
        error: Box<MboxTurboError>,
        stage: Stage,
    },
    Interrupted {
        error: Box<MboxTurboError>,
        code: u8,
    },
    Usage(String),
}

impl Failure {
    pub(crate) fn code(&self) -> u8 {
        match self {
            Self::Core { error, stage } => exit::error_code(*stage, error),
            Self::Interrupted { code, .. } => *code,
            Self::Usage(_) => exit::USAGE,
        }
    }

    pub(crate) const fn other(error: Box<MboxTurboError>) -> Self {
        Self::Core {
            error,
            stage: Stage::Other,
        }
    }
}

impl fmt::Display for Failure {
    #[expect(
        clippy::renamed_function_params,
        reason = "the trait calls it `f`, a one-letter name the min_ident_chars lint bans"
    )]
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core { error, .. } => write_chain(formatter, error),
            Self::Interrupted { error, .. } => {
                formatter.write_str("interrupted: ")?;
                write_chain(formatter, error)
            },
            Self::Usage(message) => formatter.write_str(message),
        }
    }
}

impl From<DateError> for Failure {
    fn from(error: DateError) -> Self {
        Self::Usage(error.to_string())
    }
}

impl From<WriteError> for Failure {
    fn from(error: WriteError) -> Self {
        match error.stream {
            Stream::Stderr => stderr_failure(error.source),
            Stream::Stdout => stdout_failure(error.source),
        }
    }
}

impl From<SelectError> for Failure {
    fn from(error: SelectError) -> Self {
        Self::Usage(error.to_string())
    }
}

fn write_chain(formatter: &mut fmt::Formatter<'_>, error: &MboxTurboError) -> fmt::Result {
    write!(formatter, "{error}")?;
    let mut cause = error.source();
    while let Some(source) = cause {
        write!(formatter, ": {source}")?;
        cause = source.source();
    }
    Ok(())
}

pub(crate) fn stdout_failure(source: io::Error) -> Failure {
    Failure::other(Box::new(MboxTurboError::Io {
        path: PathBuf::from("standard output"),
        source,
    }))
}

pub(crate) fn signal_failure(source: io::Error) -> Failure {
    Failure::other(Box::new(MboxTurboError::Io {
        path: PathBuf::from("signal handlers"),
        source,
    }))
}

pub(crate) fn stderr_failure(source: io::Error) -> Failure {
    Failure::other(Box::new(MboxTurboError::Io {
        path: PathBuf::from("standard error"),
        source,
    }))
}
