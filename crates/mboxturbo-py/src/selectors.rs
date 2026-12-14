#![expect(
    clippy::arbitrary_source_item_ordering,
    reason = "pyo3 expands a subclassable pyclass into items such as LayoutAsBase that sit out of \
              alphabetical order at the attribute"
)]
#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal helpers \
              cannot join it"
)]

mod methods;

use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use mboxturbo::{Column, HeaderReading};
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyList, PyString, PyTuple, PyType};

use crate::convert::python_repr;

static FORMS: [Form; 27] = [
    form(Owner::Message, "position", Column::Position),
    form(Owner::Message, "offset", Column::Offset),
    form(Owner::Message, "size", Column::Size),
    form(Owner::Message, "raw", Column::Raw),
    form(Owner::Security, "dmarc", Column::VerdictDmarc),
    form(Owner::Security, "spf", Column::VerdictSpf),
    form(Owner::Security, "dkim", Column::VerdictDkim),
    form(Owner::Security, "compauth", Column::VerdictCompauth),
    form(Owner::Security, "auth_results", Column::AuthResults),
    form(Owner::Security, "arc_sets", Column::ArcSets),
    form(Owner::Security, "dkim_signatures", Column::DkimSignatures),
    form(Owner::Security, "received_hops", Column::ReceivedHops),
    form(Owner::Security, "received_spf", Column::ReceivedSpfParsed),
    form(
        Owner::Security,
        "microsoft_antispam",
        Column::MicrosoftAntispam,
    ),
    form(Owner::Body, "", Column::Body),
    form(Owner::Body, "text", Column::Text),
    form(Owner::Body, "html", Column::Html),
    form(Owner::Attachment, "", Column::Attachments),
    form(Owner::Attachment, "names", Column::AttachmentNames),
    form(Owner::Attachment, "types", Column::AttachmentTypes),
    form(Owner::Attachment, "sizes", Column::AttachmentSizes),
    form(Owner::Attachment, "sha256", Column::AttachmentSha256),
    form(Owner::Inline, "", Column::InlineParts),
    form(Owner::Inline, "names", Column::InlinePartNames),
    form(Owner::Inline, "types", Column::InlinePartTypes),
    form(Owner::Inline, "sizes", Column::InlinePartSizes),
    form(Owner::Inline, "sha256", Column::InlinePartSha256),
];

static HEADER_FORMS: [HeaderForm; 13] = [
    HeaderForm {
        column: Column::Subject,
        header: "Subject",
        read: Read::Text,
    },
    HeaderForm {
        column: Column::ReturnPath,
        header: "Return-Path",
        read: Read::Text,
    },
    HeaderForm {
        column: Column::From,
        header: "From",
        read: Read::Addresses,
    },
    HeaderForm {
        column: Column::To,
        header: "To",
        read: Read::Addresses,
    },
    HeaderForm {
        column: Column::Cc,
        header: "Cc",
        read: Read::Addresses,
    },
    HeaderForm {
        column: Column::ReplyTo,
        header: "Reply-To",
        read: Read::Addresses,
    },
    HeaderForm {
        column: Column::Date,
        header: "Date",
        read: Read::Date,
    },
    HeaderForm {
        column: Column::DateOffsetMinutes,
        header: "Date",
        read: Read::UtcOffset,
    },
    HeaderForm {
        column: Column::MessageId,
        header: "Message-ID",
        read: Read::MessageId,
    },
    HeaderForm {
        column: Column::Received,
        header: "Received",
        read: Read::All,
    },
    HeaderForm {
        column: Column::AuthenticationResults,
        header: "Authentication-Results",
        read: Read::All,
    },
    HeaderForm {
        column: Column::ReceivedSpf,
        header: "Received-SPF",
        read: Read::All,
    },
    HeaderForm {
        column: Column::DkimSignature,
        header: "DKIM-Signature",
        read: Read::All,
    },
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    Attachment,
    Body,
    Inline,
    Message,
    Security,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    Addresses,
    All,
    Date,
    MessageId,
    Text,
    UtcOffset,
}

/// The attachments of a message, or its inline parts.
#[pyclass(frozen, extends = Selector, name = "Attachment", module = "mboxturbo")]
pub(crate) struct AttachmentSelector {
    owner: Owner,
}

/// The whole body, or its plain-text and HTML parts.
#[pyclass(frozen, extends = Selector, name = "Body", module = "mboxturbo")]
pub(crate) struct BodySelector;

struct Form {
    column: Column,
    method: &'static str,
    owner: Owner,
}

struct HeaderForm {
    column: Column,
    header: &'static str,
    read: Read,
}

/// The header ``name``, as written. ``Header('Subject')`` selects the decoded last value; the
/// methods read it another way. ``Header('Return-Path')`` selects the first raw value instead,
/// because the final delivery writes that header on top.
#[pyclass(frozen, extends = Selector, name = "Header", module = "mboxturbo")]
pub(crate) struct HeaderSelector {
    name: String,
}

/// Where a message sits in the mailbox: its position, offset, size and raw bytes.
#[pyclass(frozen, name = "Message", module = "mboxturbo")]
pub(crate) struct MessageSelector;

/// The authentication results, the verdicts and the parsed headers for security triage.
#[pyclass(frozen, name = "Security", module = "mboxturbo")]
pub(crate) struct SecuritySelector;

/// What ``select`` is asked to read: one column of the core catalogue or a header read, and the
/// code that makes it. Equal selectors select the same column.
#[pyclass(frozen, subclass, module = "mboxturbo")]
#[derive(Debug, Clone)]
pub(crate) struct Selector {
    code: String,
    column: Column,
}

impl AttachmentSelector {
    fn initializer(owner: Owner) -> PyResult<PyClassInitializer<Self>> {
        let selector = Selector::of_form(owner, "")?;
        Ok(PyClassInitializer::from(selector).add_subclass(Self { owner }))
    }
}

impl Form {
    fn code(&self) -> String {
        let prefix = self.owner.prefix();
        if self.method.is_empty() {
            return prefix.to_owned();
        }
        format!("{prefix}.{}()", self.method)
    }

    fn find(owner: Owner, method: &str) -> PyResult<&'static Self> {
        FORMS
            .iter()
            .find(|row| row.owner == owner && row.method == method)
            .ok_or_else(|| {
                PyRuntimeError::new_err(format!("{owner:?} has no selector method {method:?}"))
            })
    }
}

impl Owner {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Attachment => "Attachment()",
            Self::Body => "Body()",
            Self::Inline => "Attachment().inline()",
            Self::Message => "Message()",
            Self::Security => "Security()",
        }
    }
}

impl Read {
    const fn method(self) -> &'static str {
        match self {
            Self::Addresses => "addresses",
            Self::All => "all",
            Self::Date => "date",
            Self::MessageId => "message_id",
            Self::Text => "text",
            Self::UtcOffset => "utc_offset",
        }
    }

    const fn reading(self) -> Option<HeaderReading> {
        match self {
            Self::Addresses => Some(HeaderReading::Addresses),
            Self::All => None,
            Self::Date => Some(HeaderReading::Date),
            Self::MessageId => Some(HeaderReading::MessageId),
            Self::Text => Some(HeaderReading::Text),
            Self::UtcOffset => Some(HeaderReading::UtcOffset),
        }
    }
}

impl Selector {
    pub(crate) const fn column(&self) -> &Column {
        &self.column
    }

    fn hash_value(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        self.column.hash(&mut hasher);
        hasher.finish()
    }

    fn of_column(py: Python<'_>, column: &Column) -> PyResult<Self> {
        if let Some(row) = HEADER_FORMS.iter().find(|row| row.column == *column) {
            return Ok(Self {
                code: header_code(py, row.header, row.read)?,
                column: column.clone(),
            });
        }
        let row = FORMS
            .iter()
            .find(|row| row.column == *column)
            .ok_or_else(|| {
                PyRuntimeError::new_err(format!(
                    "catalogue column {:?} has no selector",
                    column.name()
                ))
            })?;
        Ok(Self {
            code: row.code(),
            column: column.clone(),
        })
    }

    fn of_form(owner: Owner, method: &str) -> PyResult<Self> {
        let row = Form::find(owner, method)?;
        Ok(Self {
            code: row.code(),
            column: row.column.clone(),
        })
    }

    fn of_header(py: Python<'_>, name: &str, read: Read) -> PyResult<Self> {
        Ok(Self {
            code: header_code(py, name, read)?,
            column: header_column(name, read),
        })
    }

    pub(crate) fn triage(py: Python<'_>) -> PyResult<Bound<'_, PyTuple>> {
        let selectors = security_columns()
            .iter()
            .map(|column| Self::of_column(py, column))
            .collect::<PyResult<Vec<_>>>()?;
        PyTuple::new(py, selectors)
    }
}

fn checked_header_name(name: &str) -> PyResult<()> {
    if name.is_empty() || name.contains(':') {
        return Err(PyValueError::new_err(format!(
            "a header name is not empty and has no colon, not {name:?}"
        )));
    }
    Ok(())
}

const fn form(owner: Owner, method: &'static str, column: Column) -> Form {
    Form {
        column,
        method,
        owner,
    }
}

fn header_code(py: Python<'_>, name: &str, read: Read) -> PyResult<String> {
    let quoted = python_repr(py, Some(name))?;
    if read == Read::Text {
        return Ok(format!("Header({quoted})"));
    }
    Ok(format!("Header({quoted}).{}()", read.method()))
}

fn header_column(name: &str, read: Read) -> Column {
    let known = HEADER_FORMS
        .iter()
        .find(|row| row.read == read && row.header.eq_ignore_ascii_case(name));
    if let Some(row) = known {
        return row.column.clone();
    }
    read.reading().map_or_else(
        || Column::Header(name.to_owned()),
        |reading| Column::HeaderAs {
            name: name.to_owned(),
            reading,
        },
    )
}

fn security_columns() -> Vec<Column> {
    let defaults = Column::defaults();
    Column::catalogue()
        .into_iter()
        .filter(|column| {
            *column != Column::Raw && (defaults.contains(column) || column.is_opt_in())
        })
        .collect()
}

pub(crate) fn selected_columns(arguments: &Bound<'_, PyTuple>) -> PyResult<Vec<Column>> {
    if arguments.is_empty() {
        return Ok(Column::defaults());
    }
    arguments
        .iter()
        .enumerate()
        .map(|(index, argument)| selector_column(&argument, index))
        .collect()
}

fn selector_column(argument: &Bound<'_, PyAny>, index: usize) -> PyResult<Column> {
    if let Ok(selector) = argument.cast::<Selector>() {
        return Ok(selector.get().column().clone());
    }
    Err(PyTypeError::new_err(not_a_selector(
        argument,
        index.saturating_add(1),
    )?))
}

fn not_a_selector(argument: &Bound<'_, PyAny>, place: usize) -> PyResult<String> {
    let base = "select takes selectors such as Header('Subject') or Body()";
    if let Ok(class) = argument.cast::<PyType>() {
        let name = class.name()?;
        return Ok(format!(
            "{base}, not the class {name} (argument {place}); call it: {name}()"
        ));
    }
    let name = argument.get_type().name()?;
    let hint = if argument.is_instance_of::<MessageSelector>() {
        "; call a method, such as Message().position()"
    } else if argument.is_instance_of::<SecuritySelector>() {
        "; call a method, such as Security().dmarc()"
    } else if argument.is_instance_of::<PyList>() || argument.is_instance_of::<PyTuple>() {
        "; pass them as arguments: select(Header('Subject'), Body())"
    } else if argument.is_instance_of::<PyString>() {
        "; name a header with Header('Subject')"
    } else {
        ""
    };
    Ok(format!("{base}, not {name} (argument {place}){hint}"))
}
