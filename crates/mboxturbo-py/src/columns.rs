#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal helpers \
              cannot join it"
)]

mod methods;

use std::borrow::Cow;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use mboxturbo::Column;
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyTuple, PyType};

use crate::selectors::{MessageSelector, SecuritySelector, Selector};

/// A fixed column of the catalogue. Its string form is the catalogue name ``select`` accepts,
/// and the static methods return the named groups as tuples in catalogue order. Columns of
/// arbitrary headers have no member; name them as ``header:<Name>`` strings.
#[pyclass(
    frozen,
    name = "Column",
    rename_all = "SCREAMING_SNAKE_CASE",
    module = "mboxturbo"
)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CatalogueColumn {
    /// The ``arc_sets`` column.
    ArcSets,
    /// The ``attachment_names`` column.
    AttachmentNames,
    /// The ``attachment_sha256`` column.
    AttachmentSha256,
    /// The ``attachment_sizes`` column.
    AttachmentSizes,
    /// The ``attachment_types`` column.
    AttachmentTypes,
    /// The ``attachments`` column.
    Attachments,
    /// The ``auth_results`` column.
    AuthResults,
    /// The ``authentication_results`` column.
    AuthenticationResults,
    /// The ``body`` column.
    Body,
    /// The ``cc`` column.
    Cc,
    /// The ``date`` column.
    Date,
    /// The ``date_offset_minutes`` column.
    DateOffsetMinutes,
    /// The ``dkim_signature`` column.
    DkimSignature,
    /// The ``dkim_signatures`` column.
    DkimSignatures,
    /// The ``from`` column.
    From,
    /// The ``html`` column.
    Html,
    /// The ``inline_part_names`` column.
    InlinePartNames,
    /// The ``inline_part_sha256`` column.
    InlinePartSha256,
    /// The ``inline_part_sizes`` column.
    InlinePartSizes,
    /// The ``inline_part_types`` column.
    InlinePartTypes,
    /// The ``inline_parts`` column.
    InlineParts,
    /// The ``message_id`` column.
    MessageId,
    /// The ``microsoft_antispam`` column.
    MicrosoftAntispam,
    /// The ``offset`` column.
    Offset,
    /// The ``position`` column.
    Position,
    /// The ``raw`` column.
    Raw,
    /// The ``received`` column.
    Received,
    /// The ``received_hops`` column.
    ReceivedHops,
    /// The ``received_spf`` column.
    ReceivedSpf,
    /// The ``received_spf_parsed`` column.
    ReceivedSpfParsed,
    /// The ``reply_to`` column.
    ReplyTo,
    /// The ``return_path`` column.
    ReturnPath,
    /// The ``size`` column.
    Size,
    /// The ``subject`` column.
    Subject,
    /// The ``text`` column.
    Text,
    /// The ``to`` column.
    To,
    /// The ``verdict_compauth`` column.
    VerdictCompauth,
    /// The ``verdict_dkim`` column.
    VerdictDkim,
    /// The ``verdict_dmarc`` column.
    VerdictDmarc,
    /// The ``verdict_spf`` column.
    VerdictSpf,
}

impl CatalogueColumn {
    #[expect(clippy::too_many_lines, reason = "one arm per catalogue column")]
    const fn core(self) -> Column {
        match self {
            Self::ArcSets => Column::ArcSets,
            Self::AttachmentNames => Column::AttachmentNames,
            Self::AttachmentSha256 => Column::AttachmentSha256,
            Self::AttachmentSizes => Column::AttachmentSizes,
            Self::AttachmentTypes => Column::AttachmentTypes,
            Self::Attachments => Column::Attachments,
            Self::AuthResults => Column::AuthResults,
            Self::AuthenticationResults => Column::AuthenticationResults,
            Self::Body => Column::Body,
            Self::Cc => Column::Cc,
            Self::Date => Column::Date,
            Self::DateOffsetMinutes => Column::DateOffsetMinutes,
            Self::DkimSignature => Column::DkimSignature,
            Self::DkimSignatures => Column::DkimSignatures,
            Self::From => Column::From,
            Self::Html => Column::Html,
            Self::InlinePartNames => Column::InlinePartNames,
            Self::InlinePartSha256 => Column::InlinePartSha256,
            Self::InlinePartSizes => Column::InlinePartSizes,
            Self::InlinePartTypes => Column::InlinePartTypes,
            Self::InlineParts => Column::InlineParts,
            Self::MessageId => Column::MessageId,
            Self::MicrosoftAntispam => Column::MicrosoftAntispam,
            Self::Offset => Column::Offset,
            Self::Position => Column::Position,
            Self::Raw => Column::Raw,
            Self::Received => Column::Received,
            Self::ReceivedHops => Column::ReceivedHops,
            Self::ReceivedSpf => Column::ReceivedSpf,
            Self::ReceivedSpfParsed => Column::ReceivedSpfParsed,
            Self::ReplyTo => Column::ReplyTo,
            Self::ReturnPath => Column::ReturnPath,
            Self::Size => Column::Size,
            Self::Subject => Column::Subject,
            Self::Text => Column::Text,
            Self::To => Column::To,
            Self::VerdictCompauth => Column::VerdictCompauth,
            Self::VerdictDkim => Column::VerdictDkim,
            Self::VerdictDmarc => Column::VerdictDmarc,
            Self::VerdictSpf => Column::VerdictSpf,
        }
    }

    fn group(py: Python<'_>, keep: impl Fn(&Column) -> bool) -> PyResult<Bound<'_, PyTuple>> {
        let members = Column::catalogue()
            .iter()
            .filter(|column| keep(column))
            .map(Self::of)
            .collect::<PyResult<Vec<_>>>()?;
        PyTuple::new(py, members)
    }

    #[expect(clippy::too_many_lines, reason = "one arm per catalogue column")]
    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "Column is #[non_exhaustive]; header columns and any column the core adds \
                  without a member must raise here"
    )]
    fn of(column: &Column) -> PyResult<Self> {
        let member = match column {
            Column::ArcSets => Self::ArcSets,
            Column::AttachmentNames => Self::AttachmentNames,
            Column::AttachmentSha256 => Self::AttachmentSha256,
            Column::AttachmentSizes => Self::AttachmentSizes,
            Column::AttachmentTypes => Self::AttachmentTypes,
            Column::Attachments => Self::Attachments,
            Column::AuthResults => Self::AuthResults,
            Column::AuthenticationResults => Self::AuthenticationResults,
            Column::Body => Self::Body,
            Column::Cc => Self::Cc,
            Column::Date => Self::Date,
            Column::DateOffsetMinutes => Self::DateOffsetMinutes,
            Column::DkimSignature => Self::DkimSignature,
            Column::DkimSignatures => Self::DkimSignatures,
            Column::From => Self::From,
            Column::Html => Self::Html,
            Column::InlinePartNames => Self::InlinePartNames,
            Column::InlinePartSha256 => Self::InlinePartSha256,
            Column::InlinePartSizes => Self::InlinePartSizes,
            Column::InlinePartTypes => Self::InlinePartTypes,
            Column::InlineParts => Self::InlineParts,
            Column::MessageId => Self::MessageId,
            Column::MicrosoftAntispam => Self::MicrosoftAntispam,
            Column::Offset => Self::Offset,
            Column::Position => Self::Position,
            Column::Raw => Self::Raw,
            Column::Received => Self::Received,
            Column::ReceivedHops => Self::ReceivedHops,
            Column::ReceivedSpf => Self::ReceivedSpf,
            Column::ReceivedSpfParsed => Self::ReceivedSpfParsed,
            Column::ReplyTo => Self::ReplyTo,
            Column::ReturnPath => Self::ReturnPath,
            Column::Size => Self::Size,
            Column::Subject => Self::Subject,
            Column::Text => Self::Text,
            Column::To => Self::To,
            Column::VerdictCompauth => Self::VerdictCompauth,
            Column::VerdictDkim => Self::VerdictDkim,
            Column::VerdictDmarc => Self::VerdictDmarc,
            Column::VerdictSpf => Self::VerdictSpf,
            other => {
                return Err(PyRuntimeError::new_err(format!(
                    "catalogue column {:?} has no Column member",
                    other.name()
                )));
            },
        };
        Ok(member)
    }
}

pub(crate) fn security_columns() -> Vec<Column> {
    let defaults = Column::defaults();
    Column::catalogue()
        .into_iter()
        .filter(|column| {
            *column != Column::Raw && (defaults.contains(column) || column.is_opt_in())
        })
        .collect()
}

pub(crate) fn requested_name(requested: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(member) = requested.cast::<CatalogueColumn>() {
        return Ok(member.get().core().name().into_owned());
    }
    requested.extract()
}

pub(crate) fn selected_columns(arguments: &Bound<'_, PyTuple>) -> PyResult<Vec<Column>> {
    let [only] = arguments.as_slice() else {
        return arguments
            .iter()
            .enumerate()
            .map(|(index, argument)| selector_column(&argument, index))
            .collect();
    };
    if is_list_form(only) {
        return listed_columns(only);
    }
    Ok(vec![selector_column(only, 0)?])
}

fn is_list_form(argument: &Bound<'_, PyAny>) -> bool {
    !(argument.is_instance_of::<Selector>()
        || argument.is_instance_of::<MessageSelector>()
        || argument.is_instance_of::<SecuritySelector>()
        || argument.is_instance_of::<PyType>())
}

fn listed_columns(requested: &Bound<'_, PyAny>) -> PyResult<Vec<Column>> {
    if requested.is_none() {
        return Ok(Column::defaults());
    }
    let names = requested
        .extract::<Vec<Bound<'_, PyAny>>>()?
        .iter()
        .map(requested_name)
        .collect::<PyResult<Vec<_>>>()?;
    Column::parse_all(&names).map_err(|error| PyValueError::new_err(error.to_string()))
}

fn selector_column(argument: &Bound<'_, PyAny>, index: usize) -> PyResult<Column> {
    if let Ok(selector) = argument.cast::<Selector>() {
        return Ok(selector.get().column().clone());
    }
    Err(PyTypeError::new_err(not_a_selector(
        argument,
        index.saturating_add(1),
    )))
}

fn not_a_selector(argument: &Bound<'_, PyAny>, place: usize) -> String {
    let base = "select takes selectors such as Header('Subject') or Body()";
    if let Ok(class) = argument.cast::<PyType>() {
        let name = class
            .name()
            .map_or_else(|_| String::new(), |name| name.to_string());
        return format!("{base}, not the class {name} (argument {place}); call it: {name}()");
    }
    let name = argument
        .get_type()
        .name()
        .map_or_else(|_| String::new(), |name| name.to_string());
    let hint = if argument.is_instance_of::<MessageSelector>() {
        "; call a method, such as Message().position()"
    } else if argument.is_instance_of::<SecuritySelector>() {
        "; call a method, such as Security().dmarc()"
    } else {
        ""
    };
    format!("{base}, not {name} (argument {place}){hint}")
}
