//! The ``Column`` enum: one Python member per fixed catalogue column, and the named groups of
//! them that ``Mailbox.select`` takes.
#![expect(
    clippy::multiple_inherent_impl,
    reason = "#[pymethods] must sit alone in its impl block, and the crate-internal helpers \
              cannot join it"
)]

use std::borrow::Cow;
use std::hash::{DefaultHasher, Hash as _, Hasher as _};

use mboxturbo::Column;
use pyo3::exceptions::PyRuntimeError;
use pyo3::prelude::*;
use pyo3::types::PyTuple;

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
    /// The ``auth_results`` column.
    AuthResults,
    /// The ``authentication_results`` column.
    AuthenticationResults,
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
    /// The core column this member names.
    #[expect(clippy::too_many_lines, reason = "one arm per catalogue column")]
    const fn core(self) -> Column {
        match self {
            Self::ArcSets => Column::ArcSets,
            Self::AttachmentNames => Column::AttachmentNames,
            Self::AttachmentSha256 => Column::AttachmentSha256,
            Self::AttachmentSizes => Column::AttachmentSizes,
            Self::AttachmentTypes => Column::AttachmentTypes,
            Self::AuthResults => Column::AuthResults,
            Self::AuthenticationResults => Column::AuthenticationResults,
            Self::Cc => Column::Cc,
            Self::Date => Column::Date,
            Self::DateOffsetMinutes => Column::DateOffsetMinutes,
            Self::DkimSignature => Column::DkimSignature,
            Self::DkimSignatures => Column::DkimSignatures,
            Self::From => Column::From,
            Self::Html => Column::Html,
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

    /// The catalogue columns `keep` accepts, in catalogue order, as a tuple of members.
    fn group(py: Python<'_>, keep: impl Fn(&Column) -> bool) -> PyResult<Bound<'_, PyTuple>> {
        let members = Column::catalogue()
            .iter()
            .filter(|column| keep(column))
            .map(Self::of)
            .collect::<PyResult<Vec<_>>>()?;
        PyTuple::new(py, members)
    }

    /// The member naming `column`; `RuntimeError` for a catalogue column this enum lacks, which
    /// means the bindings fell behind the core catalogue.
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
            Column::AuthResults => Self::AuthResults,
            Column::AuthenticationResults => Self::AuthenticationResults,
            Column::Cc => Self::Cc,
            Column::Date => Self::Date,
            Column::DateOffsetMinutes => Self::DateOffsetMinutes,
            Column::DkimSignature => Self::DkimSignature,
            Column::DkimSignatures => Self::DkimSignatures,
            Column::From => Self::From,
            Column::Html => Self::Html,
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

/// The catalogue name `requested` gives: a ``Column`` member's name, or the string itself;
/// `TypeError` for anything else.
pub(crate) fn requested_name(requested: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(member) = requested.cast::<CatalogueColumn>() {
        return Ok(member.get().core().name().into_owned());
    }
    requested.extract()
}
