//! The unit every column builder reads from: one message as the pipeline sees it.

use std::cell::OnceCell;
use std::fmt::Debug;
use std::ops::Range;

use arrow_array::ArrayRef;
use arrow_schema::ArrowError;
use mboxturbo_headers::TrustSet;

use crate::message::Timestamp;
use crate::message::fields::{self, Mail};

/// Typed builder for one selected column; each message appends exactly one entry per builder.
pub(crate) trait ColumnBuilder: Debug + Send {
    /// Appends this column's value for `record`; absent or unparsed data becomes null or an empty
    /// list, never an error.
    fn append(&mut self, record: &Record<'_>);

    /// Finishes the builder into an Arrow array and resets it for reuse.
    ///
    /// # Errors
    ///
    /// The Arrow error when a structured column's nested arrays do not fit its layout.
    fn finish(&mut self) -> Result<ArrayRef, ArrowError>;
}

/// One message as seen by the column builders: where it sits in the mailbox and its parsed form.
pub(crate) struct Record<'mail> {
    /// The `Date` header, read from `raw` on first use so two date columns share one read.
    date: OnceCell<Option<Timestamp>>,
    /// Parsed message, or `None` when no column needs parsing or the parser rejected or panicked
    /// on it.
    mail: Option<&'mail Mail<'mail>>,
    /// Zero-based index of the message in the mailbox.
    position: usize,
    /// The message's stored bytes, separator line included.
    raw: &'mail [u8],
    /// Byte range of the message in the mailbox file.
    span: Range<usize>,
    /// The trust set of the pipeline, if it has one.
    trust: Option<&'mail TrustSet>,
}

impl<'mail> Record<'mail> {
    /// The message's `Date` header, read from the raw bytes at most once.
    pub(crate) fn date(&self) -> Option<Timestamp> {
        *self.date.get_or_init(|| fields::date(self.raw))
    }

    /// The parsed message, or `None` when no column needs parsing or the parser rejected it.
    pub(crate) const fn mail(&self) -> Option<&'mail Mail<'mail>> {
        self.mail
    }

    /// A record of the message at `position` stored as `raw` over `span`, with no trust set.
    pub(crate) const fn new(
        position: usize,
        span: Range<usize>,
        raw: &'mail [u8],
        mail: Option<&'mail Mail<'mail>>,
    ) -> Self {
        Self {
            date: OnceCell::new(),
            mail,
            position,
            raw,
            span,
            trust: None,
        }
    }

    /// Zero-based index of the message in the mailbox.
    pub(crate) const fn position(&self) -> usize {
        self.position
    }

    /// The message's stored bytes, separator line included.
    pub(crate) const fn raw(&self) -> &'mail [u8] {
        self.raw
    }

    /// Byte range of the message in the mailbox file.
    pub(crate) const fn span(&self) -> &Range<usize> {
        &self.span
    }

    /// The trust set of the pipeline, if it has one.
    pub(crate) const fn trust(&self) -> Option<&'mail TrustSet> {
        self.trust
    }

    /// This record with the pipeline's trust set, if it has one.
    pub(crate) const fn with_trust(mut self, trust: Option<&'mail TrustSet>) -> Self {
        self.trust = trust;
        self
    }
}
