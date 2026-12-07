use std::cell::OnceCell;
use std::fmt::Debug;
use std::ops::Range;

use arrow_array::ArrayRef;
use arrow_schema::ArrowError;
use mboxturbo_headers::TrustSet;

use crate::message::Timestamp;
use crate::message::fields::{self, Mail};

pub(crate) trait ColumnBuilder: Debug + Send {
    fn append(&mut self, record: &Record<'_>);

    fn finish(&mut self) -> Result<ArrayRef, ArrowError>;
}

pub(crate) struct Record<'mail> {
    date: OnceCell<Option<Timestamp>>,
    mail: Option<&'mail Mail<'mail>>,
    position: usize,
    raw: &'mail [u8],
    span: Range<usize>,
    trust: Option<&'mail TrustSet>,
}

impl<'mail> Record<'mail> {
    pub(crate) fn date(&self) -> Option<Timestamp> {
        *self.date.get_or_init(|| fields::date(self.raw))
    }

    pub(crate) const fn mail(&self) -> Option<&'mail Mail<'mail>> {
        self.mail
    }

    pub(crate) const fn new(position: usize, span: Range<usize>, raw: &'mail [u8]) -> Self {
        Self {
            date: OnceCell::new(),
            mail: None,
            position,
            raw,
            span,
            trust: None,
        }
    }

    pub(crate) const fn position(&self) -> usize {
        self.position
    }

    pub(crate) const fn raw(&self) -> &'mail [u8] {
        self.raw
    }

    pub(crate) const fn span(&self) -> &Range<usize> {
        &self.span
    }

    pub(crate) const fn trust(&self) -> Option<&'mail TrustSet> {
        self.trust
    }

    pub(crate) const fn with_mail(mut self, mail: Option<&'mail Mail<'mail>>) -> Self {
        self.mail = mail;
        self
    }

    pub(crate) const fn with_trust(mut self, trust: Option<&'mail TrustSet>) -> Self {
        self.trust = trust;
        self
    }
}
