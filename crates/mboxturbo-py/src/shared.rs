use std::convert::identity;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pyo3::prelude::*;

use crate::errors::MboxTurboError;

pub(crate) type SharedMailbox = Arc<mboxturbo::Mailbox>;

#[derive(Debug)]
pub(crate) struct Cursor(AtomicUsize);

impl Cursor {
    #[expect(
        clippy::disallowed_methods,
        reason = "the update closure always returns Some, so try_update never returns Err and \
                  both arms of the Result carry the previous position"
    )]
    pub(crate) fn advance(&self, step: usize) -> usize {
        self.0
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |at| {
                Some(at.saturating_add(step))
            })
            .unwrap_or_else(identity)
    }

    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    pub(crate) fn position(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

// A position inside the mailbox whose message cannot be read, so not an ``IndexError``.
pub(crate) fn lookup_failed(mailbox: &SharedMailbox, position: usize) -> PyErr {
    MboxTurboError::new_err(format!(
        "message {position} of {} could not be read from the mailbox",
        mailbox.len()
    ))
}
