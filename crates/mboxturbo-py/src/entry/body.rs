use std::borrow::Cow;
use std::sync::Arc;

use pyo3::prelude::*;

use crate::entry::EntryData;

/// The decoded bodies of one entry.
///
/// It shares the entry's data, so keeping a body object keeps the whole entry, its raw bytes
/// included, in memory.
#[pyclass(frozen, module = "mboxturbo", name = "MessageBody")]
#[derive(Debug)]
pub(crate) struct PyMessageBody {
    entry: Arc<EntryData>,
}

impl PyMessageBody {
    fn body(&self) -> &mboxturbo::MessageBody {
        self.entry.mail.body()
    }

    pub(super) const fn new(entry: Arc<EntryData>) -> Self {
        Self { entry }
    }
}

#[pymethods]
impl PyMessageBody {
    /// ``MessageBody(plain_text=N, html=N, parsed=True)`` with ``N`` the number of bodies in
    /// each list.
    fn __repr__(&self) -> String {
        format!(
            "MessageBody(plain_text={}, html={}, parsed={})",
            self.body().text_bodies().count(),
            self.body().html_bodies().count(),
            if self.body().is_parsed() {
                "True"
            } else {
                "False"
            }
        )
    }

    /// HTML bodies; a text-only message yields its text converted to HTML. Converted versions
    /// are computed on each read.
    #[getter]
    fn html(&self) -> Vec<Cow<'_, str>> {
        self.body().html_bodies().collect()
    }

    /// ``False`` when the message could not be parsed, in which case both body lists are empty;
    /// ``True`` for a parsed message, even one with no body.
    #[getter]
    fn is_parsed(&self) -> bool {
        self.body().is_parsed()
    }

    /// Plain-text bodies; an HTML-only message yields its HTML converted to text. Converted
    /// versions are computed on each read.
    #[getter]
    fn plain_text(&self) -> Vec<Cow<'_, str>> {
        self.body().text_bodies().collect()
    }
}
