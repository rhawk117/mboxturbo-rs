use std::borrow::Cow;
use std::sync::Arc;

use pyo3::prelude::*;
use pyo3::types::{PyList, PyTuple};

use crate::entry::EntryData;

/// The decoded bodies of one message.
///
/// The body of an entry shares the entry's data, so keeping it keeps the whole entry, its raw
/// bytes included, in memory. The body of a selected row holds its texts only.
#[pyclass(frozen, module = "mboxturbo", name = "MessageBody")]
#[derive(Debug)]
pub(crate) struct PyMessageBody {
    source: BodySource,
}

#[derive(Debug)]
pub(crate) enum BodySource {
    Entry(Arc<EntryData>),
    Row {
        html: Py<PyTuple>,
        is_parsed: bool,
        plain_text: Py<PyTuple>,
    },
}

impl PyMessageBody {
    pub(super) const fn new(entry: Arc<EntryData>) -> Self {
        Self::of(BodySource::Entry(entry))
    }

    pub(crate) const fn of(source: BodySource) -> Self {
        Self { source }
    }
}

#[pymethods]
impl PyMessageBody {
    /// ``MessageBody(plain_text=N, html=N, parsed=True)`` with ``N`` the number of bodies in
    /// each list.
    fn __repr__(&self, py: Python<'_>) -> String {
        let (plain_text, html) = match &self.source {
            BodySource::Entry(entry) => {
                let body = entry.mail.body();
                (body.text_bodies().count(), body.html_bodies().count())
            },
            BodySource::Row {
                html, plain_text, ..
            } => (plain_text.bind(py).len(), html.bind(py).len()),
        };
        format!(
            "MessageBody(plain_text={plain_text}, html={html}, parsed={})",
            if self.is_parsed() { "True" } else { "False" }
        )
    }

    /// HTML bodies; a text-only message yields its text converted to HTML. Each read gives a new
    /// list, and for the body of an entry computes the converted versions again.
    #[getter]
    fn html<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        match &self.source {
            BodySource::Entry(entry) => python_list(py, entry.mail.body().html_bodies().collect()),
            BodySource::Row { html, .. } => Ok(html.bind(py).to_list()),
        }
    }

    /// ``False`` when the message could not be parsed, in which case both body lists are empty;
    /// ``True`` for a parsed message, even one with no body.
    #[getter]
    fn is_parsed(&self) -> bool {
        match &self.source {
            BodySource::Entry(entry) => entry.mail.body().is_parsed(),
            BodySource::Row { is_parsed, .. } => *is_parsed,
        }
    }

    /// Plain-text bodies; an HTML-only message yields its HTML converted to text. Each read gives
    /// a new list, and for the body of an entry computes the converted versions again.
    #[getter]
    fn plain_text<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        match &self.source {
            BodySource::Entry(entry) => python_list(py, entry.mail.body().text_bodies().collect()),
            BodySource::Row { plain_text, .. } => Ok(plain_text.bind(py).to_list()),
        }
    }
}

fn python_list<'py>(py: Python<'py>, texts: Vec<Cow<'_, str>>) -> PyResult<Bound<'py, PyList>> {
    PyList::new(py, texts)
}
