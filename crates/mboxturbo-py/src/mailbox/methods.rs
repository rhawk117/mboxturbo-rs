#![expect(
    clippy::too_many_arguments,
    reason = "pyo3's generated wrapper for #[pymethods] takes the interpreter, the receiver and \
              the raw argument arrays as parameters; the lint fires at the macro call site, so an \
              expectation on the impl block is unfulfilled and it must stay at module scope"
)]

use super::*;

#[pymethods]
impl Mailbox {
    /// Whether a message with ``item``'s raw bytes is in the mailbox; ``False`` for anything
    /// that is not an ``MboxEntry`` or ``MboxMessage``, ``ValueError`` once closed.
    fn __contains__(&self, item: &Bound<'_, PyAny>) -> PyResult<bool> {
        let len = self.__len__()?;
        Ok(self.find(item, 0..len)?.is_some())
    }

    /// Returns the mailbox itself so ``with`` closes it on exit.
    const fn __enter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// Closes the mailbox; never suppresses the exception in flight.
    #[pyo3(signature = (*_exc_info))]
    fn __exit__(&self, _exc_info: &Bound<'_, PyTuple>) {
        self.slot.clear();
    }

    /// The ``MboxEntry`` at an integer position (negative counts from the end) or a list of
    /// entries for a slice of any step. Each entry is a full copy of its mail and a slice holds
    /// full copies of every mail in it, so loop or use ``select()`` on large files. The entries
    /// stay readable after ``close()``. ``IndexError`` when the position is out of range,
    /// ``MboxTurboError`` naming a position whose message cannot be read, ``ValueError`` once
    /// closed. The interpreter is released while the mail is copied.
    fn __getitem__(&self, py: Python<'_>, key: &Bound<'_, PyAny>) -> PyResult<Py<PyAny>> {
        let mailbox = self.slot.get()?;
        if let Ok(slice) = key.cast::<PySlice>() {
            let positions = slice_positions(&mailbox, slice)?;
            let read = py.detach(|| read_positions(mailbox, positions))?;
            let entries: Vec<PyMboxEntry> = read
                .into_iter()
                .map(|entry| entry.into_python(py))
                .collect();
            return entries.into_py_any(py);
        }
        let position = key
            .extract::<isize>()
            .map_err(|error| overflow_as_out_of_range(py, error))?;
        let resolved = resolve(position, mailbox.len()).ok_or_else(out_of_range)?;
        py.detach(|| ReadEntry::at(&mailbox, resolved, AttachmentLoad::Lazy))
            .ok_or_else(|| lookup_failed(&mailbox, resolved))?
            .into_python(py)
            .into_py_any(py)
    }

    /// A fresh iterator over every message as an ``MboxEntry``, in file order, each holding a
    /// full copy of its mail; ``ValueError`` once closed. ``select()`` is the fast way to read a
    /// few fields.
    fn __iter__(&self) -> PyResult<EntryIterator> {
        Ok(MboxEntries::new(self.slot.get()?).fresh_iterator())
    }

    /// The number of messages; ``ValueError`` once closed.
    fn __len__(&self) -> PyResult<usize> {
        Ok(self.slot.get()?.len())
    }

    /// ``Mailbox(messages=N)``, or ``Mailbox(closed)`` once closed.
    fn __repr__(&self) -> String {
        self.slot.get().map_or_else(
            |_| "Mailbox(closed)".to_owned(),
            |mailbox| format!("Mailbox(messages={})", mailbox.len()),
        )
    }

    /// A fresh iterator over every message as an ``MboxEntry``, last first; ``ValueError`` once
    /// closed.
    fn __reversed__(&self) -> PyResult<ReversedIterator> {
        let mailbox = self.slot.get()?;
        Ok(ReversedIterator {
            cursor: Cursor::new(),
            remaining: mailbox.len(),
            mailbox,
        })
    }

    /// Yields lists of up to ``size`` messages whose bodies and attachments are already decoded,
    /// in parallel in Rust, while the next batch is read ahead. For passes that read only
    /// header fields, plain iteration is faster: it never decodes bodies.
    fn batches(&self, size: usize) -> PyResult<BatchIterator> {
        if size == 0 {
            return Err(PyValueError::new_err("batch size must be positive"));
        }
        Ok(BatchIterator {
            mailbox: self.slot.get()?,
            size,
            cursor: Cursor::new(),
        })
    }

    /// Releases this handle. Iterators, ``entries()`` objects, selections and Arrow streams
    /// already taken keep the mapping, and with it the lock, alive until they are dropped; an
    /// ``MboxEntry`` does not, and stays readable.
    fn close(&self) {
        self.slot.clear();
    }

    /// The number of messages whose raw bytes are ``item``'s; ``ValueError`` once closed.
    fn count(&self, item: &Bound<'_, PyAny>) -> PyResult<usize> {
        let mailbox = self.slot.get()?;
        let Some(raw) = raw_of(item) else {
            return Ok(0);
        };
        Ok((0..mailbox.len())
            .filter(|&position| mailbox.raw(position) == Some(raw))
            .count())
    }

    /// Every message as an ``MboxEntry``, in mailbox order. An entry holds a full copy of its
    /// mail, so a list of entries holds full copies. The result can be looped over more than once
    /// and keeps working after ``close()``, and so do the entries; ``ValueError`` if the mailbox is
    /// already closed.
    fn entries(&self) -> PyResult<MboxEntries> {
        Ok(MboxEntries::new(self.slot.get()?))
    }

    /// The first position in ``start:stop`` (slice rules, negative counting from the end) of a
    /// message whose raw bytes are ``item``'s; ``ValueError`` when there is none or once closed.
    #[pyo3(signature = (item, start = 0, stop = None))]
    fn index(&self, item: &Bound<'_, PyAny>, start: isize, stop: Option<isize>) -> PyResult<usize> {
        let len = self.__len__()?;
        let from = clamp(start, len);
        let to = stop.map_or(len, |end| clamp(end, len));
        self.find(item, from..to.max(from))?
            .ok_or_else(|| PyValueError::new_err("message is not in the mailbox"))
    }

    /// Opens ``path`` with its index, kept where the class documentation says.
    ///
    /// Neither ``path`` nor the index file may be written or truncated while the mailbox, an
    /// iterator, an ``entries()`` object, a selection or an Arrow stream taken from it is alive
    /// (an ``MboxEntry`` does not count); a violation is undefined behaviour (a crash), not
    /// an exception.
    #[new]
    #[pyo3(signature = (path, *, index = None))]
    fn new(py: Python<'_>, path: PathBuf, index: Option<PathBuf>) -> PyResult<Self> {
        let given = &path;
        let opened = py.detach(move || open_mapped(given, index.as_deref()));
        let mailbox = opened.map_err(|error| into_py_err(py, *error))?;
        warn_if_unlocked(py, &path, &mailbox)?;
        warn_if_no_crash_message(py, &path, &mailbox)?;
        Ok(Self {
            path,
            slot: Slot(RwLock::new(Some(Arc::new(mailbox)))),
        })
    }

    /// Writes the message index to ``path`` atomically.
    fn save_index(&self, py: Python<'_>, path: PathBuf) -> PyResult<()> {
        let mailbox = self.slot.get()?;
        py.detach(move || mailbox.message_index().save(&path).map_err(Box::new))
            .map_err(|error| into_py_err(py, *error))
    }

    /// Selects what to read from every message, in the order given, as ``options`` (a
    /// ``ColumnSelectionOptions`` mapping) says: ``select(Header('Subject'), Body().text())``.
    /// Without selectors it reads the default columns. ``ValueError`` for an unknown option
    /// key, ``TypeError`` for an argument that is not a selector, such as a list or a string.
    /// Narrow the rows with ``filter_messages``.
    #[pyo3(signature = (*selectors, options = None))]
    fn select(
        &self,
        selectors: &Bound<'_, PyTuple>,
        options: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<MboxSelection> {
        let chosen = SelectionOptions::from_python(options)?;
        let columns = selected_columns(selectors)?;
        Ok(select_columns(self.slot.get()?, columns, chosen))
    }
}

#[pymethods]
impl BatchIterator {
    /// Returns the iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The next unclaimed batch, shorter at the end of the file, or ``None`` (ending iteration)
    /// once all are claimed. The interpreter is released while the batch is parsed.
    fn __next__(&self, py: Python<'_>) -> PyResult<Option<Vec<PyMboxMessage>>> {
        let start = self.cursor.advance(self.size);
        if start >= self.mailbox.len() {
            return Ok(None);
        }
        let end = start.saturating_add(self.size);
        let batch: PyResult<Vec<PyMboxMessage>> = py.detach(|| {
            self.mailbox.prefetch(end..end.saturating_add(self.size));
            (start..end.min(self.mailbox.len()))
                .into_par_iter()
                .map(|position| parsed(&self.mailbox, position))
                .collect()
        });
        batch.map(Some)
    }
}

#[pymethods]
impl ReversedIterator {
    /// The iterator itself.
    const fn __iter__(slf: Bound<'_, Self>) -> Bound<'_, Self> {
        slf
    }

    /// The entries not yet claimed; a hint only, since other threads may claim concurrently.
    fn __length_hint__(&self) -> usize {
        self.remaining.saturating_sub(self.cursor.position())
    }

    /// The previous entry, or ``None`` (ending iteration) past the first. The interpreter is
    /// released while the entry is made.
    fn __next__(&self, py: Python<'_>) -> PyResult<Option<PyMboxEntry>> {
        let claimed = self.cursor.advance(1);
        let Some(position) = self
            .remaining
            .checked_sub(claimed)
            .and_then(|past| past.checked_sub(1))
        else {
            return Ok(None);
        };
        let read = py
            .detach(|| ReadEntry::at(&self.mailbox, position, AttachmentLoad::Lazy))
            .ok_or_else(|| lookup_failed(&self.mailbox, position))?;
        Ok(Some(read.into_python(py)))
    }
}

/// Indexes the mbox at ``path`` afresh and writes the index to ``dest`` (``<path>.mbxidx`` when
/// ``None``) atomically; both arguments are positional-only; returns the index path. ``OSError``
/// when the mbox cannot be read or the index cannot be written. The interpreter is released while
/// it works. Neither the mbox nor the index file may be written or truncated by anyone while the
/// call runs; Python cannot enforce this, and a violation is undefined behaviour (a crash), not
/// an exception.
#[pyfunction]
#[pyo3(signature = (path, dest = None, /))]
pub(crate) fn index_mbox_file(
    py: Python<'_>,
    path: PathBuf,
    dest: Option<PathBuf>,
) -> PyResult<PathBuf> {
    let target = dest.unwrap_or_else(|| sidecar(&path));
    py.detach(move || {
        let builder = MailboxBuilder::new().index(IndexPolicy::Memory);
        let mailbox = open_builder(&builder, &path)?;
        mailbox.message_index().save(&target).map_err(Box::new)?;
        Ok(target)
    })
    .map_err(|error: Box<mboxturbo::MboxTurboError>| into_py_err(py, *error))
}

/// Stops every ``Mailbox`` from warning when it is garbage-collected while open, for the rest of
/// the process.
#[pyfunction]
pub(crate) fn disable_memory_leak_warnings() {
    LEAK_WARNINGS.store(false, Ordering::Relaxed);
}
