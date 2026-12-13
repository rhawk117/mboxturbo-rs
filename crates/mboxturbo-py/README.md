# mboxturbo (Python)

Python bindings for the mboxturbo Rust crate: offset-indexed random access, parallel indexing and Rust-parsed messages for large mbox files. A mailbox is memory-mapped and indexed once, so `select()` reads only the fields you name, and `mailbox[i]` copies one whole message out as an `MboxEntry`. Requires CPython 3.14 or free-threaded 3.14t.

The main entry points are `Mailbox` (open, index, `select`, `entries`), the selectors `Header`, `Body`, `Attachment`, `Message` and `Security`, `MboxEntry` and `EntryAttachment` (a whole message and its parts), `ColumnSelectionOptions`, `TrustedRelays`, the `DatetimeRange` and `Positions` filters for `MboxSelection.filter_messages(...)`, `MboxSelection.use_exporter` with `ParquetExporter` or your own `MailboxExporter` for writing Arrow-based exports, and `index_mbox_file` for writing an index file.

```python
from mboxturbo import Header, Mailbox

with Mailbox('inbox.mbox') as mailbox:
    print(len(mailbox), mailbox[-1].headers.subject)

    for subject, senders in mailbox.select(Header('Subject'), Header('From').addresses()):
        print(subject, senders)

    for entry in mailbox:
        print(entry.headers.get_all('Received'))
```

`select()` is the fast way to read mail: a loop over its rows costs from 0.33 to 6 microseconds per message, against 6 to 11 for a loop over entries (8,000 messages, one thread, page cache warm). An `MboxEntry` holds a full copy of its mail, so a list or a slice of entries holds full copies; loop, or use `select()`, on large files. Entries and rows stay usable after `close()`.

Without `index=`, opening a mailbox saves its index beside it as `<mailbox path>.mbxidx` and reuses it while it matches. The command-line exporter, installed with `pip install "mboxturbo[cli]"`, uses the same sidecar.

## File stability

Opening a mailbox takes shared locks that refuse a cooperating writer: `MailboxLockedError` is raised at open when a writer holds the file locked. When the filesystem cannot lock the file, the open succeeds and emits a `MailboxLockWarning`, because a writer is then not kept out. The locks last until the last iterator, `MboxEntries` object, selection or stream taken from the mailbox is dropped, not only until `close()`. Entries and rows do not hold them.

The exports (`use_exporter`) and the Arrow stream (`__arrow_c_stream__`) compare the file with its state at open as they read each batch, and raise `MailboxChangedError` when the file differs. On Unix that means a different length, modification time, change time, permissions or path; on Windows only a different length or modification time. A selection that keeps no messages reads no batch, so it is not checked. Looping over the rows of a selection and its `batches(n)` check the file at each batch and raise `MailboxChangedError` too. Entries, `mailbox[i]`, looping over a mailbox, slices and `filter_messages` do not check; keeping the files unchanged while they are used is the caller's contract. A file truncated or unreadable while one of those reads it ends the process: it prints `mboxturbo: <path> was truncated or could not be read while it was being read; the process cannot continue` and dies by SIGBUS, with no exception to catch. The index file is safe to replace by atomic rename but not to modify in place.

The full documentation, including the Arrow and Parquet pipeline, is in the repository README: https://github.com/rhawk117/mboxturbo-rs
