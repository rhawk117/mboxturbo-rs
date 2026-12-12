# mboxturbo (Python)

Python bindings for the mboxturbo Rust crate: offset-indexed random access, parallel indexing and Rust-parsed messages for large mbox files. A mailbox is memory-mapped and indexed once, so `mailbox[i]` is a lookup and a header read parses only the header block. Requires CPython 3.14 or free-threaded 3.14t.

The main entry points are `Mailbox` (open, index, iterate, `select`), `MboxMessage` and `Attachment` (the parsed view), `ColumnSelectionOptions`, `TrustedRelays` and `AuthenticationMethod`, the `DatetimeRange`, `HeaderFilters` and `Positions` filters for `MailboxColumnSelection.filter_messages(...)`, `MailboxColumnSelection.use_exporter` with `ParquetExporter` or your own `MailboxExporter` for writing Arrow-based exports, and `index_mbox_file` for writing an index file.

```python
from mboxturbo import Mailbox

with Mailbox('inbox.mbox') as mailbox:
    print(len(mailbox), mailbox[-1].subject)
    for message in mailbox:
        print(message.get_all('Received'))
```

Without `index=`, opening a mailbox saves its index beside it as `<mailbox path>.mbxidx` and reuses it while it matches. The command-line exporter, installed with `pip install "mboxturbo[cli]"`, uses the same sidecar.

## File stability

Opening a mailbox takes shared locks that refuse a cooperating writer: `MailboxLockedError` is raised at open when a writer holds the file locked. When the filesystem cannot lock the file, the open succeeds and emits a `MailboxLockWarning`, because a writer is then not kept out. The locks last until the last message, iterator, selection or stream taken from the mailbox is dropped, not only until `close()`.

`filter_messages`, the exports (`use_exporter`) and the Arrow stream (`__arrow_c_stream__`) compare the file with its state at open and raise `MailboxChangedError` when the file differs from its state at open. On Unix that means a different length, modification time, change time, permissions or path; on Windows only a different length or modification time. `mailbox[i]`, iteration, slices and `batches()` do not check; keeping the files unchanged while they are used is the caller's contract. A file truncated or unreadable while one of those reads it ends the process: it prints `mboxturbo: <path> was truncated or could not be read while it was being read; the process cannot continue` and dies by SIGBUS, with no exception to catch. If the SIGBUS handler could not be installed, opening the mailbox emits a `RuntimeWarning` naming it, because a truncated file then kills the process without that line. The index file is safe to replace by atomic rename but not to modify in place.

The full documentation, including the Arrow and Parquet pipeline, is in the repository README: https://github.com/rhawk117/mboxturbo-rs
