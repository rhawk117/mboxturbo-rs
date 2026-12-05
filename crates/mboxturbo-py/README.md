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

The full documentation, including the Arrow and Parquet pipeline, is in the repository README: https://github.com/rhawk117/mboxturbo-rs
