"""Random access, parallel indexing and Rust-parsed messages for mbox files.

Open a mailbox with ``Mailbox`` (as a context manager), read messages by position,
pick columns with ``Mailbox.select``, narrow rows with
``MboxSelection.filter_messages`` and write them with
``MboxSelection.use_exporter``.

See Also
--------
Mailbox : An indexed, memory-mapped mbox file, usable as a sequence of messages.
MboxSelection : Columns and rows of a mailbox, readable as an Arrow stream.
index_mbox_file : Write a mailbox's index file without opening it for reading.
"""

from mboxturbo._bin import MboxTurboBinNotFoundError, find_mboxturbo_binary
from mboxturbo._core import (
    Address,
    Cancelled,
    CancelToken,
    Column,
    CorruptIndexError,
    DatetimeRange,
    EntryAttachment,
    Mailbox,
    MailboxChangedError,
    MailboxExporterOptions,
    MailboxLockedError,
    MailboxLockWarning,
    MboxEntries,
    MboxEntry,
    MboxMessage,
    MboxSelection,
    MboxTurboError,
    MessageBody,
    MessageHeaders,
    ParquetExporter,
    Positions,
    StaleIndexError,
    TrustedRelays,
    disable_memory_leak_warnings,
    index_mbox_file,
)
from mboxturbo._interfaces import (
    ArrowBatchLike,
    ArrowSchemaLike,
    ByteSink,
    MailboxExporter,
)
from mboxturbo._type_shed import ColumnSelectionOptions, Compression, ParquetOptions

__all__ = (
    'Address',
    'ArrowBatchLike',
    'ArrowSchemaLike',
    'ByteSink',
    'CancelToken',
    'Cancelled',
    'Column',
    'ColumnSelectionOptions',
    'Compression',
    'CorruptIndexError',
    'DatetimeRange',
    'EntryAttachment',
    'Mailbox',
    'MailboxChangedError',
    'MailboxExporter',
    'MailboxExporterOptions',
    'MailboxLockWarning',
    'MailboxLockedError',
    'MboxEntries',
    'MboxEntry',
    'MboxMessage',
    'MboxSelection',
    'MboxTurboBinNotFoundError',
    'MboxTurboError',
    'MessageBody',
    'MessageHeaders',
    'ParquetExporter',
    'ParquetOptions',
    'Positions',
    'StaleIndexError',
    'TrustedRelays',
    'disable_memory_leak_warnings',
    'find_mboxturbo_binary',
    'index_mbox_file',
)
