"""Random access, parallel indexing and Rust-parsed messages for mbox files.

Open a mailbox with ``Mailbox`` (as a context manager), read messages by position,
pick columns with ``Mailbox.select``, narrow rows with
``MailboxColumnSelection.filter_messages`` and write them with
``MailboxColumnSelection.use_exporter``.

See Also
--------
Mailbox : An indexed, memory-mapped mbox file, usable as a sequence of messages.
MailboxColumnSelection : Columns and rows of a mailbox, readable as an Arrow stream.
index_mbox_file : Write a mailbox's index file without opening it for reading.
"""

from mboxturbo._bin import MboxTurboBinNotFoundError, find_mboxturbo_binary
from mboxturbo._core import (
    Address,
    Attachment,
    AuthenticationMethod,
    Cancelled,
    CancelToken,
    Column,
    CorruptIndexError,
    DatetimeRange,
    HeaderBuilder,
    HeaderFilters,
    Mailbox,
    MailboxChangedError,
    MailboxColumnSelection,
    MailboxExporterOptions,
    MailboxLockedError,
    MailboxLockWarning,
    MboxMessage,
    MboxTurboError,
    ParquetExporter,
    Positions,
    Predicate,
    StaleIndexError,
    TrustedRelays,
    VerdictBuilder,
    disable_memory_leak_warnings,
    header,
    index_mbox_file,
    verdict,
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
    'Attachment',
    'AuthenticationMethod',
    'ByteSink',
    'CancelToken',
    'Cancelled',
    'Column',
    'ColumnSelectionOptions',
    'Compression',
    'CorruptIndexError',
    'DatetimeRange',
    'HeaderBuilder',
    'HeaderFilters',
    'Mailbox',
    'MailboxChangedError',
    'MailboxColumnSelection',
    'MailboxExporter',
    'MailboxExporterOptions',
    'MailboxLockWarning',
    'MailboxLockedError',
    'MboxMessage',
    'MboxTurboBinNotFoundError',
    'MboxTurboError',
    'ParquetExporter',
    'ParquetOptions',
    'Positions',
    'Predicate',
    'StaleIndexError',
    'TrustedRelays',
    'VerdictBuilder',
    'disable_memory_leak_warnings',
    'find_mboxturbo_binary',
    'header',
    'index_mbox_file',
    'verdict',
)
