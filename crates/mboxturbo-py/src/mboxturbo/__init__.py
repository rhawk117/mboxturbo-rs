"""Random access, parallel indexing and Rust-parsed messages for mbox files.

Open a mailbox with ``Mailbox`` (as a context manager), read messages by position,
pick columns with ``Mailbox.select``, narrow rows with
``MailboxColumnSelection.filter_messages`` and write them with
``MailboxColumnSelection.use_exporter``.

See Also
--------
Mailbox : An indexed, memory-mapped mbox file, usable as a sequence of messages.
MailboxColumnSelection : Columns and rows of a mailbox, readable as an Arrow stream.
build_index : Write a mailbox's index file without opening it for reading.
"""

from mboxturbo._auth import AuthMethod
from mboxturbo._bin import MboxTurboBinNotFoundError, find_mboxturbo_bin
from mboxturbo._columns import SOC_COLUMNS
from mboxturbo._core import (
    Address,
    Attachment,
    Cancelled,
    CancelToken,
    CorruptIndexError,
    DatetimeRange,
    HeaderBuilder,
    HeaderFilters,
    Mailbox,
    MailboxColumnSelection,
    MailboxExporterOptions,
    MboxTurboError,
    Message,
    ParquetExporter,
    Positions,
    Predicate,
    StaleIndexError,
    TrustedRelays,
    VerdictBuilder,
    build_index,
    column_names,
    disable_memory_leak_warnings,
    header,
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
    'SOC_COLUMNS',
    'Address',
    'ArrowBatchLike',
    'ArrowSchemaLike',
    'Attachment',
    'AuthMethod',
    'ByteSink',
    'CancelToken',
    'Cancelled',
    'ColumnSelectionOptions',
    'Compression',
    'CorruptIndexError',
    'DatetimeRange',
    'HeaderBuilder',
    'HeaderFilters',
    'Mailbox',
    'MailboxColumnSelection',
    'MailboxExporter',
    'MailboxExporterOptions',
    'MboxTurboBinNotFoundError',
    'MboxTurboError',
    'Message',
    'ParquetExporter',
    'ParquetOptions',
    'Positions',
    'Predicate',
    'StaleIndexError',
    'TrustedRelays',
    'VerdictBuilder',
    'build_index',
    'column_names',
    'disable_memory_leak_warnings',
    'find_mboxturbo_bin',
    'header',
    'verdict',
)
