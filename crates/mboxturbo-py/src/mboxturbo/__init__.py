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

from collections.abc import Mapping, Sequence
from enum import IntFlag
from pathlib import Path
from typing import Literal, Protocol, TypedDict

from mboxturbo._bin import MboxTurboBinNotFoundError, find_mboxturbo_bin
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

Sequence.register(Mailbox)

type Compression = Literal['zstd', 'snappy', 'none']


class ArrowSchemaLike(Protocol):
    """An Arrow schema exported through the Arrow PyCapsule interface.

    ``MailboxExporter.begin`` receives one. ``pyarrow.schema(schema)`` imports it
    without a copy.
    """

    def __arrow_c_schema__(self) -> object:  # noqa: PLW3201
        """Export the schema as an ``arrow_schema`` PyCapsule.

        Returns
        -------
        object
            The capsule holding the C Data Interface ``ArrowSchema``.
        """
        ...


class ArrowBatchLike(Protocol):
    """An Arrow record batch exported through the Arrow PyCapsule interface.

    ``MailboxExporter.write_batch`` receives one per batch.
    ``pyarrow.record_batch(batch)`` imports it without a copy.
    """

    def __arrow_c_array__(  # noqa: PLW3201
        self, requested_schema: object | None = None
    ) -> tuple[object, object]:
        """Export the batch as an ``arrow_schema`` and ``arrow_array`` capsule pair.

        Parameters
        ----------
        requested_schema : object or None, default None
            A schema capsule the consumer would like the batch cast to; ``None``
            keeps the batch's own schema.

        Returns
        -------
        tuple of (object, object)
            The schema capsule and the struct-array capsule holding the rows.
        """
        ...


class ByteSink(Protocol):
    """The ``out`` a file exporter writes to.

    The bytes written become the target file once ``MailboxExporter.finish`` returns;
    until then they are staged, and an export that fails discards them.
    """

    def write(self, data: bytes | bytearray, /) -> int:
        """Append ``data`` to the staged output.

        Parameters
        ----------
        data : bytes or bytearray
            The bytes to append.

        Returns
        -------
        int
            The number of bytes written, always ``len(data)``.
        """
        ...


class MailboxExporter[
    Out: (ByteSink, Path),
    Extra: Mapping[str, object] = dict[str, object],
](Protocol):
    """The interface ``MailboxColumnSelection.use_exporter`` drives to write a selection.

    Pass an instance, or a class that ``use_exporter`` calls with no arguments.
    ``begin`` runs once, ``write_batch`` once per batch in row order and ``finish``
    once after the last batch. Nothing reaches the target path unless ``finish``
    returns; an exception from any method discards the staged output and is raised
    from ``use_exporter`` unchanged.

    Type Parameters
    ---------------
    Out : ByteSink or pathlib.Path
        What the methods write to, chosen by an optional ``kind`` class attribute:
        ``'file'`` (the default) gives a ``ByteSink`` whose bytes become the target
        file, and ``'directory'`` gives the staging ``Path`` that becomes the target
        directory.
    Extra : Mapping[str, object], default dict[str, object]
        The type of ``MailboxExporterOptions.extra``, usually a ``TypedDict`` naming the
        options this exporter accepts.

    See Also
    --------
    ParquetExporter : The built-in exporter, configured through ``ParquetOptions``.
    MailboxExporterOptions : The target, overwrite policy, progress, cancel and extras.
    """

    def begin(self, schema: ArrowSchemaLike, out: Out, options: Extra, /) -> None:
        """Start the export, before the first batch.

        Parameters
        ----------
        schema : ArrowSchemaLike
            The Arrow schema every batch shares.
        out : ByteSink or pathlib.Path
            The staged output, as chosen by ``kind``.
        options : Extra
            The ``extra`` mapping of the ``MailboxExporterOptions`` the export runs
            with; an empty ``dict`` when none was given.
        """

    def write_batch(self, batch: ArrowBatchLike, out: Out, /) -> None:
        """Write one batch of the selection.

        Parameters
        ----------
        batch : ArrowBatchLike
            The next rows, in selection order, with at most the selection's
            ``batch_size`` rows.
        out : ByteSink or pathlib.Path
            The staged output passed to ``begin``.
        """

    def finish(self, out: Out, /) -> None:
        """Complete the export, after the last batch.

        The staged output is moved to the target path only if this returns.

        Parameters
        ----------
        out : ByteSink or pathlib.Path
            The staged output passed to ``begin``.
        """


class ParquetOptions(TypedDict, total=False):
    """The ``MailboxExporterOptions.extra`` keys a ``ParquetExporter`` accepts.

    Every key is optional. Any other key makes
    ``MailboxColumnSelection.use_exporter`` raise ``ValueError`` naming it.

    Attributes
    ----------
    compression : {'zstd', 'snappy', 'none'}, default 'zstd'
        The column codec: ``'zstd'`` for the smallest files, ``'snappy'`` for faster
        decoding at a larger size, ``'none'`` for uncompressed columns.
    """

    compression: Compression


class AuthMethod(IntFlag):
    """The authentication methods ``verdict`` reads, combinable with ``|``.

    ``verdict(AuthMethod.DMARC | AuthMethod.SPF).all_equal('pass')`` holds only when both
    trusted verdicts are ``pass``; ``verdict(AuthMethod.DMARC).equals('pass')`` reads one.

    Attributes
    ----------
    DMARC
        The ``dmarc`` result.
    SPF
        The ``spf`` result.
    DKIM
        The ``dkim`` result.
    COMPAUTH
        The ``compauth`` result of Microsoft's composite authentication.
    ALL
        Every method above.
    """

    DMARC = 1
    SPF = 2
    DKIM = 4
    COMPAUTH = 8
    ALL = DMARC | SPF | DKIM | COMPAUTH


class ColumnSelectionOptions(TypedDict, total=False):
    """The options ``Mailbox.select(columns, options=...)`` reads.

    Every key is optional; any other key makes ``select`` raise ``ValueError``. The
    ``batch_size`` and ``trusted_relays`` methods of the selection set the same values.

    Attributes
    ----------
    batch_size : int, default 8192
        Rows per Arrow batch; a Parquet row group holds sixteen batches. Must be
        positive.
    trusted_relays : TrustedRelays or None, default None
        The relays whose ``Authentication-Results`` headers decide the ``trusted``
        flags, the verdict columns and ``verdict`` predicates; without them those are
        null and never match.
    """

    batch_size: int
    trusted_relays: TrustedRelays | None


SOC_COLUMNS: tuple[str, ...] = (
    *column_names(group='defaults'),
    *(name for name in column_names(group='opt_in') if name != 'raw'),
)
"""The column names ``Mailbox.select`` takes for SOC triage.

Every default column plus every structured and verdict column; only ``raw`` is left
out. Verdict columns need ``TrustedRelays`` and are null without them.
"""

__all__ = [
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
    'disable_memory_leak_warnings',
    'find_mboxturbo_bin',
    'header',
    'verdict',
]
