"""The structural interfaces a custom exporter implements and receives.

Every protocol is ``runtime_checkable``: ``isinstance`` checks that the methods exist,
not their signatures.
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Protocol, runtime_checkable


@runtime_checkable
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


@runtime_checkable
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


@runtime_checkable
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


@runtime_checkable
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
