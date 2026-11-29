"""The option dictionaries and literal types the selection and exporters read.

Keys are ``ReadOnly``: the library reads these dictionaries and never writes to them.
"""

from typing import Literal, NotRequired, ReadOnly, TypedDict

from mboxturbo._core import TrustedRelays

type Compression = Literal['zstd', 'snappy', 'none']


class ParquetOptions(TypedDict):
    """The ``MailboxExporterOptions.extra`` keys a ``ParquetExporter`` accepts.

    Every key is optional. Any other key makes
    ``MailboxColumnSelection.use_exporter`` raise ``ValueError`` naming it.

    Attributes
    ----------
    compression : {'zstd', 'snappy', 'none'}, default 'zstd'
        The column codec: ``'zstd'`` for the smallest files, ``'snappy'`` for faster
        decoding at a larger size, ``'none'`` for uncompressed columns.
    """

    compression: ReadOnly[NotRequired[Compression]]


class ColumnSelectionOptions(TypedDict):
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

    batch_size: ReadOnly[NotRequired[int]]
    trusted_relays: ReadOnly[NotRequired[TrustedRelays | None]]
