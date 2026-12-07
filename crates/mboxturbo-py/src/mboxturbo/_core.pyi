from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import datetime
from email.message import EmailMessage
from os import PathLike
from pathlib import Path
from types import CapsuleType
from typing import ClassVar, Literal, Self, final, overload

from mboxturbo._interfaces import ByteSink, MailboxExporter
from mboxturbo._type_shed import ColumnSelectionOptions, ParquetOptions

type StrPath = str | PathLike[str]
type AuthMethodName = Literal['dmarc', 'spf', 'dkim', 'compauth']
type MessageFilter = DatetimeRange | HeaderFilters | Positions

class MboxTurboError(Exception): ...
class CorruptIndexError(MboxTurboError): ...
class StaleIndexError(MboxTurboError): ...

class MailboxChangedError(MboxTurboError):
    """The mailbox file no longer matches the state it had when it was opened."""

    filename: Path

class MailboxLockedError(MboxTurboError):
    """A writer holds the mailbox file locked, so it cannot be opened now."""

    filename: Path

class MailboxLockWarning(UserWarning):
    """The filesystem cannot lock the mailbox, so a writer is not kept out."""

class Cancelled(MboxTurboError): ...  # noqa: N818

@final
class CancelToken:
    """Stops running exports from another thread.

    Share one token between several exports to stop them together.
    """

    def __init__(self) -> None:
        """Create a token that has not been cancelled."""

    def cancel(self) -> None:
        """Stop every export given this token after its current batch.

        The stopped export raises ``Cancelled`` and leaves no target behind.
        """

    @property
    def is_cancelled(self) -> bool:
        """Whether ``cancel`` has been called."""

@final
class Address:
    """One mailbox of an address header such as ``From`` or ``To``."""

    @property
    def name(self) -> str | None:
        """The display name, when the header gives one."""

    @property
    def email(self) -> str | None:
        """The ``local@domain`` part, when the header has one."""

    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

@final
class Attachment:
    """One decoded attachment of a message."""

    @property
    def filename(self) -> str | None:
        """The file name the part declares, if any."""

    @property
    def content_type(self) -> str | None:
        """The media type the part declares, if any."""

    @property
    def data(self) -> bytes:
        """The decoded bytes."""

@final
class MboxMessage:
    """One message from a mailbox, parsed in Rust on first access.

    Two messages are equal, and hash alike, when their raw bytes are equal.
    """

    @property
    def raw(self) -> bytes:
        """The message exactly as stored, without the ``From `` separator line."""

    @property
    def subject(self) -> str | None:
        """The decoded ``Subject`` header."""

    @property
    def from_(self) -> list[Address]:
        """The addresses of the ``From`` header."""

    @property
    def to(self) -> list[Address]:
        """The addresses of the ``To`` header."""

    @property
    def cc(self) -> list[Address]:
        """The addresses of the ``Cc`` header."""

    @property
    def date(self) -> datetime | None:
        """The ``Date`` header as an aware datetime; ``None`` if absent or bad."""

    @property
    def message_id(self) -> str | None:
        """The ``Message-ID`` header without its angle brackets."""

    @property
    def text(self) -> list[str]:
        """Every ``text/plain`` body part, decoded."""

    @property
    def html(self) -> list[str]:
        """Every ``text/html`` body part, decoded."""

    @property
    def attachments(self) -> list[Attachment]:
        """Every attachment, decoded."""

    def get(self, name: str) -> str | None:
        """Return the first value of header ``name``.

        Parameters
        ----------
        name : str
            The header name, matched case-insensitively.

        Returns
        -------
        str or None
            The decoded value, or ``None`` when the header is absent.
        """

    def get_all(self, name: str) -> list[str]:
        """Return every value of header ``name``, in order.

        Parameters
        ----------
        name : str
            The header name, matched case-insensitively.

        Returns
        -------
        list of str
            The decoded values; empty when the header is absent.
        """

    def to_email_message(self) -> EmailMessage:
        """Parse the raw bytes with the standard library.

        Returns
        -------
        email.message.EmailMessage
            The message parsed with ``email.policy.default``.
        """

    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

@final
class Predicate:
    """A condition on headers or authentication verdicts.

    Build one with ``header(...)`` or ``verdict(...)`` and combine predicates with
    ``&``, ``|`` and ``~``. An invalid predicate fails when it is built.
    """

    # Predicates are unhashable: they compare by their JSON form.
    __hash__: ClassVar[None]  # type: ignore[assignment]
    def __and__(self, other: Predicate) -> Predicate: ...
    def __or__(self, other: Predicate) -> Predicate: ...
    def __invert__(self) -> Predicate: ...
    def __eq__(self, other: object) -> bool: ...
    def __ne__(self, other: object) -> bool: ...
    @staticmethod
    def from_json(json: str) -> Predicate:
        """Parse and validate the JSON form of a predicate.

        Parameters
        ----------
        json : str
            The form ``to_json`` writes.

        Returns
        -------
        Predicate
            The validated predicate.

        Raises
        ------
        MboxTurboError
            When the JSON is malformed, an ``and``/``or`` is empty, or a pattern does not
            compile.
        """

    def to_json(self) -> str:
        """Return the compact JSON form, which ``from_json`` reads back."""

@final
class HeaderBuilder:
    """Builds predicates on one header; made by ``header(name)``."""

    def exists(self) -> Predicate:
        """Return a predicate that holds when the header is present."""

    def equals(self, value: str | bytes) -> Predicate:
        """Return a predicate that holds when a value equals ``value`` exactly."""

    def contains(self, value: str | bytes) -> Predicate:
        """Return a predicate that holds when a value contains ``value``."""

    def startswith(self, value: str | bytes) -> Predicate:
        """Return a predicate that holds when a value starts with ``value``."""

    def matches(self, pattern: str | bytes) -> Predicate:
        """Return a predicate that holds when a value matches the regex ``pattern``.

        Raises
        ------
        MboxTurboError
            When the pattern does not compile or exceeds the size limit.
        """

@final
class VerdictBuilder:
    """Builds predicates on the authentication verdicts ``verdict(method)`` chose.

    Use ``equals`` for one method and ``all_equal`` for several::

        verdict(AuthenticationMethod.DMARC).equals('pass')
        verdict(AuthenticationMethod.DMARC | AuthenticationMethod.SPF).all_equal('pass')

    For "any of them", combine single-method predicates with ``|``.
    """

    def equals(self, result: str | bytes) -> Predicate:
        """Return a predicate that holds when the one chosen verdict is ``result``.

        Parameters
        ----------
        result : str or bytes
            The result word, such as ``'pass'``, ``'fail'``, ``'softfail'`` or ``'none'``.

        Returns
        -------
        Predicate
            Holds when the topmost trusted ``Authentication-Results`` header gives that
            result. Without trusted relays on the selection it never holds.

        Raises
        ------
        ValueError
            When ``verdict`` was given several methods; use ``all_equal`` to require
            every one of them.
        """

    def all_equal(self, result: str | bytes) -> Predicate:
        """Return a predicate that holds when every chosen verdict is ``result``.

        Parameters
        ----------
        result : str or bytes
            The result word every chosen method must have, such as ``'pass'``.

        Returns
        -------
        Predicate
            The AND of one verdict predicate per chosen method; for a single method the
            same predicate ``equals`` gives.
        """

@final
class AuthenticationMethod:
    """A set of the authentication methods ``verdict`` reads, held in one byte.

    Start from the class attributes and combine them with ``|``:
    ``verdict(AuthenticationMethod.DMARC | AuthenticationMethod.SPF).all_equal('pass')``
    holds only when both trusted verdicts are ``pass``. ``&`` intersects two sets,
    iteration yields the single methods in the order below, and an empty set is falsy.
    The class cannot be instantiated, so a set never holds an unknown method.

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

    DMARC: ClassVar[AuthenticationMethod]
    SPF: ClassVar[AuthenticationMethod]
    DKIM: ClassVar[AuthenticationMethod]
    COMPAUTH: ClassVar[AuthenticationMethod]
    ALL: ClassVar[AuthenticationMethod]
    @property
    def name(self) -> str | None:
        """The member names joined by ``|``, such as ``'DMARC|SPF'``.

        ``None`` for an empty set.
        """
    def __or__(self, other: AuthenticationMethod) -> AuthenticationMethod: ...
    def __and__(self, other: AuthenticationMethod) -> AuthenticationMethod: ...
    def __contains__(self, other: AuthenticationMethod) -> bool: ...
    def __iter__(self) -> Iterator[AuthenticationMethod]: ...
    def __len__(self) -> int: ...
    def __bool__(self) -> bool: ...
    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

def header(name: str) -> HeaderBuilder:
    """Start a predicate on header ``name``.

    Parameters
    ----------
    name : str
        The header name, matched case-insensitively.

    Returns
    -------
    HeaderBuilder
        The builder whose methods return predicates.
    """

def verdict(method: AuthenticationMethod | AuthMethodName) -> VerdictBuilder:
    """Start a predicate on one or more authentication verdicts.

    Parameters
    ----------
    method : AuthenticationMethod or {'dmarc', 'spf', 'dkim', 'compauth'}
        The methods to read: an ``AuthenticationMethod``, combined with ``|`` for
        several (``AuthenticationMethod.ALL`` for every one), or one method name.

    Returns
    -------
    VerdictBuilder
        The builder: ``.equals(result)`` for one method, ``.all_equal(result)`` to
        require every chosen method.

    Raises
    ------
    ValueError
        For an unknown method name or an empty flag.
    TypeError
        For anything but an ``AuthenticationMethod`` or a string.
    """

@final
class Column:
    """A fixed column of the catalogue, for ``Mailbox.select``.

    ``str(member)`` and ``member.value`` give the catalogue name (``'subject'``,
    ``'verdict_dmarc'``, ...). The static methods return the named groups as tuples in
    catalogue order. Columns of arbitrary headers have no member; select them as
    ``'header:<Name>'`` strings. The class cannot be instantiated.

    Examples
    --------
    ``mailbox.select(Column.security())`` for triage,
    ``mailbox.select([Column.SUBJECT, Column.FROM, 'header:X-Mailer'])`` for a few.
    """

    POSITION: ClassVar[Column]
    OFFSET: ClassVar[Column]
    SIZE: ClassVar[Column]
    RAW: ClassVar[Column]
    FROM: ClassVar[Column]
    TO: ClassVar[Column]
    CC: ClassVar[Column]
    REPLY_TO: ClassVar[Column]
    SUBJECT: ClassVar[Column]
    DATE: ClassVar[Column]
    DATE_OFFSET_MINUTES: ClassVar[Column]
    MESSAGE_ID: ClassVar[Column]
    RECEIVED: ClassVar[Column]
    AUTHENTICATION_RESULTS: ClassVar[Column]
    RECEIVED_SPF: ClassVar[Column]
    DKIM_SIGNATURE: ClassVar[Column]
    RETURN_PATH: ClassVar[Column]
    TEXT: ClassVar[Column]
    HTML: ClassVar[Column]
    ATTACHMENT_NAMES: ClassVar[Column]
    ATTACHMENT_TYPES: ClassVar[Column]
    ATTACHMENT_SIZES: ClassVar[Column]
    ATTACHMENT_SHA256: ClassVar[Column]
    AUTH_RESULTS: ClassVar[Column]
    ARC_SETS: ClassVar[Column]
    DKIM_SIGNATURES: ClassVar[Column]
    RECEIVED_HOPS: ClassVar[Column]
    RECEIVED_SPF_PARSED: ClassVar[Column]
    MICROSOFT_ANTISPAM: ClassVar[Column]
    VERDICT_DMARC: ClassVar[Column]
    VERDICT_SPF: ClassVar[Column]
    VERDICT_DKIM: ClassVar[Column]
    VERDICT_COMPAUTH: ClassVar[Column]
    @property
    def value(self) -> str:
        """The catalogue name, as ``Mailbox.select`` accepts it."""
    @staticmethod
    def all() -> tuple[Column, ...]:
        """Every catalogue column."""
    @staticmethod
    def defaults() -> tuple[Column, ...]:
        """The columns ``select()`` takes with no argument: those needing only headers."""
    @staticmethod
    def body() -> tuple[Column, ...]:
        """The body and attachment columns, which need the full MIME parse.

        They are in neither the defaults nor the opt-in group.
        """
    @staticmethod
    def opt_in() -> tuple[Column, ...]:
        """The columns never selected unless named: ``raw`` and the structured ones."""
    @staticmethod
    def security() -> tuple[Column, ...]:
        """The columns for security triage.

        The defaults plus every opt-in column but ``raw``.

        The verdict columns need ``TrustedRelays`` and are null without them.
        """
    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

def index_mbox_file(path: StrPath, dest: StrPath | None = None, /) -> Path:
    """Index an mbox file and write the index.

    The mailbox is indexed afresh, in parallel, and the index is written atomically. The
    interpreter is released while it works; nothing stays open afterwards.

    Neither the mbox nor the index file may be written or truncated while the call
    runs. Python cannot enforce this: a violation is undefined behaviour, typically a
    crash of the process, not an exception.

    Parameters
    ----------
    path : str or os.PathLike
        The mbox file.
    dest : str or os.PathLike, optional
        Where to write the index. Defaults to ``<path>.mbxidx``, the sidecar
        ``Mailbox(path)`` reuses.

    Returns
    -------
    pathlib.Path
        The index file written.

    Raises
    ------
    OSError
        When the mbox cannot be read or the index cannot be written.
    """

def disable_memory_leak_warnings() -> None:
    """Stop unclosed mailboxes from warning, for the rest of the process.

    By default a ``Mailbox`` that is garbage-collected while still open raises
    ``ResourceWarning``, because its file mapping outlived the code that used it. Call
    this once when your program deliberately relies on garbage collection to close them.
    """

@final
class TrustedRelays:
    """The relays you run, whose ``Authentication-Results`` headers count as evidence.

    Any sender can forge an ``Authentication-Results`` header, so the verdict columns,
    the ``trusted`` flags and ``verdict`` predicates only read headers your own relays
    wrote, named here by host, IP range and authserv-id. An empty ``TrustedRelays()``
    trusts nothing. Give it to a selection with ``MailboxColumnSelection.trusted_relays``
    or the ``trusted_relays`` key of ``ColumnSelectionOptions``.
    """

    def __init__(
        self,
        *,
        hosts: Sequence[str] = (),
        ip_ranges: Sequence[str] = (),
        authserv_ids: Sequence[str] = (),
        trust_idless_inside: bool = False,
    ) -> None:
        """Name the trusted relays.

        Parameters
        ----------
        hosts : sequence of str, optional
            Trusted hosts; their subdomains are trusted too.
        ip_ranges : sequence of str, optional
            Trusted IP addresses or CIDR ranges.
        authserv_ids : sequence of str, optional
            Trusted authserv-ids.
        trust_idless_inside : bool, default False
            Whether a header without an authserv-id added inside the trusted boundary
            counts.

        Raises
        ------
        ValueError
            For a malformed IP range, naming it and the byte offset.
        """

@final
class DatetimeRange:
    """A filter keeping messages with ``since <= date < until`` on the index date.

    A message with no index date is dropped and counted in
    ``MailboxColumnSelection.excluded_undated``. Several ranges in one
    ``filter_messages`` call intersect.

    Parameters
    ----------
    since : datetime, optional
        The inclusive lower bound; open when ``None``. Must be timezone-aware.
    until : datetime, optional
        The exclusive upper bound; open when ``None``. Must be timezone-aware.

    Raises
    ------
    TypeError
        For a naive datetime.
    """

    def __init__(
        self, since: datetime | None = None, until: datetime | None = None
    ) -> None: ...
    @property
    def since(self) -> datetime | None:
        """The inclusive lower bound, or ``None``."""

    @property
    def until(self) -> datetime | None:
        """The exclusive upper bound, or ``None``."""

@final
class HeaderFilters:
    """A filter keeping messages that every predicate holds for.

    Despite the name, ``verdict`` predicates are accepted too; they are decided with
    the selection's trusted relays.

    Parameters
    ----------
    *predicates : Predicate
        At least one predicate, all of which must hold.

    Raises
    ------
    ValueError
        When no predicate is given.
    TypeError
        For an argument that is not a ``Predicate``.
    """

    def __init__(self, *predicates: Predicate) -> None: ...
    @property
    def predicates(self) -> list[Predicate]:
        """The predicates, in the order given."""

@final
class Positions:
    """A filter keeping only the messages at the given positions.

    Parameters
    ----------
    positions : sequence of int
        Zero-based positions in any order; repeats are allowed and collapse.

    Raises
    ------
    OverflowError
        For a negative position.

    Notes
    -----
    A position past the end raises ``MboxTurboError`` when the filter is applied.
    """

    def __init__(self, positions: Sequence[int]) -> None: ...
    @property
    def positions(self) -> list[int]:
        """The positions, in the order given."""

@final
class MailboxExporterOptions[Extra: Mapping[str, object] = dict[str, object]]:
    """Where and how an export writes, plus options for the exporter itself.

    Parameters
    ----------
    path : str or os.PathLike
        The target file, or directory for a ``kind = 'directory'`` exporter.
    overwrite : bool, default False
        Replace an existing target. A directory is replaced only when it is empty or
        holds a ``manifest.jsonl`` from an earlier export; a target of the other kind is
        never replaced.
    progress : callable, optional
        Called as ``progress(done, total)`` after each written batch. An exception stops
        the export and becomes the cause of ``Cancelled``.
    cancel : CancelToken, optional
        Stops the export after its current batch.
    extra : Mapping, optional
        Handed to the exporter: ``ParquetOptions`` for ``ParquetExporter``, the third
        argument of ``begin`` for a Python exporter. Defaults to an empty dict.

    Raises
    ------
    TypeError
        When ``extra`` is not a mapping.
    """

    def __init__(
        self,
        path: StrPath,
        *,
        overwrite: bool = False,
        progress: Callable[[int, int], object] | None = None,
        cancel: CancelToken | None = None,
        extra: Extra | None = None,
    ) -> None: ...
    @property
    def path(self) -> Path:
        """The target."""

    @property
    def overwrite(self) -> bool:
        """Whether an existing target is replaced."""

    @property
    def progress(self) -> Callable[[int, int], object] | None:
        """The progress callback, or ``None``."""

    @property
    def cancel(self) -> CancelToken | None:
        """The cancel token, or ``None``."""

    @property
    def extra(self) -> Extra:
        """The exporter's own options."""

@final
class ParquetExporter:
    """Writes a selection to one Parquet file.

    Settings come from ``MailboxExporterOptions.extra`` as ``ParquetOptions``; an
    unknown key raises ``ValueError``.
    """

    kind: ClassVar[Literal['file']]
    def __init__(self) -> None: ...

@final
class MailboxColumnSelection:
    """Chosen columns over a mailbox, narrowed by ``filter_messages``.

    Any Arrow consumer reads it directly (``pyarrow.table``, ``polars.DataFrame``,
    DuckDB). Each read extracts afresh, in parallel, parsing only what the columns need.
    """

    @property
    def columns(self) -> list[str]:
        """Names of the selected columns, in order."""

    @property
    def messages(self) -> int:
        """The number of rows every read yields."""

    @property
    def options(self) -> ColumnSelectionOptions:
        """The options the selection reads with.

        A new dict holding ``batch_size`` and, when set, ``trusted_relays``. Changing it
        changes nothing; use ``batch_size`` and ``trusted_relays`` instead.
        """

    def batch_size(self, rows: int, /) -> Self:
        """Return this selection reading ``rows`` rows per Arrow batch.

        Parameters
        ----------
        rows : int
            Rows per batch; a Parquet row group holds sixteen batches.

        Returns
        -------
        MailboxColumnSelection
            The same rows and columns with the new batch size.

        Raises
        ------
        ValueError
            For zero.
        """

    def trusted_relays(self, relays: TrustedRelays | None, /) -> Self:
        """Return this selection deciding verdicts by ``relays``.

        The relays decide the ``trusted`` flags, the verdict columns and every
        ``verdict`` predicate. Every earlier ``filter_messages`` call is replayed under
        the new relays, so it does not matter whether this is called before or after
        filtering. The interpreter is released while the rows are found.

        Parameters
        ----------
        relays : TrustedRelays or None
            The relays to trust; ``None`` trusts none, leaving verdicts null.

        Returns
        -------
        MailboxColumnSelection
            The same columns and filters, read with the new relays.

        Raises
        ------
        TypeError
            For anything but ``TrustedRelays`` or ``None``.
        """

    @property
    def excluded_undated(self) -> int:
        """Undated messages dropped by date filters, summed over ``filter_messages``."""

    def __arrow_c_stream__(self, requested_schema: object | None = None) -> CapsuleType:
        """Export the selection through the Arrow C stream interface.

        Parameters
        ----------
        requested_schema : object, optional
            Accepted and ignored.

        Returns
        -------
        types.CapsuleType
            An ``arrow_array_stream`` capsule.
        """

    def filter_messages(self, *filters: MessageFilter) -> MailboxColumnSelection:
        """Return a new selection keeping the rows every filter admits.

        This selection is left unchanged, so calls chain:
        ``sel.filter_messages(DatetimeRange(since)).filter_messages(HeaderFilters(p))``.
        Filters of one kind intersect.

        Parameters
        ----------
        *filters : DatetimeRange, HeaderFilters or Positions
            The filters. With none, the result keeps the same rows.

        Returns
        -------
        MailboxColumnSelection
            The narrowed selection, in ascending position order.

        Raises
        ------
        TypeError
            For an argument of any other type.
        MboxTurboError
            For a position past the end, or a predicate that cannot be compiled.

        Notes
        -----
        The interpreter is released while the rows are found.
        """

    @overload
    def use_exporter(
        self,
        exporter: ParquetExporter | type[ParquetExporter],
        options: MailboxExporterOptions[ParquetOptions]
        | MailboxExporterOptions[dict[str, object]],
    ) -> int:
        """Write the selection through ``exporter`` and return the row count.

        Parameters
        ----------
        exporter : exporter instance or class
            ``ParquetExporter``, or an object implementing ``mboxturbo.Exporter``. A class
            is called with no arguments.
        options : MailboxExporterOptions
            The target, overwrite policy, progress and cancel hooks, and the exporter's
            ``extra`` options.

        Returns
        -------
        int
            The number of rows written.

        Raises
        ------
        FileExistsError
            When the target exists and may not be replaced.
        Cancelled
            When ``cancel``, Ctrl-C or a raising ``progress`` stops the export.
        ValueError
            For an unknown exporter ``kind`` or ``ParquetExporter`` option.

        Notes
        -----
        The export is staged and lands at ``options.path`` only when it finishes; an
        exception raised by a Python exporter is re-raised as is. The interpreter is
        released while Rust writes.
        """

    @overload
    def use_exporter[Extra: Mapping[str, object]](
        self,
        exporter: MailboxExporter[ByteSink, Extra]
        | MailboxExporter[Path, Extra]
        | type[MailboxExporter[ByteSink, Extra] | MailboxExporter[Path, Extra]],
        options: MailboxExporterOptions[Extra],
    ) -> int:
        """Write the selection through a Python exporter; see the first overload."""

@final
class Mailbox(Sequence[MboxMessage]):
    """An mbox file mapped read-only and indexed in parallel.

    A ``collections.abc.Sequence`` of ``MboxMessage``: it supports ``len``, indexing and
    slicing, iteration, ``reversed``, ``in``, ``index`` and ``count`` (messages compare
    by raw bytes).

    Parameters
    ----------
    path : str or os.PathLike
        The mbox file. Neither it nor the index file may be written or truncated while
        the mailbox, or any message taken from it, is alive.
    index : str or os.PathLike, optional
        An index cache file, reused while it matches and rebuilt and rewritten when it is
        missing or stale. Without it the index is kept beside the mailbox as
        ``<path>.mbxidx``; a directory that cannot be written leaves nothing behind and
        the index stays in memory.

    Warns
    -----
    ResourceWarning
        When the mailbox is garbage-collected still open, including by the final
        collection when the interpreter exits, as an unclosed file does. The message names
        the mbox path. Use the mailbox as a context manager or call ``close``;
        ``disable_memory_leak_warnings()`` turns the warning off.

    Notes
    -----
    Python cannot enforce the no-write rule: writing or truncating the mbox or its
    index sidecar while the mailbox or a message from it is alive is undefined
    behaviour, typically a crash of the process, not an exception.

    Parallel work uses a thread pool that does not survive ``os.fork()``; use the
    ``forkserver`` or ``spawn`` start method for multiprocessing.
    """

    def __init__(self, path: StrPath, *, index: StrPath | None = None) -> None: ...
    def __len__(self) -> int:
        """The number of messages; ``ValueError`` once closed."""

    @overload
    def __getitem__(self, key: int) -> MboxMessage: ...
    @overload
    def __getitem__(self, key: slice) -> list[MboxMessage]: ...
    def __iter__(self) -> Iterator[MboxMessage]:
        """Iterate every message in file order; ``ValueError`` once closed."""

    def __reversed__(self) -> Iterator[MboxMessage]:
        """Iterate every message from last to first; ``ValueError`` once closed."""

    def __contains__(self, value: object) -> bool:
        """Whether a message with the same raw bytes is in the mailbox."""

    def index(self, value: object, start: int = 0, stop: int = ...) -> int:
        """Return the first position of a message with ``value``'s raw bytes.

        Parameters
        ----------
        value : MboxMessage
            The message to look for.
        start, stop : int, optional
            Slice bounds of the search; negative values count from the end.

        Returns
        -------
        int
            The position.

        Raises
        ------
        ValueError
            When no message matches, or once closed.
        """

    def count(self, value: object) -> int:
        """Return how many messages have ``value``'s raw bytes."""

    def batches(self, size: int) -> Iterator[list[MboxMessage]]:
        """Iterate lists of up to ``size`` messages with bodies already decoded.

        Bodies and attachments are decoded in parallel in Rust while the next batch is
        read ahead. For passes that read only headers, plain iteration is faster.

        Parameters
        ----------
        size : int
            Messages per list.

        Raises
        ------
        ValueError
            For a zero ``size``, or once closed.
        """

    def select(
        self,
        columns: Sequence[Column | str] | None = None,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MailboxColumnSelection:
        """Select columns over every message.

        Parameters
        ----------
        columns : sequence of Column or str, optional
            ``Column`` members (``Column.security()`` for triage), catalogue names
            (``'subject'``, ``'received'``, ...) or ``'header:<Name>'`` for any header's
            raw values. Defaults to ``Column.defaults()``; ``raw`` is opt-in and never a
            default.
        options : ColumnSelectionOptions, optional
            ``batch_size`` (default 8192) and ``trusted_relays`` (default none). The
            ``batch_size`` and ``trusted_relays`` methods of the result set them too.

        Returns
        -------
        MailboxColumnSelection
            Every message; narrow it with ``MailboxColumnSelection.filter_messages``.

        Raises
        ------
        ValueError
            For an unknown column, an unknown option key or a zero ``batch_size``, or once
            closed.
        TypeError
            When a column is neither a ``Column`` nor a string, ``options`` is not a
            mapping or ``trusted_relays`` is not a ``TrustedRelays``.
        """

    def save_index(self, path: StrPath) -> None:
        """Write the message index to ``path`` atomically.

        Raises
        ------
        OSError
            When the index cannot be written.
        """

    def close(self) -> None:
        """Release this handle.

        Messages, iterators, selections and Arrow streams already taken keep the mapping
        and the lock alive until they are dropped. Closing twice is harmless.
        """

    def __enter__(self) -> Self: ...
    def __exit__(self, *exc_info: object) -> None: ...
