from collections.abc import Callable, Iterator, Mapping, Sequence
from datetime import datetime
from email.message import EmailMessage
from os import PathLike
from pathlib import Path
from types import CapsuleType
from typing import ClassVar, Literal, Self, final, overload

from mboxturbo._interfaces import ByteSink, MailboxExporter
from mboxturbo._type_shed import (
    ArcSets,
    ColumnSelectionOptions,
    DkimSignature,
    MicrosoftAntispam,
    ParquetOptions,
    ParsedAuthenticationResults,
    ReceivedHops,
    ReceivedSpf,
)

type StrPath = str | PathLike[str]
type MessageFilter = DatetimeRange | Positions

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
class EntryAttachment:
    """One attachment of a message, of an ``MboxEntry`` or of a selected row."""

    @property
    def filename(self) -> str | None:
        """The file name the part declares, if any."""

    @property
    def content_type(self) -> str | None:
        """The media type the part declares, if any."""

    @property
    def data(self) -> bytes:
        """The decoded bytes.

        An attachment of an ``MboxEntry`` decodes its bytes again on each read, so keep
        them in a variable when you use them more than once. When the entry came from
        ``MboxEntries.eager_load_attachments()``, every read returns the same ``bytes``
        object, also across separate reads of ``MboxEntry.attachments`` and
        ``MboxEntry.inline_parts``. An attachment read by looping over a selection holds
        its decoded bytes and returns the same object on every read.
        """

    @property
    def content_id(self) -> str | None:
        """The ``Content-ID`` header without its angle brackets, if the part has one."""

    @property
    def is_inline(self) -> bool:
        """Whether the part declares itself to be shown inside the message.

        That is ``Content-Disposition: inline``, or no disposition on a child of
        ``multipart/related`` other than the first. ``Content-Disposition: attachment``
        is never inline. This says nothing about which list of ``MboxEntry`` holds
        the part.
        """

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
        """The ``Date`` header as an aware datetime.

        ``None`` if absent, unreadable, or outside the years 1 to 9999 in UTC or in
        its own offset.
        """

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
    def attachments(self) -> list[EntryAttachment]:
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
class MessageHeaders:
    """The decoded headers of one ``MboxEntry``.

    The headers keep their entry in memory, raw bytes included, for as long as they are
    alive.
    """

    @property
    def subject(self) -> str | None:
        """The ``Subject`` header with encoded words decoded."""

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
    def reply_to(self) -> list[Address]:
        """The addresses of the ``Reply-To`` header."""

    @property
    def date(self) -> datetime | None:
        """The ``Date`` header as an aware datetime in the header's own UTC offset.

        ``None`` if the header is absent, cannot be read as a date, or falls outside the
        years 1 to 9999 in UTC or in its own offset.
        """

    @property
    def message_id(self) -> str | None:
        """The ``Message-ID`` header without its angle brackets."""

    @property
    def fields(self) -> list[tuple[str, str]]:
        """Every header line as ``(name, value)``, in file order.

        Repeated headers appear once per line. Names are as written in the file and values
        are unfolded, with encoded words left as written.
        """

    def get(self, name: str) -> str | None:
        """Return the first value of header ``name``.

        Parameters
        ----------
        name : str
            The header name, matched case-insensitively.

        Returns
        -------
        str or None
            The unfolded value with encoded words left as written, or ``None`` when the
            header is absent.
        """

    def get_all(self, name: str) -> list[str]:
        """Return every value of header ``name``, in file order.

        Parameters
        ----------
        name : str
            The header name, matched case-insensitively.

        Returns
        -------
        list of str
            The unfolded values with encoded words left as written; empty when the header
            is absent.
        """

@final
class MessageBody:
    """The decoded bodies of one message.

    The body of an ``MboxEntry`` keeps its entry in memory, raw bytes included, for as
    long as it is alive, and computes converted bodies on each read. The body read by
    looping over a selection holds its texts only.
    """

    @property
    def plain_text(self) -> list[str]:
        """The plain-text bodies; an HTML-only message gives its HTML as text."""

    @property
    def html(self) -> list[str]:
        """The HTML bodies; a text-only message gives its text converted to HTML."""

    @property
    def is_parsed(self) -> bool:
        """Whether the message could be parsed.

        ``False`` means the parser failed and both body lists are empty. A parsed message
        with no body, such as one with only a header, gives ``True``.
        """

@final
class MboxEntry:
    """One message of a mailbox, copied out of it and usable after the mailbox is closed.

    An entry holds a full copy of its mail, so a list or a slice of entries holds full
    copies of every mail in it.

    Two entries are equal, and hash alike, when their raw bytes are equal, wherever they
    sat in their mailboxes. An entry is never equal to any other type.
    """

    @property
    def position(self) -> int:
        """The zero-based position the message had in its mailbox.

        It plays no part in equality.
        """

    @property
    def raw_bytes(self) -> bytes:
        """The message exactly as stored, including the ``From `` separator line."""

    @property
    def headers(self) -> MessageHeaders:
        """The decoded headers.

        They share this entry's data, so keeping them keeps the whole entry in memory.
        """

    @property
    def body(self) -> MessageBody:
        """The decoded plain-text and HTML bodies.

        They share this entry's data, so keeping them keeps the whole entry in memory.
        """

    @property
    def attachments(self) -> list[EntryAttachment]:
        """Every attachment.

        Each one decodes its bytes when ``EntryAttachment.data`` is read.
        """

    @property
    def inline_parts(self) -> list[EntryAttachment]:
        """The parts that are neither containers, text bodies nor attachments.

        An inline image is one. Each decodes its bytes when ``EntryAttachment.data`` is
        read.
        """

    def to_email_message(self) -> EmailMessage:
        """Parse the raw bytes with the standard library.

        Returns
        -------
        email.message.EmailMessage
            The message with its ``From `` line, headers and body.
        """

    def __eq__(self, other: object) -> bool: ...
    def __hash__(self) -> int: ...

@final
class MboxEntries:
    """The messages of a mailbox or of a selection as ``MboxEntry``, in mailbox order.

    Each entry holds a full copy of its mail, so a list or a slice of entries holds full
    copies. Looping starts afresh each time, and the object keeps working after the
    mailbox is closed.
    """

    def __iter__(self) -> Iterator[MboxEntry]:
        """Iterate every entry in file order."""

    def batches(self, size: int) -> Iterator[list[MboxEntry]]:
        """Iterate lists of ``size`` entries, the last one shorter.

        Each ``next`` claims a distinct batch, so threads can share the iterator, and the
        interpreter is released while a batch is read, so other threads run meanwhile.

        Raises
        ------
        ValueError
            When ``size`` is zero.
        OverflowError
            When ``size`` is negative.
        """

    def eager_load_attachments(self) -> MboxEntries:
        """Return entries that decode every attachment and inline part as they are read.

        This object is unchanged and stays lazy. The eager entries keep the decoded bytes
        of every attachment in memory beside the raw mail, so they cost more memory; in
        return, ``EntryAttachment.data`` is the same ``bytes`` object on every read. Both
        looping and ``batches`` decode ahead, in parallel for batches.
        """

class Selector[T]:
    """What ``select`` is asked to read from each message, typed by what it gives.

    A selector is made by ``Header``, ``Body``, ``Attachment``, ``Message`` or
    ``Security`` and cannot be made directly. Two selectors are equal when they select
    the same column. ``repr(selector)`` is the code that makes it and ``str(selector)``
    the Arrow column name.

    Examples
    --------
    ``Header('Date').date()`` is a ``Selector[datetime | None]``: the ``Date`` header
    as an aware datetime, ``None`` when it is absent or unreadable.
    """

    # Does not exist at runtime; it only ties T to the class for the type checker.
    def _value(self) -> T: ...
    def __eq__(self, other: object, /) -> bool: ...
    def __hash__(self) -> int: ...

@final
class Header(Selector[str | None]):
    """A header by name, matched ignoring case, for ``select``.

    Bare, it gives the decoded text of the last header of that name, ``None`` when
    absent. ``Header('Return-Path')`` gives the first raw value instead, because the
    final delivery writes that header on top. The methods read the header another way.
    A name that is empty or holds a colon raises ``ValueError``.
    """

    def __new__(cls, name: str, /) -> Header: ...
    def all(self) -> Selector[list[str]]:
        """Every raw value of the header, in message order."""
    def addresses(self) -> Selector[list[str | None]]:
        """The addresses of the last value, empty when there are none.

        An entry with a name but no address, such as ``MAILER-DAEMON``, reads as
        ``None``, so the list keeps every entry of the header.
        """
    def date(self) -> Selector[datetime | None]:
        """The last value as an aware UTC datetime, ``None`` when absent or unreadable."""
    def utc_offset(self) -> Selector[int | None]:
        """The UTC offset of the last value read as a date, in minutes."""
    def message_id(self) -> Selector[str | None]:
        """The last id, without angle brackets, when the header holds several."""

@final
class Body(Selector[MessageBody]):
    """The body for ``select``: bare, the whole ``MessageBody`` of each message."""

    def __new__(cls) -> Body: ...
    def text(self) -> Selector[str | None]:
        """The plain-text bodies joined by newlines.

        An empty string when the message has no body, ``None`` only when it could not be
        parsed. An HTML-only message gives its HTML converted to text.
        """
    def html(self) -> Selector[str | None]:
        """The HTML bodies joined by newlines.

        An empty string when the message has no body, ``None`` only when it could not be
        parsed. A text-only message gives its text converted to HTML.
        """

@final
class Attachment(Selector[list[EntryAttachment]]):
    """The attachments for ``select``: bare, every ``EntryAttachment`` of each message."""

    def __new__(cls) -> Attachment: ...
    def names(self) -> Selector[list[str | None]]:
        """The file name of each part, ``None`` for an unnamed one."""
    def types(self) -> Selector[list[str | None]]:
        """The media type of each part."""
    def sizes(self) -> Selector[list[int]]:
        """The decoded size of each part in bytes."""
    def sha256(self) -> Selector[list[str]]:
        """The lowercase hex SHA-256 of each decoded part."""
    def inline(self) -> Attachment:
        """The same selectors over the inline parts; on those, the same selection."""

@final
class Message:
    """Where a message sits in the mailbox. It is not a ``Selector``; its methods are."""

    def __new__(cls) -> Message: ...
    def position(self) -> Selector[int]:
        """The position of the message in the mailbox."""
    def offset(self) -> Selector[int]:
        """The byte offset of the message in the mbox file."""
    def size(self) -> Selector[int]:
        """The size in bytes, including the mbox ``From`` separator line."""
    def raw(self) -> Selector[bytes]:
        """The raw bytes of the message, including the mbox ``From`` separator line."""

@final
class Security:
    """The verdicts and parsed headers for triage. Its methods are selectors.

    The verdicts need ``TrustedRelays`` and are ``None`` without them.
    """

    def __new__(cls) -> Security: ...
    def dmarc(self) -> Selector[str | None]:
        """The DMARC verdict of the newest trusted ``Authentication-Results``."""
    def spf(self) -> Selector[str | None]:
        """The SPF verdict of the newest trusted ``Authentication-Results``."""
    def dkim(self) -> Selector[str | None]:
        """The DKIM verdict of the newest trusted ``Authentication-Results``."""
    def compauth(self) -> Selector[str | None]:
        """The ``compauth`` verdict of the newest trusted ``Authentication-Results``."""
    def auth_results(self) -> Selector[list[ParsedAuthenticationResults]]:
        """Every ``Authentication-Results`` header, parsed."""
    def arc_sets(self) -> Selector[ArcSets]:
        """The ARC sets of the message, parsed."""
    def dkim_signatures(self) -> Selector[list[DkimSignature]]:
        """Every ``DKIM-Signature`` header, parsed."""
    def received_hops(self) -> Selector[ReceivedHops]:
        """One struct per message: the parsed ``hops`` and their ``issues``."""
    def received_spf(self) -> Selector[list[ReceivedSpf]]:
        """Every ``Received-SPF`` header, parsed."""
    def microsoft_antispam(self) -> Selector[list[MicrosoftAntispam]]:
        """Every ``X-Microsoft-Antispam`` or ``X-Forefront-Antispam-Report``, parsed."""
    @staticmethod
    def triage() -> tuple[Selector[object], ...]:
        """The selectors for security triage.

        The defaults plus every structured and verdict column.
        """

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

    Any sender can forge an ``Authentication-Results`` header, so the verdict columns and
    the ``trusted`` flags only read headers your own relays wrote, named here by host,
    IP range and authserv-id. An empty ``TrustedRelays()`` trusts nothing. Give it to a
    selection with ``MboxSelection.trusted_relays`` or the ``trusted_relays`` key
    of ``ColumnSelectionOptions``.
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
    ``MboxSelection.excluded_undated``. Several ranges in one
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
class MboxSelection[Row: tuple[object, ...] = tuple[object, ...]]:
    """Chosen columns over a mailbox, narrowed by ``filter_messages``.

    Any Arrow consumer reads it directly (``pyarrow.table``, ``polars.DataFrame``,
    DuckDB). Looping over it gives one tuple of Python values per message. Each read
    extracts afresh, in parallel, parsing only what the columns need.
    """

    def __iter__(self) -> Iterator[Row]:
        """Iterate one tuple per message, holding one value per selector.

        Rows come in mailbox order, and each loop starts afresh. ``Body()`` gives a
        ``MessageBody``, ``Attachment()`` and ``Attachment().inline()`` give lists of
        ``EntryAttachment``, and every other selector gives what ``to_pylist`` of its
        Arrow column gives, with dates in UTC. A date outside the years 1 to 9999 reads
        as ``None``. The values stay usable after the mailbox is closed.

        Messages are extracted ahead, in parallel, with the interpreter released. A
        batch holds at most 16 messages when raw bytes or whole attachments are
        selected, 128 for other body reads and 1024 for headers, or ``batch_size`` when
        that is smaller; two batches per thread are kept ready. Threads can share one
        iterator: each row is read once.

        Raises
        ------
        MailboxChangedError
            When the mailbox file changed while looping. The iterator then ends.
        """

    # Typed through self: with list[Row] the checker makes Row invariant, and a function
    # that takes a plain MboxSelection would then reject a typed one.
    def batches[Rows: tuple[object, ...]](
        self: MboxSelection[Rows], size: int
    ) -> Iterator[list[Rows]]:
        """Iterate lists of ``size`` row tuples, the last one shorter.

        The rows are those of looping, in the same order. ``size`` is how many rows a
        list holds; ``batch_size`` stays how many messages are extracted at a time, and
        its bounds still apply. Each ``next`` claims a run of consecutive rows, so
        threads can share the iterator, and the interpreter is released while messages
        are extracted, so other threads run meanwhile. An empty selection gives no list.

        Raises
        ------
        ValueError
            When ``size`` is zero.
        OverflowError
            When ``size`` is negative.
        MailboxChangedError
            When the mailbox file changed while reading. The iterator then ends, and the
            rows claimed by the failing ``next`` are not returned.
        """

    def entries(self) -> MboxEntries:
        """Return the whole messages this selection keeps, as ``Mailbox.entries()`` does.

        An entry is the whole message, with every header, body and attachment, whichever
        selectors were named. Filters hold: only the kept messages are given, each with
        its position in the mailbox. ``batch_size`` and ``trusted_relays`` do not affect
        entries. Each entry holds a full copy of its mail, so prefer looping over the
        selection when a few fields are enough. The entries keep working after the mailbox
        is closed.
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
        MboxSelection
            The same rows and columns with the new batch size.

        Raises
        ------
        ValueError
            For zero.
        """

    def trusted_relays(self, relays: TrustedRelays | None, /) -> Self:
        """Return this selection deciding verdicts by ``relays``.

        The relays decide the ``trusted`` flags and the verdict columns. The rows and
        ``excluded_undated`` stay as they are, so it does not matter whether this is
        called before or after filtering.

        Parameters
        ----------
        relays : TrustedRelays or None
            The relays to trust; ``None`` trusts none, leaving verdicts null.

        Returns
        -------
        MboxSelection
            The same columns and rows, read with the new relays.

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

    def filter_messages(self, *filters: MessageFilter) -> Self:
        """Return a new selection keeping the rows every filter admits.

        This selection is left unchanged, so calls chain:
        ``sel.filter_messages(DatetimeRange(since)).filter_messages(Positions(p))``.
        Filters of one kind intersect.

        Parameters
        ----------
        *filters : DatetimeRange or Positions
            The filters. With none, the result keeps the same rows.

        Returns
        -------
        MboxSelection
            The narrowed selection, in ascending position order.

        Raises
        ------
        TypeError
            For an argument of any other type.
        MboxTurboError
            For a position past the end.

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
class Mailbox(Sequence[MboxEntry]):
    """An mbox file mapped read-only and indexed in parallel.

    A ``collections.abc.Sequence``: it supports ``len``, indexing and slicing, iteration,
    ``reversed``, ``in``, ``index`` and ``count`` (messages compare by raw bytes). Looping
    over a mailbox, or over ``reversed(mailbox)``, gives ``MboxEntry`` objects; each one
    holds a full copy of its mail, so ``select()`` is the fast way to read a few fields.
    Indexing gives one ``MboxEntry`` and a slice a list of them, each a full copy, so loop
    or use ``select()`` on large files.

    Parameters
    ----------
    path : str or os.PathLike
        The mbox file. Neither it nor the index file may be written or truncated while
        the mailbox, an iterator, an ``entries()`` object, a selection or an Arrow stream
        taken from it is alive. An ``MboxEntry`` does not keep the file mapped.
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
    index sidecar while the mailbox, an iterator, an ``entries()`` object, a selection or
    an Arrow stream taken from it is alive is undefined behaviour, typically a crash of
    the process, not an exception.

    Parallel work uses a thread pool that does not survive ``os.fork()``; use the
    ``forkserver`` or ``spawn`` start method for multiprocessing.
    """

    def __init__(self, path: StrPath, *, index: StrPath | None = None) -> None: ...
    def __len__(self) -> int:
        """The number of messages; ``ValueError`` once closed."""

    @overload
    def __getitem__(self, key: int) -> MboxEntry:
        """Return the entry at a position; negative counts from the end.

        ``IndexError`` when out of range, ``MboxTurboError`` naming a position whose
        message cannot be read, ``ValueError`` once closed. The entry is a full copy of
        its mail and stays readable after ``close``.
        """

    @overload
    def __getitem__(self, key: slice) -> list[MboxEntry]:
        """Return the entries of a slice of any step.

        Each entry is a full copy of its mail and the list holds full copies of every
        mail in the slice, so loop or use ``select()`` on large files.
        """

    def __iter__(self) -> Iterator[MboxEntry]:
        """Iterate every message as an ``MboxEntry`` in file order.

        ``ValueError`` once closed.

        Each entry holds a full copy of its mail; ``select()`` is the fast way to read a
        few fields.
        """

    def __reversed__(self) -> Iterator[MboxEntry]:
        """Iterate every message as an ``MboxEntry``, last first.

        ``ValueError`` once closed.
        """

    def __contains__(self, value: object) -> bool:
        """Whether a message with the same raw bytes is in the mailbox."""

    def index(self, value: object, start: int = 0, stop: int = ...) -> int:
        """Return the first position of a message with ``value``'s raw bytes.

        Parameters
        ----------
        value : MboxEntry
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

    def entries(self) -> MboxEntries:
        """Return every message as an ``MboxEntry``.

        A list or a slice of entries holds full copies of the mail. The result can be
        looped over more than once and keeps working after ``close``, and so do its
        entries.

        Raises
        ------
        ValueError
            Once closed.
        """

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

    @overload
    def select(
        self, *, options: ColumnSelectionOptions | None = None
    ) -> MboxSelection: ...
    @overload
    def select[A](
        self,
        a: Selector[A],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A]]: ...
    @overload
    def select[A, B](
        self,
        a: Selector[A],
        b: Selector[B],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A, B]]: ...
    @overload
    def select[A, B, C](
        self,
        a: Selector[A],
        b: Selector[B],
        c: Selector[C],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A, B, C]]: ...
    @overload
    def select[A, B, C, D](
        self,
        a: Selector[A],
        b: Selector[B],
        c: Selector[C],
        d: Selector[D],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A, B, C, D]]: ...
    @overload
    def select[A, B, C, D, E](
        self,
        a: Selector[A],
        b: Selector[B],
        c: Selector[C],
        d: Selector[D],
        e: Selector[E],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A, B, C, D, E]]: ...
    @overload
    def select[A, B, C, D, E, F](
        self,
        a: Selector[A],
        b: Selector[B],
        c: Selector[C],
        d: Selector[D],
        e: Selector[E],
        f: Selector[F],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A, B, C, D, E, F]]: ...
    @overload
    def select[A, B, C, D, E, F, G](
        self,
        a: Selector[A],
        b: Selector[B],
        c: Selector[C],
        d: Selector[D],
        e: Selector[E],
        f: Selector[F],
        g: Selector[G],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A, B, C, D, E, F, G]]: ...
    @overload
    def select[A, B, C, D, E, F, G, H](
        self,
        a: Selector[A],
        b: Selector[B],
        c: Selector[C],
        d: Selector[D],
        e: Selector[E],
        f: Selector[F],
        g: Selector[G],
        h: Selector[H],
        /,
        *,
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[A, B, C, D, E, F, G, H]]: ...
    @overload
    def select[T](
        self,
        *selectors: Selector[T],
        options: ColumnSelectionOptions | None = None,
    ) -> MboxSelection[tuple[T, ...]]:
        """Select what to read from every message, in the order given.

        ``select(Header('Subject'), Body().text())`` reads those two, named like their
        Arrow columns. Without selectors it reads the default columns, those that need
        only headers. A row is typed by its selectors, one value type each, up to eight
        selectors; rows of more than eight, or of a list built at run time, are typed by
        the union of their value types.

        Parameters
        ----------
        *selectors : Selector
            What to read, in order.
        options : ColumnSelectionOptions, optional
            ``batch_size`` (default 8192) and ``trusted_relays`` (default none). The
            ``batch_size`` and ``trusted_relays`` methods of the result set them too.

        Returns
        -------
        MboxSelection
            Every message; narrow it with ``MboxSelection.filter_messages``.

        Raises
        ------
        ValueError
            For an unknown option key or a zero ``batch_size``, or once closed.
        TypeError
            When an argument is not a selector, such as a list or a string (the message
            shows the call to write), ``options`` is not a mapping or ``trusted_relays``
            is not a ``TrustedRelays``.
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
