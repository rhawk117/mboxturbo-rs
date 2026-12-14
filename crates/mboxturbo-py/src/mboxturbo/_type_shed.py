"""The dictionaries and literal types of the library's public API.

Two kinds of dictionary live here. The option dictionaries are ones the library reads
(``ParquetOptions``, ``ColumnSelectionOptions``); their keys are ``ReadOnly`` because
the library never writes to them. The value dictionaries are ones the library returns: the
parsed security headers a row holds (``Security().received_hops()`` and the like). They
are ordinary dictionaries, so their keys are plain and mutable, and every key is always
present.
"""

from datetime import datetime
from typing import Literal, NotRequired, ReadOnly, TypedDict

from mboxturbo._core import TrustedRelays

type Compression = Literal['zstd', 'snappy', 'none']


class ParquetOptions(TypedDict):
    """The ``MailboxExporterOptions.extra`` keys a ``ParquetExporter`` accepts.

    Every key is optional. Any other key makes
    ``MboxSelection.use_exporter`` raise ``ValueError`` naming it.

    Attributes
    ----------
    compression : {'zstd', 'snappy', 'none'}, default 'zstd'
        The column codec: ``'zstd'`` for the smallest files, ``'snappy'`` for faster
        decoding at a larger size, ``'none'`` for uncompressed columns.
    """

    compression: ReadOnly[NotRequired[Compression]]


class ColumnSelectionOptions(TypedDict):
    """The options ``Mailbox.select(*selectors, options=...)`` reads.

    Every key is optional; any other key makes ``select`` raise ``ValueError``. The
    ``batch_size`` and ``trusted_relays`` methods of the selection set the same values.

    Attributes
    ----------
    batch_size : int, default 8192
        Rows per Arrow batch; a Parquet row group holds sixteen batches. Must be
        positive.
    trusted_relays : TrustedRelays or None, default None
        The relays whose ``Authentication-Results`` headers decide the ``trusted``
        flags and the verdict columns; without them those are null.
    """

    batch_size: ReadOnly[NotRequired[int]]
    trusted_relays: ReadOnly[NotRequired[TrustedRelays | None]]


class ParseIssue(TypedDict):
    """One problem the parser found in a header.

    Attributes
    ----------
    kind : str
        The ``snake_case`` name of the problem.
    offset : int
        The byte offset of the problem into the header's value. For ``received_hops``
        it is into the value of the ``Received`` header the problem was found in.
    """

    kind: str
    offset: int


class HeaderTag(TypedDict):
    """One ``name=value`` tag of a ``DKIM-Signature``, ``ARC-Seal`` or
    ``ARC-Message-Signature`` header.

    Attributes
    ----------
    name : str
        The tag name.
    value : str
        The tag value.
    offset : int
        The byte offset of the tag into the header's value.
    """

    name: str
    value: str
    offset: int


class HeaderPair(TypedDict):
    """One ``key=value`` entry of a ``Received-SPF`` or Microsoft antispam header.

    Attributes
    ----------
    key : str
        The entry key as written.
    value : str
        The entry value as written.
    offset : int
        The byte offset of the entry into the header's value.
    """

    key: str
    value: str
    offset: int


class AuthenticationProperty(TypedDict):
    """One property of an ``Authentication-Results`` method, such as ``header.d=x.org``.

    Attributes
    ----------
    ptype : str
        The property type, such as ``'header'`` or ``'smtp'``.
    property : str
        The property name, such as ``'d'`` or ``'mailfrom'``.
    value : str
        The property value.
    """

    ptype: str
    property: str
    value: str


class AuthenticationMethod(TypedDict):
    """One method result of an ``Authentication-Results`` header, such as ``spf=pass``.

    Attributes
    ----------
    method : str
        The method name, such as ``'spf'``.
    result : str
        The result word, such as ``'pass'``.
    reason : str or None
        The ``reason=`` text; None when the method gives none.
    properties : list of AuthenticationProperty
        The properties of the method, in header order.
    """

    method: str
    result: str
    reason: str | None
    properties: list[AuthenticationProperty]


class ParsedAuthenticationResults(TypedDict):
    """One parsed ``Authentication-Results`` header, an item of ``auth_results()``.

    Attributes
    ----------
    authserv_id : str
        The authentication server identifier that wrote the header.
    version : int or None
        The version number after the identifier; None when the header has none.
    entries : list of AuthenticationMethod
        The method results, in header order.
    trusted : bool or None
        True when ``authserv_id`` is one of the ``TrustedRelays`` authserv-ids, False
        when it is not; None when the selection has no ``TrustedRelays``.
    issues : list of ParseIssue
        The problems the parser found in the header.
    """

    authserv_id: str
    version: int | None
    entries: list[AuthenticationMethod]
    trusted: bool | None
    issues: list[ParseIssue]


class ArcAuthenticationResults(TypedDict):
    """The ``ARC-Authentication-Results`` header of an ARC set.

    The fields of ``ParsedAuthenticationResults`` except ``issues``, which the chain's
    ``ArcSets.issues`` holds.

    Attributes
    ----------
    authserv_id : str
        The authentication server identifier that wrote the header.
    version : int or None
        The version number after the identifier; None when the header has none.
    entries : list of AuthenticationMethod
        The method results, in header order.
    trusted : bool or None
        True when ``authserv_id`` is one of the ``TrustedRelays`` authserv-ids, False
        when it is not; None when the selection has no ``TrustedRelays``.
    """

    authserv_id: str
    version: int | None
    entries: list[AuthenticationMethod]
    trusted: bool | None


class ArcSet(TypedDict):
    """One ARC set: the headers that share an instance number.

    Attributes
    ----------
    instance : int
        The instance number, the ``i`` tag.
    seal : list of HeaderTag or None
        The tags of the ``ARC-Seal``; None when the set lacks that header.
    message_signature : list of HeaderTag or None
        The tags of the ``ARC-Message-Signature``; None when the set lacks that header.
    authentication_results : ArcAuthenticationResults or None
        The ``ARC-Authentication-Results``; None when the set lacks that header.
    chain_validation : str or None
        The seal's ``cv`` tag; None when the seal has none or the set has no seal.
    """

    instance: int
    seal: list[HeaderTag] | None
    message_signature: list[HeaderTag] | None
    authentication_results: ArcAuthenticationResults | None
    chain_validation: str | None


class ArcSets(TypedDict):
    """The ARC chain of a message: the value of ``Security().arc_sets()``.

    Attributes
    ----------
    sets : list of ArcSet
        The ARC sets ordered by instance; empty when the message has none.
    issues : list of ParseIssue
        Every problem of the chain, in the parser's order.
    """

    sets: list[ArcSet]
    issues: list[ParseIssue]


class DkimSignature(TypedDict):
    """One parsed ``DKIM-Signature`` header: an item of ``Security().dkim_signatures()``.

    Attributes
    ----------
    version : str or None
        The ``v`` tag; None when the header lacks it.
    algorithm : str or None
        The ``a`` tag; None when the header lacks it.
    body_hash : str or None
        The ``bh`` tag; None when the header lacks it.
    domain : str or None
        The ``d`` tag; None when the header lacks it.
    selector : str or None
        The ``s`` tag; None when the header lacks it.
    signature : str or None
        The ``b`` tag; None when the header lacks it.
    signed_headers : list of str
        The header names of the ``h`` tag; empty when it is absent.
    tags : list of HeaderTag
        The tags other than the six above and ``h``.
    issues : list of ParseIssue
        The problems the parser found in the header.
    """

    version: str | None
    algorithm: str | None
    body_hash: str | None
    domain: str | None
    selector: str | None
    signature: str | None
    signed_headers: list[str]
    tags: list[HeaderTag]
    issues: list[ParseIssue]


class HopTls(TypedDict):
    """The TLS details of a ``Received`` hop.

    Attributes
    ----------
    version : str
        The TLS version as written.
    cipher : str or None
        The cipher suite; None when the header names none.
    """

    version: str
    cipher: str | None


class ReceivedHop(TypedDict):
    """One ``Received`` header of a message.

    Attributes
    ----------
    header_index : int
        The position of the header among the message's ``Received`` headers, newest first.
    from_host : str or None
        The ``from`` host; None when the header lacks it.
    from_comment : str or None
        The comment after the ``from`` host; None when the header lacks it.
    ip : str or None
        The sending address; None when the header lacks it.
    by_host : str or None
        The ``by`` host; None when the header lacks it.
    recipient : str or None
        The ``for`` recipient; None when the header lacks it.
    id : str or None
        The ``id`` clause; None when the header lacks it.
    protocol : str or None
        The ``with`` protocol; None when the header lacks it.
    tls : HopTls or None
        The TLS details; None when none were found.
    date : datetime or None
        The hop's date as an aware UTC datetime; None when the date is missing or
        unreadable.
    date_offset_minutes : int or None
        The UTC offset the date was written in, in minutes; None when ``date`` is.
    delay_seconds : int or None
        Seconds since the previous hop's date; None when either date is missing.
    first_external : bool or None
        True on the first external hop, False on every other hop; None when the selection
        has no ``TrustedRelays``.
    """

    header_index: int
    from_host: str | None
    from_comment: str | None
    ip: str | None
    by_host: str | None
    recipient: str | None
    id: str | None
    protocol: str | None
    tls: HopTls | None
    date: datetime | None
    date_offset_minutes: int | None
    delay_seconds: int | None
    first_external: bool | None


class ReceivedHops(TypedDict):
    """The ``Received`` chain of a message: the value of ``Security().received_hops()``.

    Attributes
    ----------
    hops : list of ReceivedHop
        One hop per ``Received`` header, oldest first; empty when the message has none.
    issues : list of ParseIssue
        Every problem of the chain.
    """

    hops: list[ReceivedHop]
    issues: list[ParseIssue]


class ReceivedSpf(TypedDict):
    """One parsed ``Received-SPF`` header: an item of ``Security().received_spf()``.

    Attributes
    ----------
    result : str
        The verdict word: lowercase for the known ones, as written otherwise.
    client_ip : str or None
        The ``client-ip`` pair; None when it is not an address.
    comment : str or None
        The parenthesised comment; None when there is none.
    pairs : list of HeaderPair
        Every ``key=value`` pair, in header order.
    issues : list of ParseIssue
        The problems the parser found in the header.
    """

    result: str
    client_ip: str | None
    comment: str | None
    pairs: list[HeaderPair]
    issues: list[ParseIssue]


class MicrosoftAntispam(TypedDict):
    """One ``X-Forefront-Antispam-Report`` or ``X-Microsoft-Antispam`` header: an item of
    ``Security().microsoft_antispam()``.

    Attributes
    ----------
    header : str
        The lowercase header name.
    scl : int or None
        The spam confidence level; None when the entry is absent or not an integer in
        range.
    bcl : int or None
        The bulk complaint level; None when the entry is absent or not an integer in
        range.
    client_ip : str or None
        The ``CIP`` address; None when it is absent or not an address.
    category : str or None
        The ``CAT`` entry; None when absent.
    country : str or None
        The ``CTRY`` entry; None when absent.
    direction : str or None
        The ``DIR`` entry; None when absent.
    helo : str or None
        The ``H`` entry; None when absent.
    ip_verdict : str or None
        The ``IPV`` entry; None when absent.
    language : str or None
        The ``LANG`` entry; None when absent.
    ptr : str or None
        The ``PTR`` entry; None when absent.
    safety : str or None
        The ``SFTY`` entry; None when absent.
    service : str or None
        The ``SRV`` entry; None when absent.
    spam_verdict : str or None
        The ``SFV`` entry; None when absent.
    entries : list of HeaderPair
        Every entry as written.
    issues : list of ParseIssue
        The problems the parser found in the header.
    """

    header: str
    scl: int | None
    bcl: int | None
    client_ip: str | None
    category: str | None
    country: str | None
    direction: str | None
    helo: str | None
    ip_verdict: str | None
    language: str | None
    ptr: str | None
    safety: str | None
    service: str | None
    spam_verdict: str | None
    entries: list[HeaderPair]
    issues: list[ParseIssue]
