"""The types the stub declares for each selector match the rows the library returns.

The stub is the source: every selector method it types as ``Selector[X]``, and the
``Selector[X]`` base of ``Header``, ``Body`` and ``Attachment``, is read from the stub
and its ``X`` compared with real rows, key by key and type by type, for rich and damaged
mail, with and without ``TrustedRelays``.
"""

import ast
import types
from collections import defaultdict
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import Any, Union, get_args, get_origin, get_type_hints, is_typeddict

import pytest

import mboxturbo
from mboxturbo import (
    Attachment,
    Body,
    EntryAttachment,
    Header,
    Mailbox,
    Message,
    MessageBody,
    ReceivedHops,
    Security,
    Selector,
    TrustedRelays,
)
from mboxturbo.tests.drafts import MailboxWriter

pytestmark = pytest.mark.integration

SEPARATOR = 'From a@example.com Mon Jan  1 00:00:00 2024\n'
RICH = (
    f'{SEPARATOR}'
    'Received: from relay.example.org (relay.example.org [192.0.2.7]) '
    'by mx.example.org (Postfix) with ESMTPS id 1 for <b@example.com> '
    '(version=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384); Mon, 01 Jan 2024 12:00:10 +1300\n'
    'Received: from origin.example.net (origin.example.net [198.51.100.9]) '
    'by relay.example.org with SMTP id 2; Mon, 01 Jan 2024 12:00:05 +1300\n'
    'Authentication-Results: mx.example.org 1; dmarc=pass header.from=example.com; '
    'spf=fail reason="no sender" smtp.mailfrom=example.com; '
    'dkim=pass header.d=example.com; compauth=pass reason=100\n'
    'Authentication-Results: other.example.net; none\n'
    'Received-SPF: pass (mx.example.org: domain of a@example.com designates 192.0.2.7 as '
    'permitted sender) receiver=mx.example.org; client-ip=192.0.2.7\n'
    'Received-SPF: softfail receiver=mx.example.org; client-ip=not-an-address\n'
    'ARC-Seal: i=1; a=rsa-sha256; d=example.org; s=arc; cv=none; b=c2VhbA==\n'
    'ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=arc; '
    'h=from:subject; bh=aGFzaA==; b=c2ln\n'
    'ARC-Authentication-Results: i=1; mx.example.org 1; spf=pass '
    'smtp.mailfrom=example.com\n'
    'ARC-Seal: i=2; a=rsa-sha256; d=example.org; s=arc; b=c2VhbA==\n'
    'ARC-Authentication-Results: i=3; other.example.net; none\n'
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel; '
    'h=from:to:subject; bh=aGFzaA==; b=c2ln; t=1700000000\n'
    'DKIM-Signature: d=example.com\n'
    'X-Microsoft-Antispam: BCL:0;\n'
    'X-Forefront-Antispam-Report: CIP:192.0.2.7;CTRY:US;SFV:NSPM;SCL:1;SFS:(1);CAT:NONE;'
    'DIR:INB;H:mail.example.com;IPV:NLI;LANG:en;PTR:relay.example.org;SFTY:9.25;SRV:;\n'
    'Date: Mon, 01 Jan 2024 12:00:00 +1300\n'
    'From: Alice <a@example.com>\n'
    'Subject: rich\n'
    '\n'
    'body\n'
    '\n'
)
PLAIN = f'{SEPARATOR}From: a@example.com\nSubject: plain\n\nbody\n\n'
DAMAGED = (
    f'{SEPARATOR}'
    'Subject\n'
    'Received: from a.example by b.example; some day\n'
    'Authentication-Results: ;\n'
    'ARC-Seal: junk\n'
    'DKIM-Signature: ;;=\n'
    'Received-SPF: ???\n'
    'X-Microsoft-Antispam: SCL:abc;BCL:999;CIP:nope;\n'
    'Content-Type: multipart/mixed; boundary="Z"\n'
    '\n'
    '--Z\n'
    'Content-Type: text/plain; charset=utf-8\n'
    '\n'
    'cut off\n\n'
)
HOSTLESS = (
    f'{SEPARATOR}'
    'Received: by mx.example.org with ESMTPS (version=TLSv1.2); '
    'Mon, 01 Jan 2024 12:00:10 +1300\n'
    'Received: from c.example with SMTP; Mon, 01 Jan 2024 12:00:00 +1300\n'
    'Subject: hostless\n'
    '\n'
    'body\n'
    '\n'
)
ATTACHED = (
    f'{SEPARATOR}'
    'Date: Mon, 01 Jan 2024 12:00:00 +0100\n'
    'Message-ID: <attached@example.com>\n'
    'To: Bob <b@example.com>, c@example.com\n'
    'Subject: attached\n'
    'Content-Type: multipart/mixed; boundary="M"\n'
    '\n'
    '--M\n'
    'Content-Type: text/html\n'
    '\n'
    '<p>html text</p>\n'
    '--M\n'
    'Content-Type: application/octet-stream; name="x.bin"\n'
    'Content-Disposition: attachment; filename="x.bin"\n'
    'Content-Transfer-Encoding: base64\n'
    '\n'
    'AAEC\n'
    '--M\n'
    'Content-Type: image/png\n'
    'Content-Disposition: inline\n'
    'Content-ID: <logo>\n'
    'Content-Transfer-Encoding: base64\n'
    '\n'
    'AwQF\n'
    '--M--\n'
    '\n'
)
NAMELESS = (
    f'{SEPARATOR}'
    'From: MAILER-DAEMON\n'
    'To: Bob, Carol <c@example.com>\n'
    'Subject: nameless\n'
    '\n'
    'body\n'
    '\n'
)
MESSAGES = (RICH, PLAIN, DAMAGED, HOSTLESS, ATTACHED, NAMELESS)
RELAYS = TrustedRelays(authserv_ids=['mx.example.org'])
STUB = Path(mboxturbo.__file__).with_name('_core.pyi')
NAMESPACE = {**vars(mboxturbo), 'datetime': datetime}
HEADERS = ('From', 'To', 'Date', 'Message-ID')


def header_named(name: str) -> Callable[[], Header]:
    return lambda: Header(name)


OWNERS: dict[str, tuple[Callable[[], Any], ...]] = {
    'Header': tuple(header_named(name) for name in HEADERS),
    'Body': (Body,),
    'Attachment': (Attachment, lambda: Attachment().inline()),
    'Message': (Message,),
    'Security': (Security,),
}
type Seen = defaultdict[tuple[str, str], set[bool]]
type Read = tuple[Selector[Any], object]


def declared_value(annotation: ast.expr | None) -> ast.expr | None:
    """The ``X`` of ``Selector[X]``, ``None`` for any other annotation."""
    if (
        isinstance(annotation, ast.Subscript)
        and isinstance(annotation.value, ast.Name)
        and annotation.value.id == 'Selector'
    ):
        return annotation.slice
    return None


def evaluated(value: ast.expr) -> object:
    return eval(ast.unparse(value), NAMESPACE)  # noqa: S307


def class_reads(node: ast.ClassDef) -> list[tuple[str | None, ast.expr]]:
    """The base and the methods of a stub class that are typed ``Selector[X]``."""
    reads = [(None, value) for base in node.bases if (value := declared_value(base))]
    methods = [item for item in node.body if isinstance(item, ast.FunctionDef)]
    reads += [
        (method.name, value)
        for method in methods
        if (value := declared_value(method.returns))
    ]
    return reads


def owner_reads(node: ast.ClassDef) -> list[Read]:
    reads: list[Read] = []
    for name, value in class_reads(node):
        hint = evaluated(value)
        reads += [
            (owner() if name is None else getattr(owner(), name)(), hint)
            for owner in OWNERS[node.name]
        ]
    return reads


def stub_reads() -> list[Read]:
    """Every selector the stub offers, with the value type the stub declares for it."""
    nodes = [
        node
        for node in ast.parse(STUB.read_text()).body
        if isinstance(node, ast.ClassDef) and node.name in OWNERS
    ]
    return [read for node in nodes for read in owner_reads(node)]


READS = stub_reads()


def is_optional(hint: object) -> bool:
    return types.NoneType in get_args(hint) and get_origin(hint) in (
        types.UnionType,
        Union,
    )


class Walker:
    """Compares values with TypedDict declarations and records which fields are None."""

    def __init__(self) -> None:
        self.seen: Seen = defaultdict(set)

    def check(self, value: object, hint: object, path: str) -> None:
        """Fail unless ``value`` has the type ``hint`` declares, down to every key."""
        if is_optional(hint):
            if value is None:
                return
            (hint,) = (arg for arg in get_args(hint) if arg is not types.NoneType)
        if is_typeddict(hint):
            self.check_dict(value, hint, path)
        elif get_origin(hint) is list:
            self.check_list(value, get_args(hint)[0], path)
        elif hint in (MessageBody, EntryAttachment):
            assert isinstance(hint, type)
            assert isinstance(value, hint), f'{path}: {value!r} is not {hint}'
        else:
            assert type(value) is hint, f'{path}: {value!r} is not {hint}'

    def check_dict(self, value: object, hint: object, path: str) -> None:
        assert isinstance(value, dict), f'{path}: {value!r} is not a dict'
        assert isinstance(hint, type)
        declared = get_type_hints(hint)
        assert set(value) == set(declared), f'{path}: keys {sorted(value)}'
        for key, key_hint in declared.items():
            if is_optional(key_hint):
                self.seen[hint.__name__, key].add(value[key] is None)
            self.check(value[key], key_hint, f'{path}.{key}')

    def check_list(self, value: object, item_hint: object, path: str) -> None:
        assert isinstance(value, list), f'{path}: {value!r} is not a list'
        for index, item in enumerate(value):
            self.check(item, item_hint, f'{path}[{index}]')


def read(
    mailbox: Mailbox, selector: Selector[Any], relays: TrustedRelays | None
) -> list[object]:
    selection = mailbox.select(selector)
    if relays is not None:
        selection = selection.trusted_relays(relays)
    return [value for (value,) in selection]


def walk_all(mailbox: Mailbox, walker: Walker, relays: TrustedRelays | None) -> None:
    for selector, hint in READS:
        for number, value in enumerate(read(mailbox, selector, relays)):
            walker.check(value, hint, f'{selector} message {number}')


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Iterator[Mailbox]:
    with Mailbox(mailbox_writer.write_raw(''.join(MESSAGES).encode())) as opened:
        yield opened


@pytest.mark.parametrize('relays', [None, RELAYS], ids=['no-relays', 'relays'])
def test_rows_match_the_declared_types(
    mailbox: Mailbox, relays: TrustedRelays | None
) -> None:
    walk_all(mailbox, Walker(), relays)


def test_the_walker_fails_on_a_missing_added_or_retyped_key() -> None:
    good: dict[str, object] = {'hops': [], 'issues': []}
    walker = Walker()
    walker.check(good, ReceivedHops, 'row')
    with pytest.raises(AssertionError, match='keys'):
        walker.check({'hops': []}, ReceivedHops, 'row')
    with pytest.raises(AssertionError, match='keys'):
        walker.check({**good, 'extra': 1}, ReceivedHops, 'row')
    with pytest.raises(AssertionError, match='is not'):
        walker.check({**good, 'hops': 'text'}, ReceivedHops, 'row')
    with pytest.raises(AssertionError, match='is not'):
        walker.check({**good, 'issues': [{'kind': 1, 'offset': 0}]}, ReceivedHops, 'row')


def declared_or_none(hint: object, found: set[tuple[str, str]]) -> set[tuple[str, str]]:
    """Every ``X | None`` field of the TypedDicts inside ``hint``, as (class, key)."""
    fields = get_type_hints(hint) if is_typeddict(hint) else {}
    name = getattr(hint, '__name__', '')
    found.update((name, key) for key, key_hint in fields.items() if is_optional(key_hint))
    for inner in (*get_args(hint), *fields.values()):
        declared_or_none(inner, found)
    return found


def gaps(walker: Walker) -> dict[tuple[str, str], list[bool]]:
    """The declared or-None fields that did not come both ways, True meaning None."""
    declared: set[tuple[str, str]] = set()
    for _, hint in READS:
        declared_or_none(hint, declared)
    return {
        key: sorted(walker.seen[key])
        for key in sorted(declared)
        if walker.seen[key] != {True, False}
    }


def test_every_or_none_field_comes_both_ways(mailbox: Mailbox) -> None:
    walker = Walker()
    walk_all(mailbox, walker, None)
    walk_all(mailbox, walker, RELAYS)
    assert not gaps(walker), 'fields that came only one way (True means None)'


def test_a_declared_or_none_field_the_walker_never_reached_is_a_gap() -> None:
    assert ('ReceivedHop', 'from_host') in gaps(Walker())


def meaningful(value: object) -> bool:
    """Whether a row value is neither ``None`` nor empty."""
    if isinstance(value, dict):
        return any(meaningful(inner) for inner in value.values())
    return value is not None and value not in ([], '')


def read_groups() -> dict[tuple[str, str | None], list[Selector[Any]]]:
    """The selectors of each stub class and method, over all its headers or owners."""
    groups: dict[tuple[str, str | None], list[Selector[Any]]] = {}
    nodes = [
        node
        for node in ast.parse(STUB.read_text()).body
        if isinstance(node, ast.ClassDef) and node.name in OWNERS
    ]
    for node in nodes:
        for name, _ in class_reads(node):
            groups[node.name, name] = [
                owner() if name is None else getattr(owner(), name)()
                for owner in OWNERS[node.name]
            ]
    return groups


def test_every_declared_read_is_seen_with_a_real_value(mailbox: Mailbox) -> None:
    unseen = [
        f'{owner}.{name}'
        for (owner, name), selectors in read_groups().items()
        if not any(
            meaningful(value)
            for selector in selectors
            for relays in (None, RELAYS)
            for value in read(mailbox, selector, relays)
        )
    ]
    assert not unseen, 'reads that only gave None or empty values'


def test_a_read_that_is_only_ever_none_is_not_meaningful() -> None:
    assert not any(meaningful(value) for value in (None, [], '', {'a': None, 'b': []}))
    assert meaningful([None]) is True
