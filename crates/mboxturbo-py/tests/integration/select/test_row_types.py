"""The TypedDicts of the parsed security headers match the rows the library returns.

The declarations are compared with real rows, key by key and type by type, for rich and
damaged mail, with and without ``TrustedRelays``.
"""

import types
from collections import defaultdict
from collections.abc import Iterator
from typing import Any, Union, get_args, get_origin, get_type_hints, is_typeddict

import pytest

from mboxturbo import (
    ArcSets,
    DkimSignature,
    Mailbox,
    MicrosoftAntispam,
    ParsedAuthenticationResults,
    ReceivedHops,
    ReceivedSpf,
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
MESSAGES = (RICH, PLAIN, DAMAGED, HOSTLESS)
RELAYS = TrustedRelays(authserv_ids=['mx.example.org'])
TYPES: tuple[tuple[Selector[Any], object], ...] = (
    (Security().auth_results(), list[ParsedAuthenticationResults]),
    (Security().arc_sets(), ArcSets),
    (Security().dkim_signatures(), list[DkimSignature]),
    (Security().received_hops(), ReceivedHops),
    (Security().received_spf(), list[ReceivedSpf]),
    (Security().microsoft_antispam(), list[MicrosoftAntispam]),
)
type Seen = defaultdict[tuple[str, str], set[bool]]


def is_optional(hint: object) -> bool:
    return types.NoneType in get_args(hint) and get_origin(hint) in (
        types.UnionType,
        Union,
    )


class Walker:
    """Compares values with TypedDict declarations and records which fields are None."""

    def __init__(self) -> None:
        self.seen: defaultdict[tuple[str, str], set[bool]] = defaultdict(set)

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
    for selector, hint in TYPES:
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


def test_every_or_none_field_comes_both_ways(mailbox: Mailbox) -> None:
    walker = Walker()
    walk_all(mailbox, walker, None)
    walk_all(mailbox, walker, RELAYS)
    gaps = {
        key: sorted(ways) for key, ways in walker.seen.items() if ways != {True, False}
    }
    assert not gaps, f'fields that came only one way (True means None): {gaps}'
