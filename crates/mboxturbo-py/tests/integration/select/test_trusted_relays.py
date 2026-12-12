"""TrustedRelays: construction, eager range validation and immutability."""

import pytest

from mboxturbo import TrustedRelays

pytestmark = pytest.mark.integration


def test_trust_builds_with_every_option() -> None:
    assert isinstance(
        TrustedRelays(
            hosts=['mx.example.org'],
            ip_ranges=('192.0.2.0/24', '2001:db8::/32', '198.51.100.7'),
            authserv_ids=['mx.example.org'],
            trust_idless_inside=True,
        ),
        TrustedRelays,
    )
    assert isinstance(TrustedRelays(), TrustedRelays)


@pytest.mark.parametrize(
    ('bad', 'offset'),
    [('not-an-ip', 0), ('192.0.2.0/33', 10), ('2001:db8::/x', 11), ('1.2.3.4/', 8)],
)
def test_trust_rejects_malformed_range(bad: str, offset: int) -> None:
    with pytest.raises(ValueError, match=f'{bad}.*byte {offset}'):
        TrustedRelays(ip_ranges=['192.0.2.1', bad])


def test_trust_is_frozen_and_keyword_only() -> None:
    trust = TrustedRelays()
    with pytest.raises(AttributeError):
        trust.hosts = ()  # ty: ignore[missing-attribute]
    with pytest.raises(TypeError):
        TrustedRelays(['mx.example.org'])  # ty: ignore[too-many-positional-arguments]
