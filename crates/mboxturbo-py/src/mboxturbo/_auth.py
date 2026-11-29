"""The authentication methods a verdict predicate reads."""

from enum import IntFlag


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
