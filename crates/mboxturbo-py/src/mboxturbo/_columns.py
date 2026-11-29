"""Named column sets for ``Mailbox.select``."""

from mboxturbo._core import column_names

SOC_COLUMNS: tuple[str, ...] = (
    *column_names(group='defaults'),
    *(name for name in column_names(group='opt_in') if name != 'raw'),
)
"""The column names ``Mailbox.select`` takes for SOC triage.

Every default column plus every structured and verdict column; only ``raw`` is left
out. Verdict columns need ``TrustedRelays`` and are null without them.
"""
