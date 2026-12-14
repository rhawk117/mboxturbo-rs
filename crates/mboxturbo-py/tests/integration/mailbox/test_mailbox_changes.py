"""Changed and locked mailboxes surface as their own exceptions."""

import struct
import sys
import warnings
from collections.abc import Generator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mboxturbo import (
    DatetimeRange,
    Mailbox,
    MailboxChangedError,
    MailboxExporterOptions,
    MailboxLockedError,
    MboxTurboError,
    Message,
    ParquetExporter,
    Positions,
)

try:
    import fcntl

    HAS_FCNTL = True
except ImportError:
    HAS_FCNTL = False

pytestmark = pytest.mark.integration

F_OFD_SETLK = 37  # Linux; the fcntl module does not export it

needs_flock = pytest.mark.skipif(not HAS_FCNTL, reason='no fcntl module')

MESSAGES = 4

MBOX = b''.join(
    b'From a@example.com Mon Jan  1 00:00:00 2024\n'
    b'Date: %d Jan 2024 00:00:00 +0000\n'
    b'Subject: m%d\n\nbody %d\n\n' % (number + 1, number, number)
    for number in range(MESSAGES)
)


@pytest.fixture
def mbox_path(tmp_path: Path) -> Path:
    path = tmp_path / 'inbox.mbox'
    path.write_bytes(MBOX)
    return path


@contextmanager
def ofd_write_lock(path: Path) -> Generator[None]:
    with path.open('rb+') as holder:
        request = struct.pack('hhqqi', fcntl.F_WRLCK, 0, 0, 0, 0)
        fcntl.fcntl(holder, F_OFD_SETLK, request)
        yield


def rewrite_in_place(path: Path) -> None:
    path.write_bytes(MBOX.replace(b'body 3', b'body X'))


def export_positions(mailbox: Mailbox, target: Path) -> int:
    return mailbox.select(Message().position()).use_exporter(
        ParquetExporter, MailboxExporterOptions(target)
    )


def test_a_same_length_rewrite_after_open_makes_an_export_raise_mailbox_changed(
    mbox_path: Path, tmp_path: Path
) -> None:
    with Mailbox(mbox_path) as mailbox:
        rewrite_in_place(mbox_path)
        with pytest.raises(MailboxChangedError) as raised:
            export_positions(mailbox, tmp_path / 'out.parquet')
    assert str(raised.value.filename) == str(mbox_path), 'filename names the mailbox'


def test_a_changed_mailbox_error_from_an_export_is_caught_as_the_base_error(
    mbox_path: Path, tmp_path: Path
) -> None:
    with Mailbox(mbox_path) as mailbox:
        rewrite_in_place(mbox_path)
        with pytest.raises(MboxTurboError):
            export_positions(mailbox, tmp_path / 'out.parquet')


@pytest.mark.parametrize(
    ('narrowing', 'messages'),
    [
        pytest.param(Positions([0, 3]), 2, id='positions'),
        pytest.param(
            DatetimeRange(since=datetime(2024, 1, 2, tzinfo=UTC)),
            MESSAGES - 1,
            id='date-range',
        ),
    ],
)
def test_filter_messages_after_a_rewrite_narrows_and_leaves_the_check_to_the_export(
    mbox_path: Path,
    tmp_path: Path,
    *,
    narrowing: Positions | DatetimeRange,
    messages: int,
) -> None:
    with Mailbox(mbox_path) as mailbox:
        rewrite_in_place(mbox_path)
        narrowed = mailbox.select(Message().position()).filter_messages(narrowing)
        assert narrowed.messages == messages, (
            'the filter keeps its rows after the rewrite'
        )
        with pytest.raises(MailboxChangedError):
            narrowed.use_exporter(
                ParquetExporter, MailboxExporterOptions(tmp_path / 'out.parquet')
            )


@needs_flock
def test_opening_a_flock_locked_mailbox_raises_mailbox_locked(mbox_path: Path) -> None:
    with mbox_path.open('rb') as holder:
        fcntl.flock(holder, fcntl.LOCK_EX)
        with pytest.raises(MailboxLockedError) as raised:
            Mailbox(mbox_path)
    assert str(raised.value.filename) == str(mbox_path), 'filename names the mailbox'


@needs_flock
def test_a_locked_mailbox_error_is_caught_as_the_base_error(mbox_path: Path) -> None:
    with mbox_path.open('rb') as holder:
        fcntl.flock(holder, fcntl.LOCK_EX)
        with pytest.raises(MboxTurboError):
            Mailbox(mbox_path)


@pytest.mark.skipif(
    not HAS_FCNTL or not sys.platform.startswith('linux') or sys.maxsize <= 2**32,
    reason='F_OFD_SETLK=37 and the hhqqi flock layout hold on 64-bit Linux',
)
def test_opening_an_ofd_write_locked_mailbox_raises_mailbox_locked(
    mbox_path: Path,
) -> None:
    with ofd_write_lock(mbox_path), pytest.raises(MailboxLockedError):
        Mailbox(mbox_path)


def test_opening_an_unlocked_mailbox_emits_no_lock_warning(mbox_path: Path) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter('error')
        with Mailbox(mbox_path) as mailbox:
            assert len(mailbox) == MESSAGES, 'the mailbox opened without a warning'
