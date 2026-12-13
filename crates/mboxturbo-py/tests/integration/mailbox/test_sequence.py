"""Mailbox is a Sequence of messages that compare by raw bytes, warns when leaked open,
and has a functional index builder."""

import gc
import operator
import re
import subprocess
import sys
import warnings
from collections.abc import Iterator, Sequence
from pathlib import Path

import pytest

from mboxturbo import Mailbox, MboxEntry, MboxMessage, index_mbox_file
from mboxturbo.tests.drafts import MailboxWriter, MessageDraft

pytestmark = pytest.mark.integration

FIRST = MessageDraft(sender='a@example.com', subject='first', body=['one'])
SECOND = MessageDraft(sender='b@example.com', subject='second', body=['two'])
# Position 2 repeats position 0 byte for byte.
DRAFTS = [FIRST, SECOND, FIRST]


LEFT_OPEN_AT_EXIT = 2


def leak(path: Path) -> None:
    """Open a mailbox and drop it without closing it."""
    Mailbox(path)


def run_python(script: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    """Run ``script`` in a child interpreter that shows every ResourceWarning."""
    return subprocess.run(  # noqa: S603
        [sys.executable, '-W', 'always::ResourceWarning', '-c', script, *arguments],
        capture_output=True,
        check=False,
        text=True,
    )


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Iterator[Mailbox]:
    with Mailbox(mailbox_writer.write(DRAFTS)) as opened:
        yield opened


@pytest.fixture
def stranger(mailbox_writer: MailboxWriter) -> Iterator[MboxMessage]:
    other = MessageDraft(sender='c@example.com', subject='absent', body=['x'])
    with Mailbox(mailbox_writer.write([other])) as opened:
        yield opened[0]


class TestSequence:
    def test_a_mailbox_is_a_sequence(self, mailbox: Mailbox) -> None:
        assert isinstance(mailbox, Sequence)

    def test_reversed_yields_the_last_message_first(self, mailbox: Mailbox) -> None:
        backwards = list(reversed(mailbox))
        assert [entry.headers.subject for entry in backwards] == [
            'first',
            'second',
            'first',
        ]
        assert [entry.position for entry in backwards] == [2, 1, 0]
        assert [entry.raw_bytes for entry in backwards] == [
            entry.raw_bytes for entry in list(mailbox)[::-1]
        ]

    def test_looping_yields_entries_in_file_order_like_entries(
        self, mailbox: Mailbox
    ) -> None:
        looped = list(mailbox)
        assert [entry.position for entry in looped] == [0, 1, 2]
        assert [entry.raw_bytes for entry in looped] == [
            entry.raw_bytes for entry in mailbox.entries()
        ]
        assert all(isinstance(entry, MboxEntry) for entry in looped)

    def test_messages_with_equal_bytes_are_equal_and_hash_alike(
        self, mailbox: Mailbox
    ) -> None:
        assert mailbox[0] == mailbox[2]
        assert hash(mailbox[0]) == hash(mailbox[2])
        assert mailbox[0] != mailbox[1]

    def test_in_finds_a_message_by_its_bytes(
        self, mailbox: Mailbox, stranger: MboxMessage
    ) -> None:
        assert mailbox[1] in mailbox
        assert stranger not in mailbox
        assert 'first' not in mailbox

    def test_index_finds_the_first_match_within_the_bounds(
        self, mailbox: Mailbox
    ) -> None:
        assert mailbox.index(mailbox[2]) == 0
        assert mailbox.index(mailbox[0], 1) == len(DRAFTS) - 1
        assert mailbox.index(mailbox[0], -1) == len(DRAFTS) - 1

    def test_index_of_an_absent_message_raises_value_error(
        self, mailbox: Mailbox, stranger: MboxMessage
    ) -> None:
        with pytest.raises(ValueError, match='not in the mailbox'):
            mailbox.index(stranger)
        with pytest.raises(ValueError, match='not in the mailbox'):
            mailbox.index(mailbox[0], 1, 2)

    def test_count_counts_byte_identical_messages(
        self, mailbox: Mailbox, stranger: MboxMessage
    ) -> None:
        assert mailbox.count(mailbox[0]) == DRAFTS.count(FIRST)
        assert mailbox.count(stranger) == 0


class TestEntrySearch:
    def test_in_finds_an_entry_by_its_bytes(self, mailbox: Mailbox) -> None:
        entries = list(mailbox.entries())
        assert all(entry in mailbox for entry in entries)

    def test_an_entry_of_another_mailbox_is_found_by_its_bytes(
        self, mailbox: Mailbox, mailbox_writer: MailboxWriter
    ) -> None:
        with Mailbox(mailbox_writer.write([SECOND, FIRST])) as other:
            entries = list(other.entries())
        assert entries[0] in mailbox
        assert mailbox.index(entries[0]) == 1
        assert mailbox.index(entries[1]) == 0
        assert mailbox.count(entries[1]) == DRAFTS.count(FIRST)

    def test_index_honours_the_bounds_for_an_entry(self, mailbox: Mailbox) -> None:
        entry = next(iter(mailbox.entries()))
        assert mailbox.index(entry) == 0
        assert mailbox.index(entry, 1) == len(DRAFTS) - 1
        assert mailbox.index(entry, -1) == len(DRAFTS) - 1
        with pytest.raises(ValueError, match='not in the mailbox'):
            mailbox.index(entry, 1, 2)

    def test_count_counts_byte_identical_entries(self, mailbox: Mailbox) -> None:
        entries = list(mailbox.entries())
        assert mailbox.count(entries[0]) == DRAFTS.count(FIRST)
        assert mailbox.count(entries[1]) == DRAFTS.count(SECOND)

    def test_an_entry_with_other_bytes_is_absent(
        self, mailbox: Mailbox, mailbox_writer: MailboxWriter
    ) -> None:
        other = MessageDraft(sender='c@example.com', subject='absent', body=['x'])
        with Mailbox(mailbox_writer.write([other])) as stranger:
            entry = next(iter(stranger.entries()))
        assert entry not in mailbox
        assert mailbox.count(entry) == 0
        with pytest.raises(ValueError, match='not in the mailbox'):
            mailbox.index(entry)

    def test_anything_else_is_absent_and_a_closed_mailbox_raises(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        closed = Mailbox(mailbox_writer.write(DRAFTS))
        entry = next(iter(closed.entries()))
        assert 'first' not in closed
        assert closed.count(3) == 0
        with pytest.raises(ValueError, match='not in the mailbox'):
            closed.index('first')
        closed.close()
        with pytest.raises(ValueError, match='closed'):
            operator.contains(closed, entry)
        with pytest.raises(ValueError, match='closed'):
            closed.index(entry)
        with pytest.raises(ValueError, match='closed'):
            closed.count(entry)
        with pytest.raises(ValueError, match='closed'):
            closed.count('first')


class TestLeakWarning:
    def test_an_unclosed_mailbox_warns_when_collected(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        path = mailbox_writer.write(DRAFTS)
        with pytest.warns(ResourceWarning, match='unclosed Mailbox'):
            leak(path)

    def test_the_warning_names_the_mailbox_path(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        path = mailbox_writer.write(DRAFTS)
        with pytest.warns(
            ResourceWarning, match=f'unclosed Mailbox {re.escape(str(path))}'
        ):
            leak(path)

    def test_mailboxes_open_at_exit_warn_like_unclosed_files(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        # Two are left open; the second sits in a cycle only the exit collection finds.
        script = (
            'import sys\n'
            'from mboxturbo import Mailbox\n'
            'kept = Mailbox(sys.argv[1])\n'
            'class Holder: pass\n'
            'holder = Holder(); holder.box = Mailbox(sys.argv[1]); holder.me = holder\n'
            'with Mailbox(sys.argv[1]): pass\n'
        )
        path = str(mailbox_writer.write(DRAFTS))
        finished = run_python(script, path)
        assert finished.returncode == 0, finished.stderr
        warned = finished.stderr.count(f'ResourceWarning: unclosed Mailbox {path}:')
        assert warned == LEFT_OPEN_AT_EXIT

    def test_a_closed_mailbox_is_collected_silently(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        closed = Mailbox(mailbox_writer.write(DRAFTS))
        closed.close()
        with warnings.catch_warnings():
            warnings.simplefilter('error', ResourceWarning)
            del closed
            gc.collect()

    def test_a_context_managed_mailbox_is_collected_silently(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        with Mailbox(mailbox_writer.write(DRAFTS)) as managed:
            assert len(managed) == len(DRAFTS)
        with warnings.catch_warnings():
            warnings.simplefilter('error', ResourceWarning)
            del managed
            gc.collect()

    def test_disabling_the_warning_silences_every_later_leak(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        # A child process, so the process-wide switch does not leak into other tests.
        script = (
            'import gc, sys, warnings\n'
            'import mboxturbo\n'
            "warnings.simplefilter('error', ResourceWarning)\n"
            'mboxturbo.disable_memory_leak_warnings()\n'
            'leaked = mboxturbo.Mailbox(sys.argv[1])\n'
            'del leaked\n'
            'gc.collect()\n'
            'left_open_at_exit = mboxturbo.Mailbox(sys.argv[1])\n'
        )
        path = mailbox_writer.write(DRAFTS)
        finished = subprocess.run(  # noqa: S603
            [sys.executable, '-W', 'error::ResourceWarning', '-c', script, str(path)],
            capture_output=True,
            check=False,
            text=True,
        )
        assert finished.returncode == 0, finished.stderr
        assert 'ResourceWarning' not in finished.stderr


class TestIndexMboxFile:
    def test_the_index_lands_beside_the_mailbox_and_is_reused(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        path = mailbox_writer.write(DRAFTS)
        written = index_mbox_file(path)
        assert written == Path(f'{path}.mbxidx')
        assert written.is_file()
        with Mailbox(path) as reopened:
            assert len(reopened) == len(DRAFTS)

    def test_dest_names_the_index_file(self, mailbox_writer: MailboxWriter) -> None:
        path = mailbox_writer.write(DRAFTS)
        target = mailbox_writer.index_path()
        assert index_mbox_file(path, target) == target
        with Mailbox(path, index=target) as reopened:
            assert [entry.headers.subject for entry in reopened] == [
                'first',
                'second',
                'first',
            ]

    def test_a_missing_mailbox_raises_file_not_found(self, tmp_path: Path) -> None:
        with pytest.raises(FileNotFoundError):
            index_mbox_file(tmp_path / 'absent.mbox')

    def test_an_unwritable_target_raises(self, mailbox_writer: MailboxWriter) -> None:
        path = mailbox_writer.write(DRAFTS)
        with pytest.raises(OSError):  # noqa: PT011
            index_mbox_file(path, Path(mailbox_writer.directory, 'absent', 'out.mbxidx'))
