"""Batches and eager attachment loading of MboxEntries."""

import base64
import threading
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from itertools import chain
from typing import Self

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mboxturbo import Mailbox, MboxEntries, MboxEntry
from mboxturbo.tests.drafts import (
    MailboxWriter,
    MessageDraft,
    mailbox_drafts,
)

pytestmark = pytest.mark.integration

SEPARATOR = b'From jane@example.com Mon Jan  1 00:00:00 2024\n'
MIXED_HEAD = (
    b'Content-Type: multipart/mixed; boundary=zz\n\n'
    b'--zz\nContent-Type: text/plain\n\nhi\n'
)
BIG_BATCH = 60


def with_attachments(subject: str, inline: bytes, attached: bytes) -> bytes:
    return (
        SEPARATOR
        + b'Subject: '
        + subject.encode()
        + b'\n'
        + MIXED_HEAD
        + b'--zz\nContent-Type: image/png\nContent-Disposition: inline; filename=i.png\n'
        + b'Content-Transfer-Encoding: base64\n\n'
        + base64.encodebytes(inline)
        + b'--zz\nContent-Type: application/octet-stream\n'
        + b'Content-Disposition: attachment; filename=a.bin\n'
        + b'Content-Transfer-Encoding: base64\n\n'
        + base64.encodebytes(attached)
        + b'--zz--\n\n'
    )


class Ticker:
    """Counts on another thread, so a count that grows shows that thread got to run."""

    def __init__(self) -> None:
        self.ticks = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.count)

    def count(self) -> None:
        while not self.stop.is_set():
            self.ticks += 1

    def __enter__(self) -> Self:
        self.thread.start()
        while self.ticks == 0:
            pass
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop.set()
        self.thread.join()


def stay_lazy(entries: MboxEntries) -> MboxEntries:
    return entries


def read_by_loop(entries: MboxEntries) -> list[MboxEntry]:
    return list(entries)


def read_by_batches(entries: MboxEntries) -> list[MboxEntry]:
    return list(chain.from_iterable(entries.batches(2)))


def positions(entries: Sequence[MboxEntry]) -> list[int]:
    return [entry.position for entry in entries]


def parts_of(entry: MboxEntry) -> list[bytes]:
    return [part.data for part in entry.body.attachments + entry.body.inline_parts]


class TestBatches:
    @given(drafts=mailbox_drafts, size=st.integers(1, 15))
    def test_batches_join_to_the_mailbox_in_order_and_only_the_last_is_short(
        self,
        mailbox_writer: MailboxWriter,
        drafts: Sequence[MessageDraft],
        size: int,
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write(drafts))
        batches = list(mailbox.entries().batches(size))
        assert [len(batch) for batch in batches[:-1]] == [size] * (len(batches) - 1)
        assert all(0 < len(batch) <= size for batch in batches)
        joined = list(chain.from_iterable(batches))
        assert positions(joined) == list(range(len(drafts)))
        assert joined == list(mailbox.entries())

    @given(drafts=mailbox_drafts, size=st.integers(1, 15))
    def test_eager_batches_join_to_the_same_entries(
        self,
        mailbox_writer: MailboxWriter,
        drafts: Sequence[MessageDraft],
        size: int,
    ) -> None:
        entries = Mailbox(mailbox_writer.write(drafts)).entries()
        eager = entries.eager_load_attachments()
        assert list(chain.from_iterable(eager.batches(size))) == list(entries)

    def test_a_batch_size_of_zero_is_rejected(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entries = Mailbox(mailbox_writer.write([])).entries()
        with pytest.raises(ValueError, match='batch size must be positive'):
            entries.batches(0)

    def test_a_size_larger_than_the_mailbox_gives_one_batch(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        drafts = [MessageDraft(sender='a@example.com', subject='s', body=['x'])] * 3
        entries = Mailbox(mailbox_writer.write(drafts)).entries()
        assert [len(batch) for batch in entries.batches(2**62)] == [3]

    def test_batches_still_work_after_the_mailbox_is_closed(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        drafts = [
            MessageDraft(sender='a@example.com', subject=f's{number}', body=['x'])
            for number in range(5)
        ]
        mailbox = Mailbox(mailbox_writer.write(drafts))
        batches = mailbox.entries().batches(2)
        first = next(batches)
        mailbox.close()
        rest = list(chain.from_iterable(batches))
        assert positions(first + rest) == [0, 1, 2, 3, 4]


class TestSharedBatches:
    WORKERS = 4
    MESSAGES = 1_000

    @pytest.fixture
    def entries(self, mailbox_writer: MailboxWriter) -> MboxEntries:
        contents = b''.join(
            with_attachments(f'n{number}', b'i' * 40, b'a' * 40)
            for number in range(self.MESSAGES)
        )
        return Mailbox(mailbox_writer.write_raw(contents)).entries()

    @pytest.mark.parametrize(
        'prepare', [stay_lazy, MboxEntries.eager_load_attachments], ids=['lazy', 'eager']
    )
    def test_threads_sharing_one_iterator_each_claim_distinct_batches(
        self, entries: MboxEntries, prepare: Callable[[MboxEntries], MboxEntries]
    ) -> None:
        batches = prepare(entries).batches(37)
        with ThreadPoolExecutor(max_workers=self.WORKERS) as pool:
            drained = [pool.submit(list, batches) for _ in range(self.WORKERS)]
        claimed = Counter(
            entry.position
            for entry in chain.from_iterable(
                chain.from_iterable(f.result() for f in drained)
            )
        )
        assert claimed == Counter(range(self.MESSAGES))

    def test_other_threads_run_while_a_batch_decodes(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        big = bytes(range(256)) * 4_000
        contents = b''.join(with_attachments(f'n{n}', big, big) for n in range(BIG_BATCH))
        entries = Mailbox(mailbox_writer.write_raw(contents)).entries()
        batches = entries.eager_load_attachments().batches(BIG_BATCH)
        with Ticker() as ticker:
            before = ticker.ticks
            claimed = len(next(batches))
            after = ticker.ticks
        assert claimed == BIG_BATCH
        assert after > before


class TestEagerLoading:
    @pytest.fixture
    def entries(self, mailbox_writer: MailboxWriter) -> MboxEntries:
        contents = b''.join(
            with_attachments(f'n{number}', b'inline %d' % number, b'attached %d' % number)
            for number in range(5)
        )
        return Mailbox(mailbox_writer.write_raw(contents)).entries()

    def test_it_returns_a_new_object_and_leaves_the_original_lazy(
        self, entries: MboxEntries
    ) -> None:
        eager = entries.eager_load_attachments()
        assert eager is not entries
        assert type(eager) is type(entries)
        lazy_part = next(iter(entries)).body.attachments[0]
        assert lazy_part.data is not lazy_part.data
        assert lazy_part.data == b'attached 0'

    def test_it_keeps_the_entries_and_their_parts_equal_to_the_lazy_ones(
        self, entries: MboxEntries
    ) -> None:
        eager = entries.eager_load_attachments()
        assert list(eager) == list(entries)
        assert [parts_of(entry) for entry in eager] == [
            parts_of(entry) for entry in entries
        ]

    def test_it_works_again_on_an_eager_object(self, entries: MboxEntries) -> None:
        again = entries.eager_load_attachments().eager_load_attachments()
        assert [parts_of(entry) for entry in again] == [
            parts_of(entry) for entry in entries
        ]

    @pytest.mark.parametrize(
        'read', [read_by_loop, read_by_batches], ids=['loop', 'batches']
    )
    def test_repeated_reads_return_the_same_bytes_object(
        self, entries: MboxEntries, read: Callable[[MboxEntries], list[MboxEntry]]
    ) -> None:
        for entry in read(entries.eager_load_attachments()):
            first = entry.body.attachments + entry.body.inline_parts
            second = entry.body.attachments + entry.body.inline_parts
            assert [part.data for part in first] == [part.data for part in second]
            assert all(
                one.data is two.data for one, two in zip(first, second, strict=True)
            )
            assert all(part.data is part.data for part in first)

    def test_a_part_stays_readable_after_its_entry_is_dropped(
        self, entries: MboxEntries
    ) -> None:
        part = next(iter(entries.eager_load_attachments())).body.attachments[0]
        assert part.data == b'attached 0'
