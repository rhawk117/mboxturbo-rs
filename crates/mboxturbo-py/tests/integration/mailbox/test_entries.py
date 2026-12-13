"""Batches and eager attachment loading of MboxEntries."""

import base64
import operator
from collections import Counter
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from itertools import chain

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mboxturbo import (
    DatetimeRange,
    Mailbox,
    MboxEntries,
    MboxEntry,
    Message,
    Positions,
)
from mboxturbo.tests.drafts import (
    MailboxWriter,
    MessageDraft,
    mailbox_drafts,
)
from mboxturbo.tests.threads import Ticker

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


def stay_lazy(entries: MboxEntries) -> MboxEntries:
    return entries


def read_by_loop(entries: MboxEntries) -> list[MboxEntry]:
    return list(entries)


def read_by_batches(entries: MboxEntries) -> list[MboxEntry]:
    return list(chain.from_iterable(entries.batches(2)))


def positions(entries: Sequence[MboxEntry]) -> list[int]:
    return [entry.position for entry in entries]


def parts_of(entry: MboxEntry) -> list[bytes]:
    return [part.data for part in entry.attachments + entry.inline_parts]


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
        assert [entry.raw_bytes for entry in joined] == [
            draft.render() for draft in drafts
        ]
        assert joined == list(mailbox.entries())

    def test_batches_arrive_already_parsed(self, mailbox_writer: MailboxWriter) -> None:
        drafts = [
            MessageDraft(sender='a@example.com', subject='one', body=['x']),
            MessageDraft(sender='b@example.com', subject='two', body=['y']),
        ]
        entries = Mailbox(mailbox_writer.write(drafts)).entries()
        subjects = [entry.headers.subject for entry in next(entries.batches(10))]
        assert subjects == ['one', 'two']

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

    def test_a_negative_batch_size_is_an_overflow(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entries = Mailbox(mailbox_writer.write([])).entries()
        with pytest.raises(OverflowError):
            entries.batches(-1)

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
        lazy_part = next(iter(entries)).attachments[0]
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
            first = entry.attachments + entry.inline_parts
            second = entry.attachments + entry.inline_parts
            assert [part.data for part in first] == [part.data for part in second]
            assert all(
                one.data is two.data for one, two in zip(first, second, strict=True)
            )
            assert all(part.data is part.data for part in first)

    def test_a_part_stays_readable_after_its_entry_is_dropped(
        self, entries: MboxEntries
    ) -> None:
        part = next(iter(entries.eager_load_attachments())).attachments[0]
        assert part.data == b'attached 0'


def lazy_by_loop(entries: MboxEntries) -> list[MboxEntry]:
    return read_by_loop(entries)


def eager_by_loop(entries: MboxEntries) -> list[MboxEntry]:
    return read_by_loop(entries.eager_load_attachments())


def eager_by_batches(entries: MboxEntries) -> list[MboxEntry]:
    return read_by_batches(entries.eager_load_attachments())


READERS = [lazy_by_loop, read_by_batches, eager_by_loop, eager_by_batches]
READER_IDS = ['loop', 'batches', 'eager-loop', 'eager-batches']
JAN_2 = datetime(2024, 1, 2, tzinfo=UTC)


def positions_of(selection_entries: MboxEntries) -> list[int]:
    return positions(list(selection_entries))


SELECTED_MESSAGES = 12
KEPT = 3


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Mailbox:
    contents = b''.join(
        with_attachments(f'n{number}', b'inline %d' % number, b'attached %d' % number)
        for number in range(SELECTED_MESSAGES)
    )
    return Mailbox(mailbox_writer.write_raw(contents))


class TestSelectionEntries:
    @given(
        drafts=mailbox_drafts,
        wanted=st.sets(st.integers(0, 11)),
    )
    def test_a_filtered_selection_gives_exactly_the_kept_entries(
        self,
        mailbox_writer: MailboxWriter,
        drafts: Sequence[MessageDraft],
        wanted: set[int],
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write(drafts))
        kept = {position for position in wanted if position < len(drafts)}
        entries = (
            mailbox
            .select(Message().position())
            .filter_messages(Positions(sorted(kept)))
            .entries()
        )
        expected = [entry for entry in mailbox.entries() if entry.position in kept]
        assert list(entries) == expected
        assert list(chain.from_iterable(entries.batches(2))) == expected
        assert positions(list(entries)) == sorted(kept)
        assert positions(list(chain.from_iterable(entries.batches(2)))) == sorted(kept)

    @pytest.mark.parametrize('read', READERS, ids=READER_IDS)
    @pytest.mark.parametrize(
        'kept',
        [[1, 3, 7], [4, 5, 6, 7, 8], [0, 1, 4, 5, 6, 10, 11], [3], [0, 11]],
        ids=['gaps', 'one-run', 'runs-and-gaps', 'single', 'both-ends'],
    )
    def test_kept_positions_with_gaps_and_runs_read_every_way(
        self,
        mailbox: Mailbox,
        read: Callable[[MboxEntries], list[MboxEntry]],
        kept: list[int],
    ) -> None:
        entries = (
            mailbox
            .select(Message().position())
            .filter_messages(Positions(kept))
            .entries()
        )
        expected = [entry for entry in mailbox.entries() if entry.position in kept]
        got = read(entries)
        assert got == expected
        assert [parts_of(entry) for entry in got] == [
            parts_of(entry) for entry in expected
        ]


class TestSelectionEntriesShape:
    def test_an_unfiltered_selection_gives_the_mailbox_entries(
        self, mailbox: Mailbox
    ) -> None:
        entries = mailbox.select(Message().position()).entries()
        assert list(entries) == list(mailbox.entries())

    def test_an_empty_selection_gives_no_entries(self, mailbox: Mailbox) -> None:
        entries = (
            mailbox.select(Message().position()).filter_messages(Positions([])).entries()
        )
        assert list(entries) == []
        assert list(entries.batches(3)) == []

    def test_an_entry_is_whole_whichever_selectors_were_named(
        self, mailbox: Mailbox
    ) -> None:
        entry = next(iter(mailbox.select(Message().position()).entries()))
        whole = next(iter(mailbox.entries()))
        assert entry == whole
        assert parts_of(entry) == [b'attached 0', b'inline 0']
        assert entry.headers.get('Subject') == 'n0'

    def test_repr_and_length_hint_count_the_kept_messages(self, mailbox: Mailbox) -> None:
        entries = (
            mailbox
            .select(Message().position())
            .filter_messages(Positions([2, 3, 9]))
            .entries()
        )
        assert repr(entries) == 'MboxEntries(messages=3)'
        iterator = iter(entries)
        assert operator.length_hint(iterator) == KEPT
        next(iterator)
        assert operator.length_hint(iterator) == KEPT - 1

    def test_batch_lengths_count_the_kept_messages(self, mailbox: Mailbox) -> None:
        entries = (
            mailbox
            .select(Message().position())
            .filter_messages(Positions([0, 1, 5, 6, 7, 11]))
            .entries()
        )
        assert [len(batch) for batch in entries.batches(4)] == [4, 2]

    def test_threads_sharing_one_iterator_get_every_kept_message_once(
        self, mailbox: Mailbox
    ) -> None:
        kept = [0, 2, 3, 4, 8, 9, 11]
        iterator = iter(
            mailbox
            .select(Message().position())
            .filter_messages(Positions(kept))
            .entries()
        )
        with ThreadPoolExecutor(max_workers=4) as pool:
            drained = [pool.submit(list, iterator) for _ in range(4)]
        claimed = Counter(entry.position for done in drained for entry in done.result())
        assert claimed == Counter(kept)

    def test_entries_work_after_the_mailbox_is_closed(self, mailbox: Mailbox) -> None:
        entries = (
            mailbox
            .select(Message().position())
            .filter_messages(Positions([4, 5, 9]))
            .entries()
        )
        mailbox.close()
        assert positions_of(entries) == [4, 5, 9]
        assert positions(list(chain.from_iterable(entries.batches(2)))) == [4, 5, 9]

    def test_a_date_filter_keeps_only_the_dated_messages_in_range(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        contents = b''.join(
            b'From a@example.com Mon Jan  1 00:00:00 2024\n'
            b'Date: %s\nSubject: s%d\n\nx\n\n' % (date, number)
            for number, date in enumerate([
                b'Mon, 01 Jan 2024 00:00:00 +0000',
                b'Tue, 02 Jan 2024 00:00:00 +0000',
                b'Wed, 03 Jan 2024 00:00:00 +0000',
            ])
        )
        mailbox = Mailbox(mailbox_writer.write_raw(contents))
        entries = (
            mailbox
            .select(Message().position())
            .filter_messages(DatetimeRange(since=JAN_2))
            .entries()
        )
        assert positions_of(entries) == [1, 2]


WORKER_POOL_MESSAGES = 600


class TestWorkerPoolReads:
    @pytest.fixture
    def pooled(self, mailbox_writer: MailboxWriter) -> Mailbox:
        contents = b''.join(
            with_attachments(f'n{number}', b'i', b'a')
            for number in range(WORKER_POOL_MESSAGES)
        )
        return Mailbox(mailbox_writer.write_raw(contents))

    # Reading switches to the worker pool at 256 messages, so test both sides of it.
    @pytest.mark.parametrize('size', [255, 256, 257, WORKER_POOL_MESSAGES])
    def test_batches_and_slices_match_a_plain_loop(
        self, pooled: Mailbox, size: int
    ) -> None:
        expected = list(pooled.entries())
        assert positions(expected) == list(range(WORKER_POOL_MESSAGES))
        lazy = list(chain.from_iterable(pooled.entries().batches(size)))
        eager = list(
            chain.from_iterable(pooled.entries().eager_load_attachments().batches(size))
        )
        sliced = list(
            chain.from_iterable(
                pooled[start : start + size]
                for start in range(0, WORKER_POOL_MESSAGES, size)
            )
        )
        assert lazy == expected
        assert positions(lazy) == positions(expected)
        assert eager == expected
        assert positions(eager) == positions(expected)
        assert sliced == expected
        assert positions(sliced) == positions(expected)

    def test_a_reversed_slice_of_the_whole_mailbox_keeps_every_message(
        self, pooled: Mailbox
    ) -> None:
        expected = list(pooled.entries())[::-1]
        assert pooled[::-1] == expected
        assert positions(pooled[::-1]) == positions(expected)
