"""Looping over a selection yields one tuple of Python values per message: the values
pyarrow gives for the same selection, with bodies and attachments as objects."""

import os
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from operator import length_hint
from pathlib import Path
from typing import Self

import pyarrow as pa
import pytest

from mboxturbo import (
    Attachment,
    Body,
    DatetimeRange,
    EntryAttachment,
    Header,
    Mailbox,
    MailboxChangedError,
    MboxSelection,
    Message,
    MessageBody,
    Positions,
    Security,
    Selector,
    TrustedRelays,
)
from mboxturbo.tests.drafts import MailboxWriter, MessageDraft

pytestmark = pytest.mark.integration

SEPARATOR = 'From a@example.com Mon Jan  1 00:00:00 2024\n'
RICH = (
    f'{SEPARATOR}'
    'Return-Path: <a@example.com>\n'
    'Received: from relay.example.org (relay.example.org [192.0.2.7]) by mx.example.org; '
    'Mon, 01 Jan 2024 12:00:10 +1300\n'
    'Authentication-Results: mx.example.org; dmarc=pass header.from=example.com; '
    'spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; '
    'compauth=pass reason=100\n'
    'Received-SPF: pass (mx.example.org: domain of a@example.com designates 192.0.2.7 as '
    'permitted sender) receiver=mx.example.org; client-ip=192.0.2.7\n'
    'ARC-Seal: i=1; a=rsa-sha256; d=example.org; s=arc; cv=none; b=c2VhbA==\n'
    'ARC-Message-Signature: i=1; a=rsa-sha256; c=relaxed/relaxed; d=example.org; s=arc; '
    'h=from:subject; bh=aGFzaA==; b=c2ln\n'
    'ARC-Authentication-Results: i=1; mx.example.org; spf=pass '
    'smtp.mailfrom=example.com\n'
    'DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=example.com; s=sel; '
    'h=from:to:subject; bh=aGFzaA==; b=c2ln\n'
    'X-Microsoft-Antispam: BCL:0;\n'
    'X-Forefront-Antispam-Report: CIP:192.0.2.7;CTRY:US;SFV:NSPM;SCL:1;SFS:(1);\n'
    'Message-ID: <rich-1@example.com>\n'
    'Date: Mon, 01 Jan 2024 12:00:00 +1300\n'
    'From: Alice <a@example.com>\n'
    'To: Bob <b@example.com>\n'
    'Cc: Carol <c@example.com>\n'
    'Reply-To: Dan <d@example.com>\n'
    'Subject: rich café\n'
    'X-Seen: Tue, 02 Jan 2024 00:00:00 +0100\n'
    'MIME-Version: 1.0\n'
    'Content-Type: multipart/mixed; boundary="M"\n'
    '\n'
    '--M\n'
    'Content-Type: multipart/alternative; boundary="A"\n'
    '\n'
    '--A\n'
    'Content-Type: text/plain\n'
    '\n'
    'plain text\n'
    '--A\n'
    'Content-Type: text/html\n'
    '\n'
    '<p>html text</p>\n'
    '--A--\n'
    '--M\n'
    'Content-Type: application/octet-stream; name="x.bin"\n'
    'Content-Disposition: attachment; filename="x.bin"\n'
    'Content-Transfer-Encoding: base64\n'
    '\n'
    'AAEC\n'
    '--M\n'
    'Content-Type: image/png; name="logo.png"\n'
    'Content-Disposition: inline; filename="logo.png"\n'
    'Content-ID: <logo>\n'
    'Content-Transfer-Encoding: base64\n'
    '\n'
    'AwQF\n'
    '--M--\n'
    '\n'
)
PLAIN = f'{SEPARATOR}From: a@example.com\nSubject: plain\n\nbody\n\n'
DAMAGED = (
    f'{SEPARATOR}'
    'Subject\n'
    'Date: not a date\n'
    'Content-Type: multipart/mixed; boundary="Z"\n'
    '\n'
    '--Z\n'
    'Content-Type: text/plain; charset=utf-8\n'
    '\n'
    'cut off\n\n'
)
UNREADABLE_HOP = (
    f'{SEPARATOR}'
    'Received: from a.example by b.example; some day\n'
    'Date: Wed, 03 Jan 2024 00:00:00 +0000\n'
    'Subject: hop\n'
    '\n'
    'body\n'
    '\n'
)
MESSAGES = (RICH, PLAIN, DAMAGED, UNREADABLE_HOP)
CATALOGUE: tuple[Selector[object], ...] = (
    *Security.triage(),
    Message().raw(),
    Body(),
    Body().text(),
    Body().html(),
    Attachment(),
    Attachment().names(),
    Attachment().types(),
    Attachment().sizes(),
    Attachment().sha256(),
    Attachment().inline(),
    Attachment().inline().names(),
    Attachment().inline().types(),
    Attachment().inline().sizes(),
    Attachment().inline().sha256(),
)
CATALOGUE_SIZE = 40
HEADER_READS: tuple[Selector[object], ...] = (
    Header('X-Seen'),
    Header('X-Seen').all(),
    Header('X-Seen').addresses(),
    Header('X-Seen').date(),
    Header('X-Seen').utc_offset(),
    Header('X-Seen').message_id(),
)
RELAYS = TrustedRelays(authserv_ids=['mx.example.org'])
VERDICTS = (
    Security().dmarc(),
    Security().spf(),
    Security().dkim(),
    Security().compauth(),
)
MANY = 500
READERS = 2
# Extraction keeps two batches ready for each thread, beside the one being read.
WHOLE_PART_ROWS = 16
BATCHES_AHEAD = 2 * (os.cpu_count() or 1)


def as_arrow(value: object) -> object:
    """``value`` with each body and attachment as the fields of its Arrow struct."""
    if isinstance(value, MessageBody):
        return {
            'plain_text': value.plain_text,
            'html': value.html,
            'is_parsed': value.is_parsed,
        }
    if isinstance(value, EntryAttachment):
        return {
            'filename': value.filename,
            'content_type': value.content_type,
            'content_id': value.content_id,
            'is_inline': value.is_inline,
            'data': value.data,
        }
    if isinstance(value, list):
        return [as_arrow(item) for item in value]
    return value


def arrow_rows(selection: MboxSelection) -> list[tuple[object, ...]]:
    columns = [column.to_pylist() for column in pa.table(selection).columns]
    return list(zip(*columns, strict=True))


def python_rows(selection: MboxSelection) -> list[tuple[object, ...]]:
    return [tuple(map(as_arrow, row)) for row in selection]


def touch_in_place(path: Path) -> None:
    """Rewrite the last byte, so the length stays and no mapped page disappears."""
    with path.open('rb+') as file:
        file.seek(-1, os.SEEK_END)
        file.write(b' ')
    later = path.stat().st_mtime + 10
    os.utime(path, (later, later))


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Iterator[Mailbox]:
    with Mailbox(mailbox_writer.write_raw(''.join(MESSAGES).encode())) as opened:
        yield opened


@pytest.fixture
def many(mailbox_writer: MailboxWriter) -> Iterator[Mailbox]:
    drafts = [
        MessageDraft(sender='a@example.com', subject=str(number), body=['b'])
        for number in range(MANY)
    ]
    with Mailbox(mailbox_writer.write(drafts)) as opened:
        yield opened


class TestShape:
    def test_each_message_is_one_tuple_with_one_value_per_selector(
        self, mailbox: Mailbox
    ) -> None:
        rows = list(mailbox.select(Message().position(), Header('Subject')))
        assert rows == [(0, 'rich café'), (1, 'plain'), (2, None), (3, 'hop')]

    def test_a_single_selector_still_gives_tuples(self, mailbox: Mailbox) -> None:
        assert list(mailbox.select(Message().position())) == [(0,), (1,), (2,), (3,)]

    def test_a_selection_can_be_looped_over_twice(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Header('Subject'))
        assert list(selection) == list(selection)
        assert len(list(selection)) == len(MESSAGES)

    def test_the_same_selector_twice_fills_both_places(self, mailbox: Mailbox) -> None:
        for first, second in mailbox.select(Header('Subject'), Header('Subject')):
            assert first == second

    def test_an_empty_selection_has_no_rows(self, mailbox: Mailbox) -> None:
        assert list(mailbox.select(Body()).filter_messages(Positions([]))) == []

    def test_an_empty_mailbox_has_no_rows(self, mailbox_writer: MailboxWriter) -> None:
        with Mailbox(mailbox_writer.write_raw(b'')) as empty:
            assert list(empty.select(Header('Subject'))) == []

    def test_a_loop_left_early_does_not_shorten_the_next_one(self, many: Mailbox) -> None:
        selection = many.select(Message().position())
        for (position,) in selection:
            if position == 1:
                break
        assert [position for (position,) in selection] == list(range(MANY))

    def test_the_length_hint_counts_the_rows_not_yet_read(self, many: Mailbox) -> None:
        rows = iter(many.select(Message().position()))
        assert length_hint(rows) == MANY
        next(rows)
        assert length_hint(rows) == MANY - 1
        assert len(list(rows)) == MANY - 1
        assert length_hint(rows) == 0
        assert next(rows, None) is None


class TestValues:
    def test_the_catalogue_holds_the_forty_selectors(self) -> None:
        assert len(set(CATALOGUE)) == CATALOGUE_SIZE

    @pytest.mark.parametrize('selector', [*CATALOGUE, *HEADER_READS], ids=str)
    def test_a_value_equals_the_one_pyarrow_gives(
        self, mailbox: Mailbox, selector: Selector[object]
    ) -> None:
        selection = mailbox.select(selector).trusted_relays(RELAYS)
        rows = python_rows(selection)
        assert rows == arrow_rows(selection)
        assert rows[0][0] not in (None, [], ''), 'the rich message fills the column'

    def test_all_selectors_together_equal_pyarrow(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(*CATALOGUE, *HEADER_READS).trusted_relays(RELAYS)
        assert python_rows(selection) == arrow_rows(selection)

    def test_an_unreadable_hop_date_is_none_inside_its_struct(
        self, mailbox: Mailbox
    ) -> None:
        selection = mailbox.select(Security().received_hops())
        assert python_rows(selection) == arrow_rows(selection)
        hops = [row[0] for row in selection][-1]
        assert isinstance(hops, dict)
        assert [hop['date'] for hop in hops['hops']] == [None]

    def test_a_date_is_an_aware_datetime_in_utc(self, mailbox: Mailbox) -> None:
        (moment,) = next(iter(mailbox.select(Header('Date').date())))
        assert isinstance(moment, datetime)
        assert moment == datetime(2023, 12, 31, 23, tzinfo=UTC)
        assert moment.tzinfo is UTC

    @pytest.mark.parametrize(
        ('written', 'read'),
        [
            (
                'Fri, 31 Dec 9999 23:59:59 +0000',
                datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC),
            ),
            ('Mon, 01 Jan 0001 00:00:00 +0000', datetime(1, 1, 1, tzinfo=UTC)),
            ('Fri, 31 Dec 9999 23:59:59 -0100', None),
            ('Sat, 01 Jan 0000 00:00:00 +0000', None),
        ],
    )
    def test_a_date_python_cannot_hold_reads_as_none(
        self, mailbox_writer: MailboxWriter, written: str, read: datetime | None
    ) -> None:
        raw = f'{SEPARATOR}Date: {written}\n\nbody\n'.encode()
        with Mailbox(mailbox_writer.write_raw(raw)) as opened:
            selection = opened.select(Header('Date').date())
            stored = pa.table(selection).column(0).cast(pa.int64()).to_pylist()
            assert stored != [None], 'the column holds the instant'
            assert list(selection) == [(read,)]


class TestObjects:
    def test_bodies_and_attachments_are_readable_after_the_mailbox_is_closed(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        with Mailbox(mailbox_writer.write_raw(RICH.encode())) as opened:
            rows = list(
                opened.select(Body(), Attachment(), Attachment().inline()).batch_size(1)
            )
        ((body, attachments, inline),) = rows
        assert isinstance(body, MessageBody)
        assert [text.strip() for text in body.plain_text] == ['plain text']
        assert isinstance(attachments, list)
        assert isinstance(inline, list)
        assert [part.data for part in attachments] == [b'\x00\x01\x02']
        assert [part.filename for part in attachments] == ['x.bin']
        assert [part.content_id for part in inline] == ['logo']
        assert [part.is_inline for part in (*attachments, *inline)] == [False, True]

    def test_a_held_attachment_returns_the_same_bytes_object(
        self, mailbox: Mailbox
    ) -> None:
        (attachments,) = next(iter(mailbox.select(Attachment())))
        assert isinstance(attachments, list)
        assert attachments[0].data is attachments[0].data

    def test_changing_a_body_list_does_not_change_the_body(
        self, mailbox: Mailbox
    ) -> None:
        (body,) = next(iter(mailbox.select(Body())))
        assert isinstance(body, MessageBody)
        body.plain_text.clear()
        body.html.clear()
        assert len(body.plain_text) == len(body.html) == 1
        assert repr(body) == 'MessageBody(plain_text=1, html=1, parsed=True)'

    def test_a_row_body_equals_the_body_of_the_entry(self, mailbox: Mailbox) -> None:
        bodies = [as_arrow(entry.body) for entry in mailbox.entries()]
        assert [row[0] for row in python_rows(mailbox.select(Body()))] == bodies


class TestOptions:
    def test_positions_and_a_date_range_choose_the_rows(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Message().position())
        kept = selection.filter_messages(Positions([3, 1]))
        assert list(kept) == [(1,), (3,)]
        since = DatetimeRange(since=datetime(2024, 1, 2, tzinfo=UTC))
        assert list(selection.filter_messages(since)) == [(3,)]

    def test_trusted_relays_decide_the_verdicts(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(*VERDICTS)
        assert next(iter(selection)) == (None,) * len(VERDICTS)
        assert next(iter(selection.trusted_relays(RELAYS))) == ('pass',) * len(VERDICTS)

    @pytest.mark.parametrize('rows', [1, 3, 8192])
    def test_a_batch_size_changes_no_row(self, many: Mailbox, rows: int) -> None:
        selection = many.select(Message().position(), Header('Subject')).batch_size(rows)
        assert list(selection) == [(number, str(number)) for number in range(MANY)]


class TestThreads:
    @pytest.mark.parametrize('batch_size', [1, 7, 8192])
    def test_threads_sharing_an_iterator_read_each_row_once(
        self, many: Mailbox, batch_size: int
    ) -> None:
        rows = iter(many.select(Message().position(), Body()).batch_size(batch_size))
        start = threading.Barrier(READERS)
        seen: list[list[int]] = [[] for _ in range(READERS)]

        def read(mine: list[int]) -> None:
            start.wait()
            mine.extend(position for position, _ in rows if isinstance(position, int))

        readers = [threading.Thread(target=read, args=(mine,)) for mine in seen]
        for reader in readers:
            reader.start()
        for reader in readers:
            reader.join()
        assert sorted(number for mine in seen for number in mine) == list(range(MANY))


class TestChangedFile:
    def test_a_file_changed_while_looping_raises_and_ends_the_loop(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        drafts = [MessageDraft(sender='a@example.com', subject='s', body=['b'])]
        path = mailbox_writer.write(drafts * (BATCHES_AHEAD + 2))
        with Mailbox(path) as opened:
            rows = iter(opened.select(Message().position()).batch_size(1))
            assert next(rows) == (0,)
            touch_in_place(path)
            with pytest.raises(MailboxChangedError) as raised:
                list(rows)
            assert str(raised.value.filename) == str(path), 'filename names the mailbox'
            assert next(rows, None) is None
            assert length_hint(rows) == 0

    @pytest.mark.parametrize(
        ('selector', 'batch_size', 'bound'),
        [
            pytest.param(Message().raw(), 8192, 16, id='raw'),
            pytest.param(Attachment(), 8192, 16, id='attachments'),
            pytest.param(Attachment().inline(), 8192, 16, id='inline'),
            pytest.param(Body(), 8192, 128, id='body'),
            pytest.param(Attachment().sha256(), 8192, 128, id='sha256'),
            pytest.param(Header('Subject'), 8192, 1024, id='header'),
            pytest.param(Message().raw(), 5, 5, id='smaller-batch-size'),
        ],
    )
    def test_a_loop_reads_no_further_ahead_than_its_bound(
        self,
        mailbox_writer: MailboxWriter,
        *,
        selector: Selector[object],
        batch_size: int,
        bound: int,
    ) -> None:
        # Only batches extracted before the change are read, so they count what was held.
        most = bound * (BATCHES_AHEAD + 1)
        drafts = [MessageDraft(sender='a@example.com', subject='s', body=['b'])]
        path = mailbox_writer.write(drafts * (2 * most))
        with Mailbox(path) as opened:
            rows = iter(opened.select(selector).batch_size(batch_size))
            read = [next(rows)]
            touch_in_place(path)
            with pytest.raises(MailboxChangedError):
                read.extend(rows)
        assert bound <= len(read) <= most
        assert len(read) % bound == 0, 'the loop ends at the edge of a batch'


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


class TestBatches:
    @pytest.mark.parametrize('size', [1, 7, 16, 17, 499, MANY, MANY + 1])
    def test_lists_of_the_size_join_to_the_rows_of_the_loop(
        self, many: Mailbox, size: int
    ) -> None:
        selection = many.select(Message().position(), Header('Subject'))
        lists = list(selection.batches(size))
        assert [len(rows) for rows in lists[:-1]] == [size] * (len(lists) - 1)
        assert 0 < len(lists[-1]) <= size
        assert [row for rows in lists for row in rows] == list(selection)

    def test_an_empty_selection_gives_no_list(self, mailbox: Mailbox) -> None:
        empty = mailbox.select(Body()).filter_messages(Positions([]))
        assert list(empty.batches(3)) == []

    @pytest.mark.parametrize(
        ('size', 'error'),
        [(0, ValueError), (-1, OverflowError)],
        ids=['zero', 'negative'],
    )
    def test_a_size_that_is_not_positive_raises_when_called(
        self, mailbox: Mailbox, size: int, error: type[Exception]
    ) -> None:
        with pytest.raises(error):
            mailbox.select(Body()).batches(size)

    @pytest.mark.parametrize('size', [2**62, 2**64 - 1])
    def test_a_size_far_beyond_the_mailbox_gives_one_list_of_every_row(
        self, many: Mailbox, size: int
    ) -> None:
        selection = many.select(Message().position())
        assert list(selection.batches(size)) == [list(selection)]

    @pytest.mark.parametrize('batch_size', [1, 7, 8192])
    def test_threads_sharing_an_iterator_get_every_row_once_in_consecutive_runs(
        self, many: Mailbox, batch_size: int
    ) -> None:
        lists = many.select(Message().position()).batch_size(batch_size).batches(11)
        start = threading.Barrier(READERS)
        seen: list[list[list[int]]] = [[] for _ in range(READERS)]

        def read(mine: list[list[int]]) -> None:
            start.wait()
            mine.extend(
                [row[0] for row in rows if isinstance(row[0], int)] for rows in lists
            )

        readers = [threading.Thread(target=read, args=(mine,)) for mine in seen]
        for reader in readers:
            reader.start()
        for reader in readers:
            reader.join()
        claimed = [rows for mine in seen for rows in mine]
        assert sorted(number for rows in claimed for number in rows) == list(range(MANY))
        for rows in claimed:
            run = list(range(rows[0], rows[0] + len(rows)))
            assert rows == run, 'rows are consecutive'

    def test_other_threads_run_while_a_batch_is_extracted(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        drafts = [
            MessageDraft(sender='a@example.com', subject='s', body=['x' * 4_000_000])
        ]
        with Mailbox(mailbox_writer.write(drafts * WHOLE_PART_ROWS)) as opened:
            lists = opened.select(Message().raw()).batches(WHOLE_PART_ROWS)
            with Ticker() as ticker:
                before = ticker.ticks
                claimed = len(next(lists))
                after = ticker.ticks
        assert claimed == WHOLE_PART_ROWS
        assert after > before

    def test_a_file_changed_while_reading_raises_and_ends_the_iterator(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        drafts = [MessageDraft(sender='a@example.com', subject='s', body=['b'])]
        path = mailbox_writer.write(drafts * (BATCHES_AHEAD + 2))
        with Mailbox(path) as opened:
            lists = opened.select(Message().position()).batch_size(1).batches(1)
            assert next(lists) == [(0,)]
            touch_in_place(path)
            with pytest.raises(MailboxChangedError) as raised:
                list(lists)
            assert str(raised.value.filename) == str(path), 'filename names the mailbox'
            assert next(lists, None) is None

    def test_filters_and_trusted_relays_hold(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Message().position(), *VERDICTS).trusted_relays(RELAYS)
        kept = selection.filter_messages(Positions([3, 1]))
        assert list(kept.batches(1)) == [[row] for row in kept]
        assert [row for rows in kept.batches(5) for row in rows] == list(kept)
        (first, *_), *_ = selection.batches(5)
        assert first[1:] == ('pass',) * len(VERDICTS)
