"""MboxSelection.filter_messages narrows rows by position and index date;
the trusted relays decide the verdict columns whichever order they are set in."""

from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta, timezone
from typing import assert_type, get_origin

import pyarrow as pa
import pytest

from mboxturbo import (
    Attachment,
    Body,
    DatetimeRange,
    EntryAttachment,
    Header,
    Mailbox,
    MailboxExporterOptions,
    MboxSelection,
    MboxTurboError,
    Message,
    MessageBody,
    ParquetExporter,
    Positions,
    Security,
    TrustedRelays,
)
from mboxturbo.tests.drafts import MailboxWriter

pl = pytest.importorskip('polars')
pytestmark = pytest.mark.integration

AUTHSERV_ID = 'mx.example.org'
FORGED = 'Authentication-Results: evil.example; dmarc=pass header.from=example.org\n'
GENUINE = f'Authentication-Results: {AUTHSERV_ID}; dmarc=fail header.from=example.org\n'
PASSING = f'Authentication-Results: {AUTHSERV_ID}; dmarc=pass header.from=example.org\n'
JAN_1 = datetime(2024, 1, 1, tzinfo=UTC)
JAN_2 = datetime(2024, 1, 2, tzinfo=UTC)
JAN_3 = datetime(2024, 1, 3, tzinfo=UTC)
UNDATED = [3, 5]
BATCH_SIZE = 2
EIGHT = 8
DEFAULT_NAMES = [
    'position', 'offset', 'size', 'from', 'to', 'cc', 'reply_to', 'subject', 'date',
    'date_offset_minutes', 'message_id', 'received', 'authentication_results',
    'received_spf', 'dkim_signature', 'return_path',
]  # fmt: skip
UNKNOWN_OPTION: dict[str, object] = {'trust': None}


def message(*lines: str) -> str:
    return '\n'.join([
        'From a@example.com Mon Jan  1 00:00:00 2024',
        *lines,
        '',
        'body',
        '',
        '',
    ])


# Positions 0..5; position 2 is dated 2024-01-03 00:00:00 UTC, position 4 in +0100.
MAILBOX = ''.join([
    message('Date: Mon, 01 Jan 2024 00:00:00 +0000', 'Subject: zero', FORGED + GENUINE),
    message('Date: Tue, 02 Jan 2024 00:00:00 +0000', 'Subject: one', PASSING),
    message('Date: Wed, 03 Jan 2024 00:00:00 +0000', 'Subject: two', FORGED),
    message('Subject: three'),
    message('Date: Thu, 04 Jan 2024 00:00:00 +0100', 'Subject: four'),
    message('Subject: five'),
])


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Iterator[Mailbox]:
    with Mailbox(mailbox_writer.write_raw(MAILBOX.encode())) as opened:
        yield opened


def dated(
    mailbox: Mailbox, *, since: datetime | None = None, until: datetime | None = None
) -> MboxSelection:
    return mailbox.select(Message().position()).filter_messages(
        DatetimeRange(since, until)
    )


def kept(selection: object) -> list[int]:
    return pa.table(selection).column('position').to_pylist()


class TestPositions:
    def test_no_filter_keeps_every_row(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Message().position())
        assert kept(selection) == [0, 1, 2, 3, 4, 5]
        assert selection.excluded_undated == 0

    def test_positions_are_sorted_and_deduplicated(self, mailbox: Mailbox) -> None:
        assert kept(
            mailbox.select(Message().position()).filter_messages(Positions([4, 1, 4, 0]))
        ) == [0, 1, 4]

    def test_positions_past_the_end_raise_when_filtering(self, mailbox: Mailbox) -> None:
        with pytest.raises(MboxTurboError, match='position 6 is out of range'):
            mailbox.select().filter_messages(Positions([0, 6]))

    def test_a_position_the_date_range_drops_is_still_validated(
        self, mailbox: Mailbox
    ) -> None:
        with pytest.raises(MboxTurboError, match='out of range'):
            mailbox.select().filter_messages(Positions([99]), DatetimeRange(since=JAN_3))

    def test_parquet_writes_only_the_selected_rows(
        self, mailbox: Mailbox, tmp_path_factory: pytest.TempPathFactory
    ) -> None:
        target = tmp_path_factory.mktemp('select').joinpath('rows.parquet')
        selection = mailbox.select(Message().position()).filter_messages(
            Positions([5, 3])
        )
        written = selection.use_exporter(ParquetExporter, MailboxExporterOptions(target))
        assert written == len(UNDATED)
        assert pl.read_parquet(target)['position'].to_list() == UNDATED

    def test_polars_reads_the_selected_rows(self, mailbox: Mailbox) -> None:
        frame = pl.DataFrame(
            mailbox.select(Message().position(), Header('Subject')).filter_messages(
                Positions([2, 0])
            )
        )
        assert frame.to_dicts() == [
            {'position': 0, 'subject': 'zero'},
            {'position': 2, 'subject': 'two'},
        ]

    def test_the_repr_counts_the_kept_rows(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Message().position()).filter_messages(
            Positions([1, 2])
        )
        assert repr(selection) == 'MboxSelection(columns=1, messages=2)'


class TestDateRange:
    def test_since_is_inclusive_to_the_second_and_until_exclusive(
        self, mailbox: Mailbox
    ) -> None:
        both = mailbox.select(Message().position()).filter_messages(
            DatetimeRange(JAN_2, JAN_3)
        )
        assert kept(both) == [1]
        just_after = JAN_2 + timedelta(seconds=1)
        assert kept(dated(mailbox, since=just_after)) == [2, 4]
        just_before = JAN_2 - timedelta(seconds=1)
        assert kept(dated(mailbox, until=just_before)) == [0]

    def test_fractional_bounds_round_up_to_the_next_whole_second(
        self, mailbox: Mailbox
    ) -> None:
        fraction = JAN_2 + timedelta(microseconds=1)
        assert kept(dated(mailbox, since=fraction)) == [2, 4]
        assert kept(dated(mailbox, until=fraction)) == [0, 1]

    def test_open_bounds_leave_that_side_unbounded(self, mailbox: Mailbox) -> None:
        assert kept(dated(mailbox, since=JAN_3)) == [2, 4]
        assert kept(dated(mailbox, until=JAN_2)) == [0]

    def test_bounds_compare_instants_not_wall_clocks(self, mailbox: Mailbox) -> None:
        midnight = datetime(2024, 1, 4, tzinfo=timezone(timedelta(hours=1)))
        assert kept(dated(mailbox, since=midnight)) == [4]
        assert kept(dated(mailbox, since=midnight, until=midnight)) == []

    def test_a_bound_counts_the_undated_messages_it_dropped(
        self, mailbox: Mailbox
    ) -> None:
        assert dated(mailbox, since=JAN_1).excluded_undated == len(UNDATED)
        assert dated(mailbox, until=JAN_1).excluded_undated == len(UNDATED)


class TestFilters:
    def test_a_date_range_and_positions_intersect_in_one_call(
        self, mailbox: Mailbox
    ) -> None:
        selection = mailbox.select(Message().position()).filter_messages(
            Positions([0, 1, 2, 4, 5]), DatetimeRange(since=JAN_3)
        )
        assert kept(selection) == [2, 4]


class TestTrust:
    RELAYS = TrustedRelays(authserv_ids=[AUTHSERV_ID])

    def test_verdict_columns_are_null_without_trust(self, mailbox: Mailbox) -> None:
        column = pa.table(mailbox.select(Security().dmarc())).column('verdict_dmarc')
        assert column.to_pylist() == [None] * len(mailbox)

    def test_trust_decides_the_verdict_column_and_ignores_a_forged_header(
        self, mailbox: Mailbox
    ) -> None:
        selection = mailbox.select(
            Security().dmarc(), options={'trusted_relays': self.RELAYS}
        )
        column = pa.table(selection).column('verdict_dmarc')
        assert column.to_pylist() == ['fail', 'pass', None, None, None, None]

    def test_relays_set_after_filtering_keep_the_rows_and_fill_the_verdicts(
        self, mailbox: Mailbox
    ) -> None:
        filtered = mailbox.select(
            Message().position(), Security().dmarc()
        ).filter_messages(Positions([0, 1, 2, 3]), DatetimeRange(since=JAN_1))
        before = pa.table(filtered)
        assert before.column('verdict_dmarc').to_pylist() == [None] * 3
        trusted = filtered.trusted_relays(self.RELAYS)
        after = pa.table(trusted)
        assert after.column('position').to_pylist() == [0, 1, 2]
        assert trusted.excluded_undated == 1
        assert after.column('verdict_dmarc').to_pylist() == ['fail', 'pass', None]

    def test_relays_given_as_an_option_decide_the_verdicts(
        self, mailbox: Mailbox
    ) -> None:
        selection = mailbox.select(
            Security().dmarc(), options={'trusted_relays': self.RELAYS}
        )
        assert pa.table(selection).column('verdict_dmarc').to_pylist()[:2] == [
            'fail',
            'pass',
        ]

    def test_clearing_the_relays_nulls_the_verdicts_again(self, mailbox: Mailbox) -> None:
        cleared = (
            mailbox
            .select(Security().dmarc())
            .trusted_relays(self.RELAYS)
            .trusted_relays(None)
        )
        column = pa.table(cleared).column('verdict_dmarc')
        assert column.to_pylist() == [None] * len(mailbox)
        assert 'trusted_relays' not in cleared.options

    def test_clearing_the_relays_on_a_narrowed_selection_keeps_the_rows(
        self, mailbox: Mailbox
    ) -> None:
        narrowed = (
            mailbox
            .select(Message().position(), Security().dmarc())
            .filter_messages(Positions([0, 1, 2, 3]), DatetimeRange(since=JAN_1))
            .trusted_relays(self.RELAYS)
        )
        cleared = narrowed.trusted_relays(None)
        table = pa.table(cleared)
        assert table.column('position').to_pylist() == [0, 1, 2]
        assert cleared.excluded_undated == narrowed.excluded_undated == 1
        assert table.column('verdict_dmarc').to_pylist() == [None] * 3


class TestArgumentTypes:
    def test_naive_bounds_ask_for_a_tzinfo(self) -> None:
        naive = datetime(2024, 1, 2)  # noqa: DTZ001
        with pytest.raises(TypeError, match='tzinfo'):
            DatetimeRange(since=naive)
        with pytest.raises(TypeError, match='tzinfo'):
            DatetimeRange(until=naive)

    def test_other_argument_types_raise_type_error(self, mailbox: Mailbox) -> None:
        with pytest.raises(TypeError):
            DatetimeRange(since='2024-01-02')  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            mailbox.select().trusted_relays(['mx.example.org'])  # ty: ignore[invalid-argument-type]

    def test_filter_messages_rejects_anything_but_a_filter(
        self, mailbox: Mailbox
    ) -> None:
        with pytest.raises(
            TypeError, match='filter_messages takes DatetimeRange or Positions, not str'
        ):
            mailbox.select().filter_messages('subject')  # ty: ignore[invalid-argument-type]

    def test_a_zero_batch_size_is_refused(self, mailbox: Mailbox) -> None:
        with pytest.raises(ValueError, match='batch size must be positive'):
            mailbox.select().batch_size(0)
        with pytest.raises(ValueError, match='batch size must be positive'):
            mailbox.select(options={'batch_size': 0})

    def test_an_unknown_option_key_is_named(self, mailbox: Mailbox) -> None:
        with pytest.raises(
            ValueError, match=r'unknown ColumnSelectionOptions key .trust.'
        ):
            mailbox.select(options=UNKNOWN_OPTION)  # ty: ignore[no-matching-overload]


class TestChaining:
    def test_filtering_returns_a_new_selection_and_leaves_the_old_one(
        self, mailbox: Mailbox
    ) -> None:
        everything = mailbox.select(Message().position())
        narrowed = everything.filter_messages(Positions([1]))
        assert kept(narrowed) == [1]
        assert kept(everything) == [0, 1, 2, 3, 4, 5]

    def test_chained_calls_narrow_the_previous_rows(self, mailbox: Mailbox) -> None:
        chained = (
            mailbox
            .select(Message().position())
            .filter_messages(DatetimeRange(since=JAN_2))
            .filter_messages(Positions([0, 1, 2, 3]))
        )
        assert kept(chained) == [1, 2]

    def test_two_ranges_intersect(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Message().position()).filter_messages(
            DatetimeRange(since=JAN_2), DatetimeRange(until=JAN_3)
        )
        assert kept(selection) == [1]

    def test_two_position_lists_intersect(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Message().position()).filter_messages(
            Positions([0, 1, 2]), Positions([2, 1, 5])
        )
        assert kept(selection) == [1, 2]

    def test_excluded_undated_adds_up_across_calls(self, mailbox: Mailbox) -> None:
        first = mailbox.select().filter_messages(Positions([0, 3]), DatetimeRange(JAN_1))
        second = (
            mailbox
            .select()
            .filter_messages(Positions([0, 3, 5]))
            .filter_messages(DatetimeRange(since=JAN_1))
        )
        assert first.excluded_undated == 1
        assert second.excluded_undated == len(UNDATED)
        assert first.filter_messages(DatetimeRange(JAN_1)).excluded_undated == 1

    def test_the_policy_travels_with_the_selection(self, mailbox: Mailbox) -> None:
        selection = (
            mailbox.select().batch_size(BATCH_SIZE).filter_messages(Positions([0, 1, 2]))
        )
        assert selection.options == {'batch_size': BATCH_SIZE}
        assert selection.messages == len([0, 1, 2])

    def test_a_new_batch_size_keeps_the_rows(self, mailbox: Mailbox) -> None:
        narrowed = mailbox.select(Message().position()).filter_messages(Positions([1, 4]))
        rebatched = narrowed.batch_size(1)
        assert kept(rebatched) == [1, 4]
        assert [len(batch) for batch in pa.table(rebatched).to_batches()] == [1, 1]


class TestSelectorArguments:
    def test_selectors_are_read_in_the_order_given_under_their_arrow_names(
        self, mailbox: Mailbox
    ) -> None:
        table = pa.table(mailbox.select(Header('Subject'), Header('Date').date()))
        assert table.column_names == ['subject', 'date']
        assert table.column('subject').to_pylist()[:2] == ['zero', 'one']

    def test_no_selector_reads_the_defaults(self, mailbox: Mailbox) -> None:
        assert pa.table(mailbox.select()).column_names == DEFAULT_NAMES

    def test_options_apply_to_selectors(self, mailbox: Mailbox) -> None:
        selection = mailbox.select(Message().position(), options={'batch_size': 4})
        batches = pa.table(selection).column('position').chunks
        assert [len(batch) for batch in batches] == [4, 2]

    def test_several_selectors_give_several_columns(self, mailbox: Mailbox) -> None:
        table = pa.table(mailbox.select(Message().position(), Header('Subject')))
        assert table.column_names == ['position', 'subject']

    @pytest.mark.parametrize(
        ('argument', 'advice'),
        [
            (
                ['subject'],
                r"not list .*pass them as arguments: select\(Header\('Subject'\)",
            ),
            (('subject',), r'not tuple .*pass them as arguments'),
            ('subject', r"not str .*name a header with Header\('Subject'\)"),
            (None, r'not NoneType \(argument 1\)'),
            (1, r'not int \(argument 1\)'),
        ],
    )
    def test_a_list_a_string_or_another_type_says_which_call_to_write(
        self, mailbox: Mailbox, argument: object, advice: str
    ) -> None:
        with pytest.raises(TypeError, match=advice):
            mailbox.select(argument)  # ty: ignore[no-matching-overload]

    def test_an_argument_that_is_not_a_selector_is_named_with_its_place(
        self, mailbox: Mailbox
    ) -> None:
        with pytest.raises(TypeError, match=r'not str \(argument 2\)'):
            mailbox.select(Header('Subject'), 'date')  # ty: ignore[no-matching-overload]

    @pytest.mark.parametrize(
        ('argument', 'advice'),
        [
            (Message(), r'Message\(\)\.position\(\)'),
            (Security(), r'call a method'),
            (Body, r'call it: Body\(\)'),
        ],
    )
    def test_a_selector_given_without_its_call_says_what_to_call(
        self, mailbox: Mailbox, argument: object, advice: str
    ) -> None:
        with pytest.raises(TypeError, match=advice):
            mailbox.select(Header('Subject'), argument)  # ty: ignore[no-matching-overload]


class TestRowTypesByCount:
    def test_three_selectors_type_a_row_of_three(self, mailbox: Mailbox) -> None:
        assert_type(
            mailbox.select(Header('Subject'), Body(), Message().size()),
            MboxSelection[tuple[str | None, MessageBody, int]],
        )

    def test_four_selectors_type_a_row_of_four(self, mailbox: Mailbox) -> None:
        assert_type(
            mailbox.select(Header('Subject'), Body(), Message().size(), Message().raw()),
            MboxSelection[tuple[str | None, MessageBody, int, bytes]],
        )

    def test_five_selectors_type_a_row_of_five(self, mailbox: Mailbox) -> None:
        assert_type(
            mailbox.select(
                Header('Subject'),
                Body(),
                Message().size(),
                Message().raw(),
                Header('Date').date(),
            ),
            MboxSelection[tuple[str | None, MessageBody, int, bytes, datetime | None]],
        )

    def test_six_selectors_type_a_row_of_six(self, mailbox: Mailbox) -> None:
        assert_type(
            mailbox.select(
                Header('Subject'),
                Body(),
                Message().size(),
                Message().raw(),
                Header('Date').date(),
                Attachment(),
            ),
            MboxSelection[
                tuple[
                    str | None,
                    MessageBody,
                    int,
                    bytes,
                    datetime | None,
                    list[EntryAttachment],
                ]
            ],
        )

    def test_seven_selectors_type_a_row_of_seven(self, mailbox: Mailbox) -> None:
        assert_type(
            mailbox.select(
                Header('Subject'),
                Body(),
                Message().size(),
                Message().raw(),
                Header('Date').date(),
                Attachment(),
                Header('Received').all(),
            ),
            MboxSelection[
                tuple[
                    str | None,
                    MessageBody,
                    int,
                    bytes,
                    datetime | None,
                    list[EntryAttachment],
                    list[str],
                ]
            ],
        )

    def test_eight_selectors_type_and_fill_a_row_of_eight(self, mailbox: Mailbox) -> None:
        eight = mailbox.select(
            Header('Subject'),
            Body(),
            Message().size(),
            Message().raw(),
            Header('Date').date(),
            Attachment(),
            Header('Received').all(),
            Attachment().sizes(),
        )
        assert_type(
            eight,
            MboxSelection[
                tuple[
                    str | None,
                    MessageBody,
                    int,
                    bytes,
                    datetime | None,
                    list[EntryAttachment],
                    list[str],
                    list[int],
                ]
            ],
        )
        assert {len(row) for row in eight} == {EIGHT}


class TestRowTypes:
    def test_the_rows_are_typed_by_their_selectors(self, mailbox: Mailbox) -> None:
        subject = Header('Subject')
        assert_type(mailbox.select(), MboxSelection)
        assert_type(
            mailbox.select(subject, options={'batch_size': 2}),
            MboxSelection[tuple[str | None]],
        )
        assert_type(
            mailbox
            .select(subject, Body())
            .filter_messages(Positions([0]))
            .batch_size(1)
            .trusted_relays(None),
            MboxSelection[tuple[str | None, MessageBody]],
        )
        for text, body in mailbox.select(subject, Body()):
            assert_type(text, str | None)
            assert_type(body, MessageBody)
        for rows in mailbox.select(subject, Body()).batches(2):
            assert_type(rows, list[tuple[str | None, MessageBody]])

    def test_the_checker_and_run_time_both_refuse_a_literal_list(
        self, mailbox: Mailbox
    ) -> None:
        with pytest.raises(TypeError):
            mailbox.select([Header('Subject')])  # ty: ignore[no-matching-overload]

    def test_a_selection_built_at_run_time_keeps_its_value_types(
        self, mailbox: Mailbox
    ) -> None:
        names: Sequence[str] = ['Subject', 'Date']
        assert_type(
            mailbox.select(*[Header(name) for name in names]),
            MboxSelection[tuple[str | None, ...]],
        )
        assert_type(
            mailbox.select(Body(), *[Header(name) for name in names]),
            MboxSelection[tuple[MessageBody | str | None, ...]],
        )

    def test_a_typed_selection_is_accepted_as_a_plain_one(self, mailbox: Mailbox) -> None:
        def count(selection: MboxSelection) -> int:
            return len(list(selection))

        assert count(mailbox.select(Header('Subject'), Body())) == len(mailbox)

    def test_a_typed_selection_is_subscriptable_at_runtime(self) -> None:
        assert get_origin(MboxSelection[tuple[str]]) is MboxSelection

    def test_the_checker_refuses_a_value_that_may_be_none(self, mailbox: Mailbox) -> None:
        def shout(selection: MboxSelection[tuple[str | None]]) -> str:
            for (only,) in selection:
                return only.upper()  # ty: ignore[missing-union-attribute]
            return ''

        assert shout(mailbox.select(Header('Subject'))) == 'ZERO'

    def test_the_checker_refuses_the_wrong_number_of_values(
        self, mailbox: Mailbox
    ) -> None:
        with pytest.raises(ValueError, match='not enough values'):
            for _first, _second in mailbox.select(Header('Subject')):  # ty: ignore[invalid-assignment]
                pass
