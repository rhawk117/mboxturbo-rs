"""The selector classes say what to read from each message: equal when they select the
same column, written as the code that makes them, and named like the Arrow column."""

from collections.abc import Callable, Iterator
from datetime import datetime
from typing import assert_type, get_origin

import pyarrow as pa
import pytest

from mboxturbo import (
    Attachment,
    Body,
    EntryAttachment,
    Header,
    Mailbox,
    Message,
    MessageBody,
    ReceivedHops,
    Security,
    Selector,
)
from mboxturbo.tests.drafts import MailboxWriter
from mboxturbo.tests.mails import DAMAGED, PLAIN, RICH, SELECTORS

pytestmark = pytest.mark.integration

MAILBOX = (RICH + PLAIN + DAMAGED).encode()
RICH_ROW = 0
DEFAULT_NAMES = [
    'position', 'offset', 'size', 'from', 'to', 'cc', 'reply_to', 'subject', 'date',
    'date_offset_minutes', 'message_id', 'received', 'authentication_results',
    'received_spf', 'dkim_signature', 'return_path',
]  # fmt: skip
STRUCTURED_NAMES = [
    'auth_results', 'arc_sets', 'dkim_signatures', 'received_hops', 'received_spf_parsed',
    'microsoft_antispam', 'verdict_dmarc', 'verdict_spf', 'verdict_dkim',
    'verdict_compauth',
]  # fmt: skip
NEEDS_RELAYS = {'verdict_dmarc', 'verdict_spf', 'verdict_dkim', 'verdict_compauth'}


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Iterator[Mailbox]:
    with Mailbox(mailbox_writer.write_raw(MAILBOX)) as opened:
        yield opened


class TestCatalogue:
    def test_the_table_holds_the_forty_arrow_column_names(self) -> None:
        assert set(SELECTORS) == {
            *DEFAULT_NAMES, *STRUCTURED_NAMES, 'raw', 'text', 'html', 'body',
            'attachment_names', 'attachment_types', 'attachment_sizes',
            'attachment_sha256', 'attachments', 'inline_parts', 'inline_part_names',
            'inline_part_types', 'inline_part_sizes', 'inline_part_sha256',
        }  # fmt: skip

    @pytest.mark.parametrize('name', SELECTORS)
    def test_a_selector_is_named_like_its_column(self, name: str) -> None:
        assert str(SELECTORS[name]) == name

    def test_no_two_selectors_are_equal(self) -> None:
        assert len(set(SELECTORS.values())) == len(SELECTORS)

    def test_triage_is_the_defaults_then_the_structured_and_verdict_columns_in_order(
        self, mailbox: Mailbox
    ) -> None:
        triage = Security.triage()
        assert [str(selector) for selector in triage] == [
            *DEFAULT_NAMES,
            *STRUCTURED_NAMES,
        ]
        assert all(selector == SELECTORS[str(selector)] for selector in triage)
        assert mailbox.select(*triage).columns == [str(selector) for selector in triage]

    def test_raw_and_the_structured_columns_are_not_in_the_defaults(
        self, mailbox: Mailbox
    ) -> None:
        assert mailbox.select().columns == DEFAULT_NAMES


class TestEquality:
    def test_names_are_matched_ignoring_case(self) -> None:
        assert Header('subject') == Header('SUBJECT')
        assert hash(Header('subject')) == hash(Header('SUBJECT'))
        assert Header('date').date() == Header('Date').date()

    def test_other_headers_keep_the_name_as_written(self) -> None:
        assert str(Header('X-Mailer')) == 'header:X-Mailer:text'
        assert str(Header('x-mailer').all()) == 'header:x-mailer'
        assert Header('X-Mailer') != Header('x-mailer')

    def test_a_reading_differs_from_the_bare_header(self) -> None:
        assert Header('Subject') != Header('Subject').all()

    def test_inline_of_inline_is_the_same_selection(self) -> None:
        inline = Attachment().inline()
        assert inline.inline() == inline
        assert repr(inline.inline()) == repr(inline)

    def test_a_selector_does_not_equal_other_types(self) -> None:
        assert Header('Subject') != 'subject'


class TestRepr:
    @pytest.mark.parametrize(
        ('selector', 'code'),
        [
            (Header('Date').date(), "Header('Date').date()"),
            (Header("O'Neil"), 'Header("O\'Neil")'),
            (Body(), 'Body()'),
            (Attachment().inline().sizes(), 'Attachment().inline().sizes()'),
            (Message().raw(), 'Message().raw()'),
            (Security().received_spf(), 'Security().received_spf()'),
        ],
    )
    def test_repr_is_the_code_that_makes_the_selector(
        self, selector: Selector[object], code: str
    ) -> None:
        assert repr(selector) == code


class TestErrors:
    @pytest.mark.parametrize('name', ['', 'A:B', ':'])
    def test_a_bad_header_name_is_a_value_error(self, name: str) -> None:
        with pytest.raises(ValueError, match='header name'):
            Header(name)

    def test_selector_has_no_constructor(self) -> None:
        construct: Callable[[], object] = Selector
        with pytest.raises(TypeError):
            construct()

    def test_message_and_security_are_not_selectors(self) -> None:
        assert not isinstance(Message(), Selector)
        assert not isinstance(Security(), Selector)

    def test_the_other_forms_are_selectors(self) -> None:
        assert all(
            isinstance(form, Selector) for form in (Header('A'), Body(), Attachment())
        )

    def test_selector_can_be_subscripted_at_runtime(self) -> None:
        assert get_origin(Selector[str]) is Selector


class TestTypes:
    def test_the_stub_types_each_form(self) -> None:
        assert_type(Header('Subject'), Header)
        assert_type(Header('Date').date(), Selector[datetime | None])
        assert_type(Header('To').addresses(), Selector[list[str | None]])
        assert_type(Body(), Body)
        assert_type(Body().text(), Selector[str | None])
        assert_type(Attachment().sizes(), Selector[list[int]])
        assert_type(Attachment().inline(), Attachment)
        assert_type(Message().raw(), Selector[bytes])
        assert_type(Security().dmarc(), Selector[str | None])
        assert_type(Security().received_hops(), Selector[ReceivedHops])
        assert_type(Security.triage(), tuple[Selector[object], ...])
        body: Selector[MessageBody] = Body()
        assert body == Body()
        parts: Selector[list[EntryAttachment]] = Attachment()
        assert parts == Attachment()


class TestRead:
    @pytest.mark.parametrize('name', SELECTORS)
    def test_every_form_is_read_through_arrow(self, mailbox: Mailbox, name: str) -> None:
        table = pa.table(mailbox.select(SELECTORS[name]))
        assert table.column_names == [name]
        assert table.num_rows == len(mailbox)

    def test_all_forms_together_read_what_each_reads_alone(
        self, mailbox: Mailbox
    ) -> None:
        together = pa.table(mailbox.select(*SELECTORS.values()))
        assert together.column_names == list(SELECTORS)
        for name, selector in SELECTORS.items():
            alone = pa.table(mailbox.select(selector))
            assert together.column(name).to_pylist() == alone.column(name).to_pylist()

    def test_a_header_with_any_name_mixes_with_the_fixed_selectors(
        self, mailbox: Mailbox
    ) -> None:
        selection = mailbox.select(
            Header('Subject'), Header('From').addresses(), Header('X-Mailer').all()
        )
        assert selection.columns == ['subject', 'from', 'header:X-Mailer']

    @pytest.mark.parametrize(
        'name', [name for name in SELECTORS if name not in NEEDS_RELAYS]
    )
    def test_the_rich_message_fills_every_column_that_needs_no_trust(
        self, mailbox: Mailbox, name: str
    ) -> None:
        value = pa.table(mailbox.select(SELECTORS[name])).column(name)[RICH_ROW].as_py()
        assert value not in (None, [], ''), f'{name} is empty for the rich message'

    @pytest.mark.parametrize('name', sorted(NEEDS_RELAYS))
    def test_the_verdict_columns_are_null_without_trusted_relays(
        self, mailbox: Mailbox, name: str
    ) -> None:
        column = pa.table(mailbox.select(SELECTORS[name])).column(name)
        assert column.to_pylist() == [None] * len(mailbox)

    def test_the_damaged_message_reads_as_a_row_and_not_an_error(
        self, mailbox: Mailbox
    ) -> None:
        table = pa.table(mailbox.select(*SELECTORS.values()))
        assert table.num_rows == len(mailbox)
        assert table.column('subject')[2].as_py() is None
