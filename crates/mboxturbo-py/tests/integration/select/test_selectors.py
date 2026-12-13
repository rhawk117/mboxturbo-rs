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
    Column,
    EntryAttachment,
    Header,
    Mailbox,
    Message,
    MessageBody,
    Security,
    Selector,
)
from mboxturbo.tests.drafts import MailboxWriter

pytestmark = pytest.mark.integration

SELECTORS: dict[str, Selector[object]] = {
    'position': Message().position(),
    'offset': Message().offset(),
    'size': Message().size(),
    'raw': Message().raw(),
    'from': Header('From').addresses(),
    'to': Header('To').addresses(),
    'cc': Header('Cc').addresses(),
    'reply_to': Header('Reply-To').addresses(),
    'subject': Header('Subject'),
    'date': Header('Date').date(),
    'date_offset_minutes': Header('Date').utc_offset(),
    'message_id': Header('Message-ID').message_id(),
    'received': Header('Received').all(),
    'authentication_results': Header('Authentication-Results').all(),
    'received_spf': Header('Received-SPF').all(),
    'dkim_signature': Header('DKIM-Signature').all(),
    'return_path': Header('Return-Path'),
    'text': Body().text(),
    'html': Body().html(),
    'body': Body(),
    'attachment_names': Attachment().names(),
    'attachment_types': Attachment().types(),
    'attachment_sizes': Attachment().sizes(),
    'attachment_sha256': Attachment().sha256(),
    'attachments': Attachment(),
    'inline_parts': Attachment().inline(),
    'inline_part_names': Attachment().inline().names(),
    'inline_part_types': Attachment().inline().types(),
    'inline_part_sizes': Attachment().inline().sizes(),
    'inline_part_sha256': Attachment().inline().sha256(),
    'auth_results': Security().auth_results(),
    'arc_sets': Security().arc_sets(),
    'dkim_signatures': Security().dkim_signatures(),
    'received_hops': Security().received_hops(),
    'received_spf_parsed': Security().received_spf(),
    'microsoft_antispam': Security().microsoft_antispam(),
    'verdict_dmarc': Security().dmarc(),
    'verdict_spf': Security().spf(),
    'verdict_dkim': Security().dkim(),
    'verdict_compauth': Security().compauth(),
}


MAILBOX = ''.join(
    f'From a@example.com Mon Jan  1 00:00:00 2024\nSubject: {subject}\n\nbody\n\n'
    for subject in ('zero', 'one', 'two')
)


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Iterator[Mailbox]:
    with Mailbox(mailbox_writer.write_raw(MAILBOX.encode())) as opened:
        yield opened


class TestCatalogue:
    def test_every_catalogue_column_has_a_selector_and_no_other_does(self) -> None:
        assert set(SELECTORS) == {str(column) for column in Column.all()}

    @pytest.mark.parametrize('name', SELECTORS)
    def test_a_selector_is_named_like_its_column(self, name: str) -> None:
        assert str(SELECTORS[name]) == name

    def test_no_two_selectors_are_equal(self) -> None:
        assert len(set(SELECTORS.values())) == len(SELECTORS)

    def test_triage_selects_the_security_columns_in_order(self) -> None:
        triage = Security.triage()
        assert [str(selector) for selector in triage] == [
            str(column) for column in Column.security()
        ]
        assert all(selector == SELECTORS[str(selector)] for selector in triage)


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
        assert_type(Header('To').addresses(), Selector[list[str]])
        assert_type(Body(), Body)
        assert_type(Body().text(), Selector[str | None])
        assert_type(Attachment().sizes(), Selector[list[int]])
        assert_type(Attachment().inline(), Attachment)
        assert_type(Message().raw(), Selector[bytes])
        assert_type(Security().dmarc(), Selector[str | None])
        assert_type(Security().received_hops(), Selector[dict[str, object]])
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
