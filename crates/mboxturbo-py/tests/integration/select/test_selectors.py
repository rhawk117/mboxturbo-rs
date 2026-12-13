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


RICH = (
    'From a@example.com Mon Jan  1 00:00:00 2024\n'
    'Return-Path: <a@example.com>\n'
    'Received: from relay.example.org (relay.example.org [192.0.2.7]) by mx.example.org; '
    'Mon, 01 Jan 2024 12:00:10 +1300\n'
    'Authentication-Results: mx.example.org; dmarc=pass header.from=example.com; '
    'spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com\n'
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
    'X-Forefront-Antispam-Report: CIP:192.0.2.7;CTRY:US;SFV:NSPM;SFS:(1);\n'
    'Message-ID: <rich-1@example.com>\n'
    'Date: Mon, 01 Jan 2024 12:00:00 +1300\n'
    'From: Alice <a@example.com>\n'
    'To: Bob <b@example.com>\n'
    'Cc: Carol <c@example.com>\n'
    'Reply-To: Dan <d@example.com>\n'
    'Subject: rich\n'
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
    'AAEC\n'
    '--M--\n'
    '\n'
)
PLAIN = (
    'From a@example.com Mon Jan  1 00:00:00 2024\n'
    'From: a@example.com\n'
    'Subject: plain\n'
    '\n'
    'body\n'
    '\n'
)
DAMAGED = (
    'From a@example.com Mon Jan  1 00:00:00 2024\n'
    'Subject\n'
    'Date: not a date\n'
    'Content-Type: multipart/mixed; boundary="Z"\n'
    '\n'
    '--Z\n'
    'Content-Type: text/plain; charset=utf-8\n'
    '\n'
    'cut off'
)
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

    def test_triage_is_the_defaults_and_every_structured_and_verdict_column(
        self, mailbox: Mailbox
    ) -> None:
        triage = Security.triage()
        assert {str(selector) for selector in triage} == {
            *DEFAULT_NAMES,
            *STRUCTURED_NAMES,
        }
        assert 'raw' not in {str(selector) for selector in triage}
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
