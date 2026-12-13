"""Owned entries: use after close, equality, headers and parity with selections."""

import base64
from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import example, given

from mboxturbo import Attachment, Header, Mailbox, MboxEntry, MessageHeaders
from mboxturbo.tests.drafts import MailboxWriter, hostile_mailboxes

pytestmark = pytest.mark.integration

SEPARATOR = b'From jane@example.com Mon Jan  1 00:00:00 2024\n'
FIRST = SEPARATOR + b'From: Jane <jane@example.com>\nSubject: one\n\nfirst body\n\n'
SECOND = SEPARATOR + b'From: Joe <joe@example.com>\nSubject: two\n\nsecond body\n\n'

MIXED = SEPARATOR + b'Subject: s\nContent-Type: multipart/mixed; boundary=zz\n\n'
PNG = b'\x89PNG\r\n\x1a\n' + bytes(range(64))
PNG_PART = (
    b'--zz\nContent-Type: image/png; name=a.png\nContent-ID: <pic@x>\n'
    b'Content-Disposition: inline; filename=a.png\n'
    b'Content-Transfer-Encoding: base64\n\n' + base64.encodebytes(PNG)
)
PDF_PART = (
    b'--zz\nContent-Type: application/pdf\nContent-ID: <doc@x>\n'
    b'Content-Disposition: attachment; filename="b c.pdf"\n'
    b'Content-Transfer-Encoding: base64\n\naGVsbG8=\n'
)
TEXT_PART = b'--zz\nContent-Type: text/plain\n\none\n'
INLINE_MESSAGE = MIXED + TEXT_PART + PNG_PART + b'--zz--\n\n'
ATTACHED_MESSAGE = MIXED + TEXT_PART + PDF_PART + b'--zz--\n\n'


def only_entry(writer: MailboxWriter, contents: bytes) -> MboxEntry:
    return next(iter(Mailbox(writer.write_raw(contents)).entries()))


def read_every_member(entry: MboxEntry) -> list[object]:
    headers = entry.headers
    return [
        entry.position,
        entry.raw_bytes,
        headers.subject,
        headers.from_,
        headers.to,
        headers.cc,
        headers.reply_to,
        headers.date,
        headers.message_id,
        headers.fields,
        headers.get('subject'),
        headers.get_all('received'),
        entry.to_email_message().as_bytes(),
    ]


class TestAfterClose:
    def test_an_entry_stays_usable_after_the_mailbox_is_closed(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(FIRST + SECOND))
        entry = list(mailbox.entries())[1]
        before = read_every_member(entry)
        mailbox.close()
        assert read_every_member(entry) == before
        assert entry.position == 1
        assert entry.raw_bytes == SECOND

    def test_entries_taken_before_close_still_loop(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(FIRST + SECOND))
        entries = mailbox.entries()
        mailbox.close()
        assert [entry.position for entry in entries] == [0, 1]

    def test_entries_after_close_raises(self, mailbox_writer: MailboxWriter) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(FIRST))
        mailbox.close()
        with pytest.raises(ValueError, match='closed'):
            mailbox.entries()


class TestLooping:
    def test_looping_twice_gives_equal_lists(self, mailbox_writer: MailboxWriter) -> None:
        entries = Mailbox(mailbox_writer.write_raw(FIRST + SECOND)).entries()
        assert list(entries) == list(entries)

    def test_raw_bytes_joined_in_order_equal_the_file(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        contents = FIRST + SECOND + FIRST
        entries = Mailbox(mailbox_writer.write_raw(contents)).entries()
        assert b''.join(entry.raw_bytes for entry in entries) == contents


class TestEquality:
    def test_identical_bytes_at_different_positions_are_equal(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        first, second, third = Mailbox(
            mailbox_writer.write_raw(FIRST + SECOND + FIRST)
        ).entries()
        assert (first.position, third.position) == (0, 2)
        assert first == third
        assert hash(first) == hash(third)
        assert first != second

    def test_an_entry_differs_from_a_str(self, mailbox_writer: MailboxWriter) -> None:
        entry = next(iter(Mailbox(mailbox_writer.write_raw(FIRST)).entries()))
        assert entry != 'one'
        assert entry != FIRST


class TestEmailMessage:
    def test_the_stdlib_message_keeps_the_from_line_headers_and_body(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entry = next(iter(Mailbox(mailbox_writer.write_raw(FIRST)).entries()))
        message = entry.to_email_message()
        assert message.get_unixfrom() == 'From jane@example.com Mon Jan  1 00:00:00 2024'
        assert message['Subject'] == 'one'
        assert message['From'] == 'Jane <jane@example.com>'
        body = message.get_body()
        assert body is not None
        assert body.get_content().strip() == 'first body'


class TestHeaders:
    RAW = (
        SEPARATOR
        + b'Received: from a\n by b\n'
        + b'sUbJeCt: folded\n subject\n'
        + b'Received: from c\n\tby d\n'
        + b'X-Mixed-CASE: v1\n'
        + b'Reply-To: R <r@example.org>, s@example.org\n'
        + b'Date: Tue, 2 Jan 2024 03:04:05 +1300\n'
        + b'\n'
        + b'body\n'
        + b'\n'
    )

    @pytest.fixture
    def headers(self, mailbox_writer: MailboxWriter) -> MessageHeaders:
        return next(iter(Mailbox(mailbox_writer.write_raw(self.RAW)).entries())).headers

    def test_fields_keep_file_order_repeats_and_names_as_written(
        self, headers: MessageHeaders
    ) -> None:
        assert [name for name, _ in headers.fields] == [
            'Received',
            'sUbJeCt',
            'Received',
            'X-Mixed-CASE',
            'Reply-To',
            'Date',
        ]

    def test_folded_values_are_unfolded(self, headers: MessageHeaders) -> None:
        assert headers.get('SUBJECT') == 'folded subject'
        assert headers.get_all('received') == ['from a by b', 'from c\tby d']
        assert headers.get_all('nothing') == []

    def test_reply_to_lists_every_address(self, headers: MessageHeaders) -> None:
        assert [(item.name, item.email) for item in headers.reply_to] == [
            ('R', 'r@example.org'),
            (None, 's@example.org'),
        ]

    def test_the_date_keeps_its_own_offset(self, headers: MessageHeaders) -> None:
        assert headers.date is not None
        assert headers.date.utcoffset() == timedelta(hours=13)


class TestDatesOutsideDatetimeRange:
    @pytest.mark.parametrize(
        ('date', 'expected'),
        [
            ('Mon, 1 Jan 0000 00:00:00 +0000', None),
            ('Mon, 1 Jan 0001 00:00:00 +1400', None),
            (
                'Mon, 1 Jan 0001 00:00:00 -0100',
                datetime(1, 1, 1, tzinfo=timezone(-timedelta(hours=1))),
            ),
            ('Fri, 31 Dec 9999 23:00:00 -1200', None),
            (
                'Fri, 31 Dec 9999 23:59:59 +0000',
                datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC),
            ),
            ('Mon, 1 Jan 0001 00:00:00 +0000', datetime(1, 1, 1, tzinfo=UTC)),
        ],
    )
    def test_a_date_datetime_cannot_hold_reads_as_none_in_entries_and_selections(
        self, mailbox_writer: MailboxWriter, date: str, expected: datetime | None
    ) -> None:
        raw = SEPARATOR + f'Date: {date}\n\nbody\n\n'.encode()
        mailbox = Mailbox(mailbox_writer.write_raw(raw))
        entry = next(iter(mailbox.entries()))
        ((selected,),) = mailbox.select(Header('Date').date())
        assert entry.headers.date == expected
        assert selected == expected


class TestInlineParts:
    def test_an_inline_image_in_a_mixed_message_is_an_inline_part(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        (image,) = only_entry(mailbox_writer, INLINE_MESSAGE).inline_parts
        assert image.filename == 'a.png'
        assert image.content_type == 'image/png'
        assert image.content_id == 'pic@x'
        assert image.is_inline is True
        data = image.data
        assert data == PNG

    def test_an_inline_image_is_not_among_the_attachments(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        assert only_entry(mailbox_writer, INLINE_MESSAGE).attachments == []


class TestAttachments:
    def test_a_base64_attachment_has_its_name_type_and_bytes(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entry = only_entry(mailbox_writer, ATTACHED_MESSAGE)
        (document,) = entry.attachments
        assert document.filename == 'b c.pdf'
        assert document.content_type == 'application/pdf'
        assert document.content_id == 'doc@x'
        assert document.is_inline is False
        data = document.data
        assert data == b'hello'
        assert entry.inline_parts == []

    def test_a_message_without_parts_has_no_attachments(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entry = only_entry(mailbox_writer, SEPARATOR + b'Subject: s\n\nbody\n\n')
        assert entry.attachments == []
        assert entry.inline_parts == []

    def test_a_message_that_fails_to_parse_has_no_parts(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entry = only_entry(mailbox_writer, b'From b\n')
        assert entry.attachments == []
        assert entry.inline_parts == []

    def test_the_parts_stay_usable_after_close(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(INLINE_MESSAGE + ATTACHED_MESSAGE))
        first, second = mailbox.entries()
        (image,) = first.inline_parts
        (document,) = second.attachments
        mailbox.close()
        assert image.data == PNG
        assert document.data == b'hello'

    def test_the_parts_stay_usable_after_the_entry_is_deleted(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(INLINE_MESSAGE))
        entry = next(iter(mailbox.entries()))
        (image,) = entry.inline_parts
        mailbox.close()
        del entry
        assert image.data == PNG
        assert image.content_id == 'pic@x'


PARITY_NAMES = ('subject', 'received', 'x-mixed-case', 'date', 'from', 'nothing')


class TestParityWithSelections:
    @pytest.mark.regression
    @given(contents=hostile_mailboxes)
    @example(contents=INLINE_MESSAGE + ATTACHED_MESSAGE)
    @example(contents=b'From a\nContent-Type: message/rfc822\n\nno headers here\n')
    def test_attachments_equal_the_selected_attachments(
        self, mailbox_writer: MailboxWriter, contents: bytes
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(contents))
        for entry, (selected,) in zip(
            mailbox.entries(), mailbox.select(Attachment()), strict=True
        ):
            assert [
                (item.filename, item.content_type, item.data)
                for item in entry.attachments
            ] == [(item.filename, item.content_type, item.data) for item in selected]

    @pytest.mark.regression
    @given(contents=hostile_mailboxes)
    @example(contents=b'From a\nSubject: s\nReceived:\n\t')
    @example(contents=b'From a\nContent-Type: message/rfc822\n\nno headers here\n')
    def test_shared_header_members_equal_the_selected_headers(
        self, mailbox_writer: MailboxWriter, contents: bytes
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(contents))
        rows = mailbox.select(
            Header('Subject'),
            Header('From').addresses(),
            Header('To').addresses(),
            Header('Cc').addresses(),
            Header('Date').date(),
            Header('Message-ID').message_id(),
        )
        for entry, row in zip(mailbox.entries(), rows, strict=True):
            headers = entry.headers
            assert headers.subject == row[0]
            assert [address.email for address in headers.from_] == row[1]
            assert [address.email for address in headers.to] == row[2]
            assert [address.email for address in headers.cc] == row[3]
            assert headers.date == row[4]
            assert headers.message_id == row[5]

    @pytest.mark.regression
    @given(contents=hostile_mailboxes)
    @example(contents=b'From a\nSubject: s\nReceived:\n\t')
    @example(contents=b'From a\nContent-Type: message/rfc822\n\nno headers here\n')
    def test_header_lookups_equal_the_selected_raw_values(
        self, mailbox_writer: MailboxWriter, contents: bytes
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(contents))
        rows = mailbox.select(*(Header(name).all() for name in PARITY_NAMES))
        for entry, row in zip(mailbox.entries(), rows, strict=True):
            for name, values in zip(PARITY_NAMES, row, strict=True):
                assert entry.headers.get(name) == (values[0] if values else None)
                assert entry.headers.get_all(name) == values


class TestRepr:
    def test_reprs_name_the_class_and_its_summary(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(FIRST + SECOND))
        entries = mailbox.entries()
        entry = next(iter(entries))
        assert repr(entries) == 'MboxEntries(messages=2)'
        assert repr(entry) == f"MboxEntry(position=0, subject='one', size={len(FIRST)})"
        assert repr(entry.headers) == "MessageHeaders(subject='one', fields=2)"

    def test_the_repr_of_an_attachment_names_its_class_and_size(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        (image,) = only_entry(mailbox_writer, INLINE_MESSAGE).inline_parts
        assert repr(image) == (
            "EntryAttachment(filename='a.png', content_type='image/png', "
            f'size={len(PNG)})'
        )
