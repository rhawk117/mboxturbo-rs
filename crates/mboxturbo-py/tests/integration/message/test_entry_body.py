"""Entry bodies and attachments: text versions, inline parts, parse flag and parity."""

import base64

import pytest
from hypothesis import example, given

from mboxturbo import Mailbox, MboxEntry, MessageBody
from mboxturbo.tests.drafts import MailboxWriter, hostile_mailboxes

pytestmark = pytest.mark.integration

SEPARATOR = b'From jane@example.com Mon Jan  1 00:00:00 2024\n'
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


class TestTextBodies:
    def test_a_text_only_message_has_its_text_and_a_converted_html(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entry = only_entry(mailbox_writer, SEPARATOR + b'Subject: s\n\nhello there\n\n')
        body = entry.body
        assert isinstance(body, MessageBody)
        assert [text.strip() for text in body.plain_text] == ['hello there']
        assert len(body.html) == 1
        assert 'hello there' in body.html[0]

    def test_an_html_only_message_has_its_html_and_a_converted_text(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        raw = SEPARATOR + b'Content-Type: text/html\n\n<p>hello there</p>\n\n'
        body = only_entry(mailbox_writer, raw).body
        assert len(body.html) == 1
        assert '<p>hello there</p>' in body.html[0]
        assert len(body.plain_text) == 1
        assert 'hello there' in body.plain_text[0]
        assert '<p>' not in body.plain_text[0]

    def test_a_two_version_message_keeps_each_version_as_written(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        raw = (
            SEPARATOR
            + b'Content-Type: multipart/alternative; boundary=zz\n\n'
            + b'--zz\nContent-Type: text/plain\n\nplain version\n'
            + b'--zz\nContent-Type: text/html\n\n<b>html version</b>\n'
            + b'--zz--\n\n'
        )
        body = only_entry(mailbox_writer, raw).body
        assert [text.strip() for text in body.plain_text] == ['plain version']
        assert [text.strip() for text in body.html] == ['<b>html version</b>']


class TestInlineParts:
    def test_an_inline_image_in_a_mixed_message_is_an_inline_part(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        (image,) = only_entry(mailbox_writer, INLINE_MESSAGE).body.inline_parts
        assert image.filename == 'a.png'
        assert image.content_type == 'image/png'
        assert image.content_id == 'pic@x'
        assert image.is_inline is True
        data = image.data
        assert data == PNG

    def test_an_inline_image_is_not_among_the_attachments(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        assert only_entry(mailbox_writer, INLINE_MESSAGE).body.attachments == []


class TestAttachments:
    def test_a_base64_attachment_has_its_name_type_and_bytes(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        body = only_entry(mailbox_writer, ATTACHED_MESSAGE).body
        (document,) = body.attachments
        assert document.filename == 'b c.pdf'
        assert document.content_type == 'application/pdf'
        assert document.content_id == 'doc@x'
        assert document.is_inline is False
        data = document.data
        assert data == b'hello'
        assert body.inline_parts == []

    def test_a_message_without_parts_has_no_attachments(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        body = only_entry(mailbox_writer, SEPARATOR + b'Subject: s\n\nbody\n\n').body
        assert body.attachments == []
        assert body.inline_parts == []


class TestAfterCloseAndDelete:
    def test_bodies_and_parts_stay_usable_after_close(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(INLINE_MESSAGE + ATTACHED_MESSAGE))
        first, second = mailbox.entries()
        body = first.body
        (image,) = body.inline_parts
        (document,) = second.body.attachments
        mailbox.close()
        assert [text.strip() for text in body.plain_text] == ['one']
        assert image.data == PNG
        assert document.data == b'hello'

    def test_bodies_and_parts_stay_usable_after_the_entry_is_deleted(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(INLINE_MESSAGE))
        entry = next(iter(mailbox.entries()))
        body = entry.body
        (image,) = body.inline_parts
        mailbox.close()
        del entry
        assert [text.strip() for text in body.plain_text] == ['one']
        assert image.data == PNG
        assert image.content_id == 'pic@x'


class TestIsParsed:
    def test_an_empty_message_is_parsed(self, mailbox_writer: MailboxWriter) -> None:
        body = only_entry(mailbox_writer, SEPARATOR + b'Subject: s\n\n').body
        assert body.is_parsed is True

    def test_a_message_that_fails_to_parse_is_not_parsed_and_has_no_content(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        body = only_entry(mailbox_writer, b'From b\n').body
        assert body.is_parsed is False
        assert body.plain_text == []
        assert body.html == []
        assert body.attachments == []
        assert body.inline_parts == []


class TestParityWithTheLazyMessage:
    @pytest.mark.regression
    @given(contents=hostile_mailboxes)
    @example(contents=INLINE_MESSAGE + ATTACHED_MESSAGE)
    @example(contents=b'From a\nContent-Type: message/rfc822\n\nno headers here\n')
    def test_bodies_and_attachments_equal_the_lazy_messages(
        self, mailbox_writer: MailboxWriter, contents: bytes
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(contents))
        for entry, message in zip(mailbox.entries(), mailbox, strict=True):
            body = entry.body
            assert body.plain_text == message.text
            assert body.html == message.html
            assert [
                (item.filename, item.content_type, item.data) for item in body.attachments
            ] == [
                (item.filename, item.content_type, item.data)
                for item in message.attachments
            ]


class TestRepr:
    def test_reprs_name_the_class_and_its_summary(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        body = only_entry(mailbox_writer, INLINE_MESSAGE).body
        (image,) = body.inline_parts
        assert repr(body) == 'MessageBody(plain_text=1, html=1, parsed=True)'
        assert repr(image) == (
            f"Attachment(filename='a.png', content_type='image/png', size={len(PNG)})"
        )
