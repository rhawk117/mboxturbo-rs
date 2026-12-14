"""Entry bodies: text versions, parse flag and parity with selections."""

import pytest
from hypothesis import example, given

from mboxturbo import Body, Mailbox, MboxEntry, MessageBody
from mboxturbo.tests.drafts import MailboxWriter, hostile_mailboxes

pytestmark = pytest.mark.integration

SEPARATOR = b'From jane@example.com Mon Jan  1 00:00:00 2024\n'
TEXT_MESSAGE = SEPARATOR + b'Subject: s\n\nhello there\n\n'
MULTIPART_MESSAGE = (
    SEPARATOR
    + b'Content-Type: multipart/mixed; boundary=zz\n\n'
    + b'--zz\nContent-Type: text/plain\n\none\n'
    + b'--zz\nContent-Type: image/png\nContent-Disposition: inline\n\nabc\n'
    + b'--zz--\n\n'
)


def only_entry(writer: MailboxWriter, contents: bytes) -> MboxEntry:
    return next(iter(Mailbox(writer.write_raw(contents)).entries()))


class TestTextBodies:
    def test_a_text_only_message_has_its_text_and_a_converted_html(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        entry = only_entry(mailbox_writer, TEXT_MESSAGE)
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


class TestAfterCloseAndDelete:
    def test_bodies_stay_usable_after_close(self, mailbox_writer: MailboxWriter) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(MULTIPART_MESSAGE))
        body = next(iter(mailbox.entries())).body
        mailbox.close()
        assert [text.strip() for text in body.plain_text] == ['one']

    def test_bodies_stay_usable_after_the_entry_is_deleted(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(MULTIPART_MESSAGE))
        entry = next(iter(mailbox.entries()))
        body = entry.body
        mailbox.close()
        del entry
        assert [text.strip() for text in body.plain_text] == ['one']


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


class TestParityWithSelections:
    @pytest.mark.regression
    @given(contents=hostile_mailboxes)
    @example(contents=TEXT_MESSAGE)
    @example(contents=MULTIPART_MESSAGE)
    @example(contents=b'From a\nContent-Type: message/rfc822\n\nno headers here\n')
    @example(contents=b'From b\n')
    def test_bodies_equal_the_selected_bodies(
        self, mailbox_writer: MailboxWriter, contents: bytes
    ) -> None:
        mailbox = Mailbox(mailbox_writer.write_raw(contents))
        for entry, (selected,) in zip(
            mailbox.entries(), mailbox.select(Body()), strict=True
        ):
            body = entry.body
            assert body.plain_text == selected.plain_text
            assert body.html == selected.html
            assert body.is_parsed == selected.is_parsed


class TestRepr:
    def test_the_repr_names_the_class_and_its_summary(
        self, mailbox_writer: MailboxWriter
    ) -> None:
        body = only_entry(mailbox_writer, TEXT_MESSAGE).body
        assert repr(body) == 'MessageBody(plain_text=1, html=1, parsed=True)'
