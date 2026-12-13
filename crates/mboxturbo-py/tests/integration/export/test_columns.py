"""``Column`` members, their named groups, and ``Mailbox.select`` taking them."""

import pytest

from mboxturbo import Column, Mailbox, MboxSelection
from mboxturbo.tests.drafts import MailboxWriter, MessageDraft

pytestmark = pytest.mark.integration


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Mailbox:
    drafts = [MessageDraft(sender='a@example.com', subject='s', body=['b'])]
    return Mailbox(mailbox_writer.write(drafts))


def names(columns: tuple[Column, ...]) -> list[str]:
    return [column.value for column in columns]


class TestGroups:
    def test_defaults_body_and_opt_in_partition_all(self) -> None:
        groups = [set(Column.defaults()), set(Column.body()), set(Column.opt_in())]
        assert sum(map(len, groups)) == len(set().union(*groups)) == len(Column.all())

    def test_every_group_keeps_catalogue_order(self) -> None:
        order = Column.all()
        for group in (Column.defaults(), Column.body(), Column.opt_in()):
            assert [column for column in order if column in group] == list(group)

    def test_raw_is_opt_in_and_never_a_default(self) -> None:
        assert Column.RAW in Column.opt_in()
        assert Column.RAW not in Column.defaults()

    def test_security_is_the_defaults_and_every_opt_in_column_but_raw(self) -> None:
        wanted = (set(Column.defaults()) | set(Column.opt_in())) - {Column.RAW}
        assert Column.security() == tuple(
            column for column in Column.all() if column in wanted
        )

    def test_body_holds_the_columns_that_need_the_mime_parse(self) -> None:
        assert names(Column.body()) == [
            'text',
            'html',
            'body',
            'attachment_names',
            'attachment_types',
            'attachment_sizes',
            'attachment_sha256',
            'attachments',
            'inline_parts',
            'inline_part_names',
            'inline_part_types',
            'inline_part_sizes',
            'inline_part_sha256',
        ]


class TestMembers:
    def test_str_and_value_are_the_catalogue_name(self) -> None:
        assert (str(Column.VERDICT_DMARC), Column.VERDICT_DMARC.value) == (
            'verdict_dmarc',
            'verdict_dmarc',
        )

    def test_a_member_from_a_group_equals_and_hashes_like_the_attribute(self) -> None:
        assert {Column.SUBJECT, *Column.defaults()} == set(Column.defaults())

    def test_a_member_is_not_equal_to_its_name(self) -> None:
        assert Column.SUBJECT != 'subject'

    def test_it_cannot_be_constructed(self) -> None:
        with pytest.raises(TypeError):
            Column()


class TestSelect:
    def test_members_strings_and_header_columns_mix(self, mailbox: Mailbox) -> None:
        selection = mailbox.select([Column.SUBJECT, 'from', 'header:X-Mailer'])
        assert selection.columns == ['subject', 'from', 'header:X-Mailer']

    def test_no_columns_selects_the_defaults(self, mailbox: Mailbox) -> None:
        assert mailbox.select().columns == names(Column.defaults())

    def test_a_group_tuple_is_accepted(self, mailbox: Mailbox) -> None:
        selection: MboxSelection = mailbox.select(Column.body())
        assert selection.columns == names(Column.body())

    def test_a_column_of_another_type_is_a_type_error(self, mailbox: Mailbox) -> None:
        with pytest.raises(TypeError):
            mailbox.select([1])  # ty: ignore[invalid-argument-type]
