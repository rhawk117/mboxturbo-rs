"""The SOC guide's examples run, its columns exist, and the public API is documented."""

import re
from pathlib import Path

import pytest

import mboxturbo
from mboxturbo import Mailbox, Security
from mboxturbo.tests.drafts import MailboxWriter, MessageDraft

pytestmark = pytest.mark.integration

REPOSITORY = Path(__file__).resolve().parents[5]
GUIDE = REPOSITORY / 'docs' / 'soc-guide.md'
PYTHON_BLOCK = re.compile(r'^```python\n(.*?)^```$', re.MULTILINE | re.DOTALL)
GUIDE_COLUMNS = (
    'auth_results',
    'arc_sets',
    'dkim_signatures',
    'received_hops',
    'received_spf_parsed',
    'microsoft_antispam',
    'verdict_dmarc',
    'verdict_spf',
    'verdict_dkim',
    'verdict_compauth',
)


@pytest.fixture
def mailbox(mailbox_writer: MailboxWriter) -> Mailbox:
    drafts = [MessageDraft(sender='a@example.com', subject='s', body=['b'])]
    return Mailbox(mailbox_writer.write(drafts))


def triage_names(mailbox: Mailbox) -> list[str]:
    return mailbox.select(*Security.triage()).columns


class TestGuide:
    def test_every_python_block_runs_in_order(self) -> None:
        blocks = PYTHON_BLOCK.findall(GUIDE.read_text())
        assert blocks
        namespace: dict[str, object] = {'__name__': 'soc_guide'}
        for block in blocks:
            # Runs only the fenced Python blocks of the repo's own docs/soc-guide.md.
            exec(compile(block, str(GUIDE), 'exec'), namespace)  # noqa: S102

    @pytest.mark.parametrize('column', GUIDE_COLUMNS)
    def test_the_guide_names_each_structured_column(self, column: str) -> None:
        assert f'`{column}`' in GUIDE.read_text()

    def test_the_guide_lists_every_column_triage_adds_to_the_defaults(
        self, mailbox: Mailbox
    ) -> None:
        added = set(triage_names(mailbox)) - set(mailbox.select().columns)
        assert added == set(GUIDE_COLUMNS)


class TestSecurityColumns:
    def test_triage_keeps_the_defaults_and_adds_the_guide_columns(
        self, mailbox: Mailbox
    ) -> None:
        assert len(triage_names(mailbox)) == len(mailbox.select().columns) + len(
            GUIDE_COLUMNS
        )


def documented(owner: object, names: list[str]) -> list[str]:
    return [
        name
        for name in names
        if not (getattr(getattr(owner, name), '__doc__', None) or '').strip()
    ]


class TestDocstrings:
    @pytest.mark.parametrize(
        'name',
        [
            'TrustedRelays',
            'ColumnSelectionOptions',
            'CancelToken',
            'Cancelled',
            'MboxSelection',
            'DatetimeRange',
            'Positions',
            'MailboxExporterOptions',
            'ParquetExporter',
            'MailboxExporter',
            'index_mbox_file',
            'disable_memory_leak_warnings',
        ],
    )
    def test_public_names_have_a_docstring(self, name: str) -> None:
        assert documented(mboxturbo, [name]) == []

    @pytest.mark.parametrize(
        ('name', 'methods'),
        [
            ('CancelToken', ['cancel', 'is_cancelled']),
            (
                'MboxSelection',
                [
                    'use_exporter',
                    'filter_messages',
                    'columns',
                    'excluded_undated',
                    'options',
                    'batch_size',
                    'trusted_relays',
                ],
            ),
            ('MailboxExporter', ['begin', 'write_batch', 'finish']),
            ('Mailbox', ['select', 'index', 'count', '__reversed__', '__contains__']),
            (
                'MailboxExporterOptions',
                ['path', 'overwrite', 'progress', 'cancel', 'extra'],
            ),
        ],
    )
    def test_public_methods_have_a_docstring(self, name: str, methods: list[str]) -> None:
        assert documented(getattr(mboxturbo, name), methods) == []
