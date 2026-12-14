"""The package namespace re-exports a closed public API, and its protocols and option
dictionaries can be checked at runtime."""

from pathlib import Path
from types import ModuleType

import pyarrow as pa
import pytest

import mboxturbo
from mboxturbo import (
    ArrowBatchLike,
    ArrowSchemaLike,
    ByteSink,
    ColumnSelectionOptions,
    Mailbox,
    MailboxExporter,
    MailboxExporterOptions,
    MboxSelection,
    Message,
    ParquetOptions,
)
from mboxturbo.tests.drafts import MailboxWriter, MessageDraft

pytestmark = pytest.mark.integration


class NullExporter:
    def begin(
        self, _schema: ArrowSchemaLike, _out: ByteSink, _options: object, /
    ) -> None:
        pass

    def write_batch(self, _batch: ArrowBatchLike, _out: ByteSink, /) -> None:
        pass

    def finish(self, _out: ByteSink, /) -> None:
        pass


class NoFinish:
    def begin(
        self, _schema: ArrowSchemaLike, _out: ByteSink, _options: object, /
    ) -> None:
        pass

    def write_batch(self, _batch: ArrowBatchLike, _out: ByteSink, /) -> None:
        pass


class ConformanceProbe(NullExporter):
    def __init__(self) -> None:
        self.checks: dict[str, bool] = {}

    def begin(self, schema: ArrowSchemaLike, out: ByteSink, _options: object, /) -> None:
        self.checks['schema'] = isinstance(schema, ArrowSchemaLike)
        self.checks['out'] = isinstance(out, ByteSink)

    def write_batch(self, batch: ArrowBatchLike, _out: ByteSink, /) -> None:
        self.checks['batch'] = isinstance(batch, ArrowBatchLike)


@pytest.fixture
def selection(mailbox_writer: MailboxWriter) -> MboxSelection:
    drafts = [MessageDraft(sender='a@example.com', subject='s', body=['b'])]
    return Mailbox(mailbox_writer.write(drafts)).select(Message().position())


class TestNamespace:
    def test_all_is_a_tuple(self) -> None:
        assert isinstance(mboxturbo.__all__, tuple)

    def test_every_public_attribute_is_listed_in_all(self) -> None:
        public = {
            name
            for name, value in vars(mboxturbo).items()
            if not name.startswith('_') and not isinstance(value, ModuleType)
        }
        assert public == set(mboxturbo.__all__)


class TestProtocols:
    def test_a_duck_typed_exporter_is_a_mailbox_exporter(self) -> None:
        assert isinstance(NullExporter(), MailboxExporter)

    def test_an_object_missing_finish_is_not_a_mailbox_exporter(self) -> None:
        assert not isinstance(NoFinish(), MailboxExporter)

    def test_the_driver_hands_the_exporter_protocol_conforming_objects(
        self, selection: MboxSelection, tmp_path: Path
    ) -> None:
        probe = ConformanceProbe()
        selection.use_exporter(probe, MailboxExporterOptions(tmp_path / 'out'))
        assert probe.checks == {'schema': True, 'out': True, 'batch': True}

    def test_pyarrow_objects_satisfy_the_arrow_protocols(self) -> None:
        batch = pa.record_batch({'position': [0]})
        assert isinstance(batch.schema, ArrowSchemaLike)
        assert isinstance(batch, ArrowBatchLike)


class TestOptionKeys:
    def test_every_parquet_option_is_optional_and_read_only(self) -> None:
        keys = {'compression'}
        assert (
            ParquetOptions.__required_keys__,
            ParquetOptions.__optional_keys__,
            ParquetOptions.__readonly_keys__,
        ) == (frozenset(), keys, keys)

    def test_every_selection_option_is_optional_and_read_only(self) -> None:
        keys = {'batch_size', 'trusted_relays'}
        assert (
            ColumnSelectionOptions.__required_keys__,
            ColumnSelectionOptions.__optional_keys__,
            ColumnSelectionOptions.__readonly_keys__,
        ) == (frozenset(), keys, keys)


class TestSelectors:
    def test_the_selector_classes_are_exported(self) -> None:
        names = {'Attachment', 'Body', 'Header', 'Message', 'Security', 'Selector'}
        assert names <= set(mboxturbo.__all__)
