# SOC guide

How to triage a mailbox with mboxturbo: decide which hosts you trust, narrow it by date
and position, pull the parsed authentication columns into Arrow, and
hand the rows to your own writer. Every `python` block below runs in order in one namespace
and is executed by the test suite, so the guide cannot drift from the API. `pyarrow` is
needed for the exporter block.

## A small mailbox

Build an mbox with three messages: one whose own relay vouches for DMARC, one carrying a
forged `Authentication-Results` from a host nobody trusts, and one with no `Date`.

```python
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pyarrow as pa

from mboxturbo import (
    Cancelled,
    CancelToken,
    DatetimeRange,
    Header,
    Mailbox,
    MailboxExporterOptions,
    Message,
    ParquetExporter,
    Positions,
    Security,
    TrustedRelays,
)

work = Path(tempfile.mkdtemp())


def message(subject: str, results: str, date: str | None) -> str:
    lines = ['From sender@example.org Mon Jan  1 00:00:00 2024']
    lines += [f'Authentication-Results: {results}', f'Subject: {subject}']
    lines += [f'Date: {date}'] if date else []
    return '\n'.join([*lines, '', 'body', '', ''])


mbox = work / 'inbox.mbox'
mbox.write_text(
    ''.join([
        message(
            'genuine',
            'mx.example.org; dmarc=pass header.from=example.org',
            'Mon, 01 Jan 2024 00:00:00 +0000',
        ),
        message(
            'forged',
            'evil.example; dmarc=pass header.from=example.org',
            'Tue, 02 Jan 2024 00:00:00 +0000',
        ),
        message('undated', 'mx.example.org; dmarc=fail header.from=example.org', None),
    ])
)
mailbox = Mailbox(mbox)
assert len(mailbox) == 3
```

## Naming your trusted relays

An `Authentication-Results` header is only evidence when a relay you run wrote it, and any
sender can forge one. `TrustedRelays` names the relays whose headers count. An empty
`TrustedRelays()` trusts nothing.

- `hosts`: domains trusted along with their subdomains.
- `ip_ranges`: addresses or CIDR ranges such as `192.0.2.0/24`; a malformed range raises
  `ValueError` naming it and the byte offset.
- `authserv_ids`: the authserv-id an `Authentication-Results` header starts with, matched
  exactly and without regard to case.
- `trust_idless_inside`: Exchange Online writes `Authentication-Results` with no
  authserv-id, so an id cannot vouch for it. With this switch on, such a header is trusted
  only when it sits above the `Received` header of the first external hop, the newest hop
  whose `by` host is trusted and whose sender is not. The sender is judged only by the
  address your relay recorded in the `from` comment (`from name (rdns [address])`), matched
  against `ip_ranges`. The `from` name and a `[address]` word are the HELO the sender typed,
  so they never make it trusted, and a hop that records no address counts as an untrusted
  sender: it can be the boundary, which fails closed. Put the addresses of relays that pass
  mail to each other in `ip_ranges`, not only their names in `hosts`. A header below that
  hop, or in a message with no such hop, was added outside your relays and stays untrusted.
  The switch is off by default and never makes an empty authserv-id a trusted entry.

```python
trust = TrustedRelays(
    hosts=['example.org'],
    ip_ranges=['192.0.2.0/24'],
    authserv_ids=['mx.example.org'],
    trust_idless_inside=True,
)
only_mx = TrustedRelays(authserv_ids=['mx.example.org'])
```

## Structured columns

Pass these selectors to `Mailbox.select`. The default columns leave them out, so name them.

| Selector | Arrow name | Holds |
| --- | --- | --- |
| `Security().auth_results()` | `auth_results` | every `Authentication-Results` header parsed, with a `trusted` flag per header |
| `Security().arc_sets()` | `arc_sets` | the ARC chain grouped into sets by instance |
| `Security().dkim_signatures()` | `dkim_signatures` | every `DKIM-Signature` parsed |
| `Security().received_hops()` | `received_hops` | the `Received` chain parsed, marking the first external hop |
| `Security().received_spf()` | `received_spf_parsed` | `Received-SPF` parsed |
| `Security().microsoft_antispam()` | `microsoft_antispam` | the Microsoft anti-spam headers parsed |

The `trusted` flags and the verdict columns below need `TrustedRelays`; without them the flags
are null.

The verdict selectors `Security().dmarc()`, `.spf()`, `.dkim()` and `.compauth()` give the
columns `verdict_dmarc`, `verdict_spf`, `verdict_dkim` and `verdict_compauth`, each holding one
result word (`pass`, `fail`, `none` ...). They are null without `TrustedRelays`, and null when no trusted header carries that method, so a forged header
never sets a verdict.

`select(*Security.triage())` reads the default columns plus every structured and verdict column
in one call:

```python
table = pa.table(mailbox.select(*Security.triage()).trusted_relays(only_mx))
assert table.column('verdict_dmarc').to_pylist() == ['pass', None, 'fail']
untrusted = pa.table(mailbox.select(Security().dmarc()))
assert untrusted.column('verdict_dmarc').to_pylist() == [None, None, None]
```

## Selecting rows

`select(*selectors, options=)` picks the columns; `options` is a `ColumnSelectionOptions`
dict with `batch_size` and `trusted_relays`. The selection's `.batch_size(n)` and
`.trusted_relays(relays)` methods set the same values and return a new selection, and
`.options` reads them back. `MboxSelection.filter_messages(*filters)` returns a new
selection keeping only the rows every filter admits, so calls chain. The trusted relays
change only the verdict and trusted columns, never the rows.
`filter_messages` takes two kinds of filter:

- `Positions([...])`: message numbers; sorted and deduplicated, and a position past the
  end raises `MboxTurboError` when the filter is applied.
- `DatetimeRange(since, until)`: keeps `since <= date < until` on the index date; both
  must be timezone-aware. A message with no usable date is dropped, and
  `MboxSelection.excluded_undated` counts the undated messages the date filters
  dropped.

Filters of one kind intersect.

To keep messages by verdict or header, read `Message().position()` next to the selector you
test, build the list from the rows that match, and pass it to `Positions`. Here the list
holds the positions whose DMARC verdict is not null.

```python
verdicts = pa.table(mailbox.select(Message().position(), Security().dmarc()).trusted_relays(only_mx))
keep = [
    position
    for position, verdict in zip(
        verdicts.column('position').to_pylist(),
        verdicts.column('verdict_dmarc').to_pylist(),
        strict=True,
    )
    if verdict is not None
]
assert keep == [0, 2]
selection = (
    mailbox
    .select(Message().position(), Header('Subject'), Security().dmarc())
    .filter_messages(
        DatetimeRange(datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 1, 3, tzinfo=UTC)),
        Positions(keep),
    )
    .trusted_relays(only_mx)
)
assert pa.table(selection).column('subject').to_pylist() == ['genuine']
assert selection.excluded_undated == 1
```

## Parquet export, progress and cancel

`MboxSelection.use_exporter(ParquetExporter, MailboxExporterOptions(path, *, overwrite=, progress=,
cancel=, extra={'compression': ...}))` writes atomically and returns the row count;
`compression` is `'zstd'` (default), `'snappy'` or `'none'`. An existing file raises `FileExistsError` unless
`overwrite=True`. The GIL is released while exporting. `progress(done, total)` runs after
each written batch.

Ctrl-C, `CancelToken.cancel()` from another thread, or a `progress` callback that raises
stops the export after its current batch, leaves no file and raises `Cancelled` caused by
the interrupt or by the callback's exception. A Ctrl-C or a raising callback cancels the
`CancelToken` you passed for good, so make a fresh token for every export instead of
reusing one.

```python
seen: list[tuple[int, int]] = []
target = work / 'hunt.parquet'
assert (
    mailbox.select(*Security.triage(), options={'trusted_relays': only_mx}).use_exporter(
        ParquetExporter,
        MailboxExporterOptions(
            target, progress=lambda done, total: seen.append((done, total))
        ),
    )
    == 3
)
assert seen[-1] == (3, 3)


def stop(done: int, total: int) -> None:
    raise RuntimeError('stop')


token = CancelToken()
try:
    mailbox.select(Message().position()).use_exporter(
        ParquetExporter,
        MailboxExporterOptions(work / 'cut.parquet', progress=stop, cancel=token),
    )
except Cancelled as error:
    assert isinstance(error.__cause__, RuntimeError)
assert token.is_cancelled
assert not (work / 'cut.parquet').exists()
```

## A Python exporter

`MboxSelection.use_exporter(exporter, options)` also runs any object with three methods (pass
an instance, or a class it calls with no arguments) and returns the row count.
`begin(schema, out, extra)` runs once, with `options.extra`, `write_batch(batch,
out)` once per batch and `finish(out)` once after the last; nothing reaches `path` unless
`finish` returns, and an exception from the exporter is raised as is after the staged
output is discarded. `schema` and `batch` expose the Arrow PyCapsule interface, so
`pyarrow.schema(schema)` and `pyarrow.record_batch(batch)` import them without a copy.

Its optional `kind` attribute picks what `out` is: `'file'` (the default) gives an object
with `write(data)` whose bytes become the target file, and `'directory'` gives the staging
`pathlib.Path` that becomes the target directory.

The example exports the messages in `keep`, the positions chosen by DMARC verdict in
[Selecting rows](#selecting-rows).

```python
class LineExporter:
    kind = 'file'

    def begin(self, schema, out, extra, /):
        out.write(extra['separator'].join(pa.schema(schema).names).encode() + b'\n')

    def write_batch(self, batch, out, /):
        for row in pa.record_batch(batch).to_pylist():
            out.write(','.join(map(str, row.values())).encode() + b'\n')

    def finish(self, out, /):
        out.write(b'# end\n')


report = work / 'report.csv'
rows = (
    mailbox
    .select(Header('Subject'), Security().dmarc())
    .trusted_relays(only_mx)
    .filter_messages(
        Positions(keep),
    )
    .use_exporter(LineExporter, MailboxExporterOptions(report, extra={'separator': ','}))
)
assert rows == 2
assert report.read_text() == 'subject,verdict_dmarc\ngenuine,pass\nundated,fail\n# end\n'
```
