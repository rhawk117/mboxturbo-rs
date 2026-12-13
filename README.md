# mboxturbo

Rust rewrite of [MboxTurbo](https://github.com/rhawk117/mboxturbo): offset-indexed random access, parallel indexing and Rust-parsed messages for large mbox files, with Python bindings.

| Crate | What it is |
|---|---|
| `crates/mboxturbo` | Pure Rust core: mmap, SIMD `From ` scan split across rayon threads, fingerprinted, block-verified index mapped beside the mbox, zero-copy two-tier lazy parsing via `mail-parser`, and a columnar pipeline into Arrow batches and Parquet |
| `crates/mboxturbo-headers` | Total, panic-free parsers for email header values (`Date`, `Received`, `Authentication-Results`, `ARC-*`, `DKIM-Signature`, `Received-SPF`, `X-Microsoft-Antispam`, RFC 2047 encoded words) that report malformed input as issues, never as a panic or an error |
| `crates/mboxturbo-cli` | The `mboxturbo` command-line exporter for large mbox files; see [its README](crates/mboxturbo-cli/README.md) |
| `crates/mboxturbo-py` | Thin PyO3 layer (`import mboxturbo`), CPython 3.14 and free-threaded 3.14t |

## Python

`select()` is the fast way to read mail. You name what you want from each message, and the Rust side reads only that. `MboxEntry` is the convenience for whole messages: every header, body and attachment, one object each.

```python
from mboxturbo import Body, Header, Mailbox

with Mailbox('inbox.mbox', index='inbox.mbxidx') as mailbox:
    print(len(mailbox))

    rows = mailbox.select(Header('Subject'), Header('From').addresses(), Body().text())
    for subject, senders, text in rows:
        print(subject, senders, len(text or ''))
```

A row is a tuple with one value per selector, in the order given. A type checker knows the type of each value for up to eight selectors; for a list of selectors built at run time it knows the union of their types. `Header(..)`, `Body()`, `Attachment()`, `Message()` and `Security()` make the selectors; the table under "Pipeline" lists them.

Looping gives one row at a time. `batches(n)` gives lists of `n` rows, `entries()` gives the same messages as whole `MboxEntry` objects, and Arrow consumers read the selection directly (see "Pipeline"). A filter narrows any of them:

```python
from datetime import UTC, datetime

from mboxturbo import Attachment, DatetimeRange, Header, Mailbox

with Mailbox('inbox.mbox') as mailbox:
    selection = mailbox.select(Header('Subject'), Header('Date').date())

    for rows in selection.batches(1_000):
        print(len(rows), rows[0])

    january = selection.filter_messages(
        DatetimeRange(datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 2, 1, tzinfo=UTC))
    )
    print(january.messages, [entry.position for entry in january.entries()])

    for (attachments,) in mailbox.select(Attachment()):
        for attachment in attachments:
            data = attachment.data
```

Entries are for code that wants the whole message:

```python
from mboxturbo import Mailbox

with Mailbox('inbox.mbox') as mailbox:
    last = mailbox[-1]
    print(last.position, last.headers.subject, last.headers.from_)

    for entry in mailbox:
        hops = entry.headers.get_all('Received')
        texts = entry.body.plain_text
        payloads = [attachment.data for attachment in entry.attachments]

    for group in mailbox.entries().batches(100):
        print(len(group))

    message = last.to_email_message()

print(last.headers.subject)
```

What each costs, in microseconds per message:

| Read | `select()` loop | loop over entries |
| --- | --- | --- |
| subject | 0.33 | 5.8 |
| six headers | 0.68 | 6.4 |
| six headers and plain text | 2.7 | 7.2 |
| text and HTML | 6.0 | 11.0 |
| attachments | 2.9 | 9.4 |

These were measured with one Python thread looping over 8,000 generated messages of about 11 KB, each with 6 KB of plain text and one 3 KB attachment, page cache warm, release build, 12 cores, as the median of 12 rounds. The text and HTML row includes converting the text to HTML. An entry copies and parses the whole mail before any field is read, so even a loop that reads only the subject pays for all of it. Large attachments widen that gap: with one 100 KB attachment in each message, the subject costs 1.4 microseconds from a row and 21 from an entry, and the attachments 26 and 35.

- Without `index=`, the index is saved beside the mailbox as `<mailbox path>.mbxidx` (`inbox.mbox` gets `inbox.mbox.mbxidx`) and reused while it matches. Anyone who can write the mailbox's directory controls that path, so the file is trusted only when it is a regular file owned by the mailbox's owner: a symlink, FIFO or foreign-owned file is never mapped and is replaced by a rebuilt index. A directory that cannot be written leaves nothing behind and the index stays in memory.
- `index=` names the cache file explicitly: reused while it matches the mailbox, rebuilt and rewritten when missing, stale or written by an earlier index format, and `CorruptIndexError` (file left untouched) when its header is damaged.
- The index is mapped rather than loaded: each block is verified on first use, and a damaged block triggers a rescan and a rewrite instead of an error.
- Rows hold only what the selectors name, and they stay usable after `close()`. Selector rows read ahead in parallel with the interpreter released. Loop over rows by default. `batches(n)` is for code that wants groups, and its iterator can be shared between threads: each `next` claims a distinct run of rows.
- `Body()` holds both the text and the HTML and converts the one that is missing, so `Body().text()` is cheaper in time (2.7 microseconds against 5.4) and takes half the memory when only text is needed.
- `Header('From').addresses()` gives the address strings only, and `None` for a name without an address (`MAILER-DAEMON`). `entry.headers.from_` gives `Address` objects with display names.
- A row with whole attachments holds every attachment of its message. A batch of `select(Attachment())` rows holds every file in it at once, so loop over them, or use batches of 16 or fewer.
- Entries: loop unless you need groups. `entries().batches(n)` and slices under 256 messages are read on the calling thread, and those of 256 or more in parallel. A batch is not a way to go faster: on large mail it costs up to 1.7 times the loop, because it holds every mail of the batch at once.
- An entry holds a full copy of its mail, so a list or a slice of entries (`list(mailbox)` or `mailbox[:1000]`) holds full copies of every mail in it. Use `select()` or loop on large files.
- Attachment data of an entry is decoded on each read of `attachment.data`, so keep it in a variable. `entries().eager_load_attachments()` decodes while reading and pays only when the data is read more than once. Keeping `raw_bytes` holds the raw mail twice. `entry.headers` and `entry.body` share the entry's data, so keeping them keeps the whole entry.
- `entry.headers.get` and `get_all` return raw, unfolded values; encoded words stay as written. `headers.subject` and the address properties are decoded. `to_email_message()` hands the raw bytes to `email.message_from_bytes` for code that needs `EmailMessage`.
- A message the parser cannot handle, including input that makes the parser panic, never raises: `entry.body.is_parsed` is `False` and both body lists are empty. `Received` headers are kept raw, and numeric `Date` zones past twelve hours (`+1300`, `+1400`) are read from the header itself rather than from the parsed zone.
- Entries, rows and their values outlive `close()`. Iterators, `MboxEntries` objects, selections and Arrow streams keep the file mapped and locked until they are dropped, so `close()` frees nothing while one is alive.
- Parallel work uses a thread pool that does not survive `os.fork()`; use the `forkserver` (the 3.14 default) or `spawn` start method.

## Pipeline: Arrow and Parquet

```python
from datetime import UTC, datetime

import pyarrow as pa
import polars as pl

from mboxturbo import (
    Attachment,
    DatetimeRange,
    Header,
    Mailbox,
    MailboxExporterOptions,
    ParquetExporter,
)

with Mailbox('inbox.mbox') as mailbox:
    selection = mailbox.select(
        Header('From').addresses(),
        Header('Subject'),
        Header('Date').date(),
        Header('Received').all(),
        Attachment().sha256(),
    )
    table = pa.table(selection)
    frame = pl.DataFrame(selection)
    selection.use_exporter(
        ParquetExporter,
        MailboxExporterOptions('inbox.parquet', extra={'compression': 'zstd'}),
    )

    january = selection.filter_messages(
        DatetimeRange(datetime(2024, 1, 1, tzinfo=UTC), datetime(2024, 2, 1, tzinfo=UTC))
    )
    print(january.messages)
```

- `select` returns a reusable selection that any Arrow consumer reads through `__arrow_c_stream__` (verified with pyarrow 26, polars 2.1, DuckDB 2.0, and pandas 3.1 through `DataFrame.from_arrow`). Every read extracts in parallel in Rust, and an Arrow read creates no Python object per message (looping over rows does). DuckDB reads a selection by its variable name: `duckdb.sql('select subject, len(received) as hops from selection')`.
- Parsing follows the selectors: `Message().position()`, `.offset()` and `.size()` read only the index, header selectors run a header-only parser that skips every header no selector needs, and only `Body()` and `Attachment()` selectors pay for the full MIME parse.
- `select(*selectors)` reads what the selectors name, in the order given, and `select()` with none reads the default columns. Every selector gives one Arrow column, named in the last column below. A header outside the table keeps the name as written: `Header('X-Mailer').all()` is the column `header:X-Mailer`, holding every value of that header. An argument that is not a selector, such as a list or a string, raises `TypeError` that shows the call to write.

  | Selector | What it reads | Arrow name |
  | --- | --- | --- |
  | `Message().position()` | the index | `position` (default) |
  | `Message().offset()` | the index | `offset` (default) |
  | `Message().size()` | the index | `size` (default) |
  | `Message().raw()` | the stored bytes, as LargeBinary | `raw` |
  | `Header('From').addresses()` | headers only | `from` (default) |
  | `Header('To').addresses()` | headers only | `to` (default) |
  | `Header('Cc').addresses()` | headers only | `cc` (default) |
  | `Header('Reply-To').addresses()` | headers only | `reply_to` (default) |
  | `Header('Subject')` | headers only | `subject` (default) |
  | `Header('Date').date()` | headers only, UTC with microseconds | `date` (default) |
  | `Header('Date').utc_offset()` | headers only | `date_offset_minutes` (default) |
  | `Header('Message-ID').message_id()` | headers only | `message_id` (default) |
  | `Header('Received').all()` | headers only | `received` (default) |
  | `Header('Authentication-Results').all()` | headers only | `authentication_results` (default) |
  | `Header('Received-SPF').all()` | headers only | `received_spf` (default) |
  | `Header('DKIM-Signature').all()` | headers only | `dkim_signature` (default) |
  | `Header('Return-Path')` | headers only | `return_path` (default) |
  | `Security().auth_results()` | headers only | `auth_results` |
  | `Security().arc_sets()` | headers only | `arc_sets` |
  | `Security().dkim_signatures()` | headers only | `dkim_signatures` |
  | `Security().received_hops()` | headers only | `received_hops` |
  | `Security().received_spf()` | headers only | `received_spf_parsed` |
  | `Security().microsoft_antispam()` | headers only | `microsoft_antispam` |
  | `Security().dmarc()` | headers only, needs `TrustedRelays` | `verdict_dmarc` |
  | `Security().spf()` | headers only, needs `TrustedRelays` | `verdict_spf` |
  | `Security().dkim()` | headers only, needs `TrustedRelays` | `verdict_dkim` |
  | `Security().compauth()` | headers only, needs `TrustedRelays` | `verdict_compauth` |
  | `Body()` | the full MIME parse | `body` |
  | `Body().text()` | the full MIME parse | `text` |
  | `Body().html()` | the full MIME parse | `html` |
  | `Attachment()` | the full MIME parse | `attachments` |
  | `Attachment().names()` | the full MIME parse | `attachment_names` |
  | `Attachment().types()` | the full MIME parse | `attachment_types` |
  | `Attachment().sizes()` | the full MIME parse | `attachment_sizes` |
  | `Attachment().sha256()` | the full MIME parse | `attachment_sha256` |
  | `Attachment().inline()` | the full MIME parse | `inline_parts` |
  | `Attachment().inline().names()` | the full MIME parse | `inline_part_names` |
  | `Attachment().inline().types()` | the full MIME parse | `inline_part_types` |
  | `Attachment().inline().sizes()` | the full MIME parse | `inline_part_sizes` |
  | `Attachment().inline().sha256()` | the full MIME parse | `inline_part_sha256` |

  The rows marked default are what `select()` reads with no argument: every column that needs only the index or the headers. `select(*Security.triage())` reads the defaults plus every `Security` selector in the table; [docs/soc-guide.md](docs/soc-guide.md) describes those.
- `select(*selectors, options=ColumnSelectionOptions(batch_size=, trusted_relays=))` picks the columns; `.batch_size(n)` and `.trusted_relays(TrustedRelays(...))` on the selection set the same values. `MboxSelection.filter_messages(DatetimeRange(since, until), Positions([...]))` returns a new, narrower selection: `DatetimeRange` takes timezone-aware datetimes (`since <= date < until` on the index date, so an undated message is dropped once either is given), and filters of one kind intersect.
- `use_exporter(ParquetExporter, MailboxExporterOptions(path, ...))` writes atomically while the next batches are extracted on other threads; `extra={'compression': ...}` is `zstd` (default, level 1), `snappy` or `none`. An existing file raises `FileExistsError` unless `overwrite=True`. Any object with `begin(schema, out, extra)`, `write_batch(batch, out)` and `finish(out)` works as an exporter too, passed as an instance or a class.
- `Mailbox` is a `collections.abc.Sequence` of `MboxEntry` (entries compare by raw bytes). Use it with `with` or call `close()`: one garbage-collected while still open raises `ResourceWarning`, which `disable_memory_leak_warnings()` turns off. `index_mbox_file(path, dest=None, /)` writes the index file without keeping a mailbox open.

## Command line

`crates/mboxturbo-cli` builds the `mboxturbo` binary (`mboxturbo[cli]` on the Python side). It has three subcommands: `export` writes selected messages and columns to a file, a directory or standard output, `info` prints the message count and the earliest and latest dates, and `show` writes one message's stored bytes. `export --format` takes `csv`, `jsonl`, `arrow` (Arrow IPC), `parquet`, `mbox` and `eml`; `csv`, `jsonl`, `arrow` and `mbox` can stream to standard output with `-o -`, while `parquet` and `eml` (one file per message in a directory) cannot. `--since` and `--until` bound the dates and `--json` writes an event stream. Flags, formats and exit codes are in the [CLI README](crates/mboxturbo-cli/README.md); the structured columns are in the [SOC guide](docs/soc-guide.md).

## Rust

```rust
use rayon::prelude::*; // `par_iter` returns a rayon iterator

// SAFETY: neither file is written or truncated while the mailbox lives.
let mailbox = unsafe { mboxturbo::Mailbox::open_cached("inbox.mbox", "inbox.mbxidx") }?;
let total_bytes: usize = mailbox.par_iter().map(<[u8]>::len).sum();
let message = mailbox.message(0).expect("non-empty");
let received: Vec<_> = message.header_values("Received").collect();
```

`Mailbox::open` keeps the index beside the mailbox by default; `MailboxBuilder` picks the policy (`IndexPolicy::Sidecar`, `Path` or `Memory`) and the block size. `Mailbox::date` and `MessageIndexView::date` (from `Mailbox::message_index()`) return `None` for a message without a parsable `Date` header; a real epoch date is `Some(0)`.

A date window is a `DateBounds` in unix seconds, `since` inclusive and `until` exclusive. `Mailbox::date_range(bounds)` returns the positions inside it and the count of undated messages (which no bound admits), and `Narrowing::dates(bounds)` applies the same window to a narrowing. The export sinks (`CsvExporter`, `JsonlExporter`, `IpcExporter`, `ParquetExporter`, `MboxExporter`, `EmlExporter`) run through `Export`:

```rust
use mboxturbo::{
    Column, Compression, DateBounds, Destination, Export, Mailbox, ParquetExporter, Pipeline,
};

// SAFETY: inbox.mbox and its index are not written or truncated while the mailbox lives.
let mailbox = unsafe { Mailbox::open("inbox.mbox") }?;
let january = DateBounds::new(Some(1_704_067_200), Some(1_706_745_600));
let range = mailbox.date_range(january);
let pipeline = Pipeline::new(Column::defaults(), 8192);
let mut exporter = ParquetExporter::new(Compression::Zstd).batch_aligned_row_groups(8192);
let summary = Export::new(&mailbox, &pipeline, Destination::File("inbox.parquet".into()))
    .selection(range.into())
    .commit(&mut exporter)?;
```

`batch_aligned_row_groups` sizes a row group as 16 batches, so it closes on a batch boundary.

By default an opened mailbox checks each span its index stores against the mapped bytes before handing it out (`BoundaryCheck::Verified`), and a mismatch rebuilds the index. `MailboxBuilder::boundary_check(BoundaryCheck::Trusted)` skips that check, which suits a static archive; if the mailbox is rewritten in place while its index is kept, it returns stale slices with no error.

## Benchmarks

2.23 GB synthetic mbox, 50,000 messages (15% with base64 attachments up to 400 KB), page cache warm, 2 cores, CPython 3.14.

| Operation | Python MboxTurbo | mboxturbo | Speedup |
|---|---|---|---|
| Build index | 3.94 s | 0.18 s | 22x |
| Open with a saved index | unvalidated import | < 1 ms, validated | |
| Iterate raw bytes | 0.94 s | 0.25 s | 3.8x |
| 10k random reads | 0.100 s | 0.066 s | 1.5x |

The index scan runs at about 18 GB/s on two threads from a warm cache. Cold, a buffered `read()` scan beat mmap by about 38% in testing; the mmap path is kept because it is about 80% faster warm and a saved index skips the scan entirely.

## Development

The workspace denies warnings, clippy `all`, `pedantic`, `nursery` and `cargo`, and the whole `restriction` group except the lints that contradict another lint or a convention in `.claude/rules/rust/` (each listed with its reason in `Cargo.toml`). `clippy.toml` holds ruff-parity thresholds and the banned methods; `prek.toml` wires every check. `unsafe` is denied except for the single read-only mmap call in `crates/mboxturbo/src/mapping.rs` and one Win32 FFI call (`GenerateConsoleCtrlEvent`) in the CLI's `crates/mboxturbo-cli/tests/console_signals.rs`.

```sh
cargo fmt --check
cargo clippy --workspace --all-targets
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --workspace
cargo test --workspace

uv sync
uv run prek install          # pre-commit, commit-msg and pre-push hooks
uv run prek run --all-files  # every lint: rustfmt, clippy, rustdoc, cargo-deny, ruff, ty, typos, taplo...
uv run pytest
UV_PROJECT_ENVIRONMENT=.venv-ft uv sync -p 3.14t --no-group polars
UV_PROJECT_ENVIRONMENT=.venv-ft uv run -p 3.14t --no-group polars pytest
```

## CI and releases

Workflows follow the same shape as `mightymodels`:
- `ci.yml` runs on pull requests to `main` and as a reusable workflow. Lint: `uv run prek run --all-files` (rustfmt, clippy, rustdoc, cargo-deny, cargo-machete, ruff, ty, typos, taplo, shellcheck, actionlint, zizmor). Rust: `cargo test --workspace` and a dry-run package of `mboxturbo-headers`. Python on 3.14 and 3.14t: pytest, plus a `pysentry` audit. CLI: `CLI Extra Install` builds the wheels, installs `mboxturbo[cli]` from them and runs the installed binary, and `CLI Tests` runs `cargo test -p mboxturbo-cli` on Ubuntu, macOS and Windows. It also runs the labeler and the workflow narrator.
- `cd.yml` (Release) is a manual dispatch from `main` with `recover`, `alpha`, `patch`, `minor` or `major`. It runs CI, then `.github/scripts/release.sh` bumps `pyproject.toml` (the version source of truth) and syncs the Cargo workspace version and both lockfiles. Cargo gets the SemVer form of the PEP 440 version, for example `0.1.0-alpha.1` for `0.1.0a1`. It commits, tags and pushes atomically, then builds abi-specific wheels for CPython 3.14 and 3.14t on Linux x86_64/aarch64, macOS arm64/x86_64 and Windows x64, plus the `mboxturbo-cli` wheel and an sdist of `mboxturbo`. The `publish-pypi` job publishes them to PyPI, then the `publish-crates` job publishes `mboxturbo-headers` and `mboxturbo` to crates.io. Both jobs skip a version that is already published. The wheels are also attached to the GitHub Release.
- `weekly-security-scan.yml` audits the uv lockfile with `pysentry` and Cargo dependencies against RustSec, then opens or updates a tracking issue.

Before the first release:
1. Set the repository variable `UV_VERSION`.
2. Push the bootstrap tag. `release.sh` requires the previous release's tag:

```sh
git tag -a v0.1.0 -m "Release v0.1.0" && git push origin v0.1.0
```

Before the first publish, the owner sets up PyPI and crates.io once:
1. Create the GitHub environments `pypi` and `crates-io` in the repository settings.
   - Limit the `pypi` environment to deployments from the `main` branch.
   - Limit the `crates-io` environment to deployments from the `main` branch.
   - Optionally add yourself as a required reviewer on each environment.
2. On PyPI, add a pending publisher for `mboxturbo` and another for `mboxturbo-cli`. Use the repository owner and name, workflow `cd.yml` and environment `pypi` for both.
3. Publish `mboxturbo-headers` and then `mboxturbo` to crates.io by hand once, with `cargo publish --package mboxturbo-headers` and then `cargo publish --package mboxturbo`. Publish the version the first Release dispatch will release: the Cargo workspace version (SemVer, for example `0.1.0-alpha.0`) at the commit that dispatch runs from. Run `cargo publish` from a checkout of that commit, so that `publish-crates` finds that version on crates.io and skips it. The first release is a recover dispatch of this hand-set version, so the version published by hand is the one it releases; a bump mode (alpha, patch, minor, major) releases a newly bumped version instead. crates.io trusted publishing can only be set on a crate that already exists.
4. On crates.io, configure trusted publishing for both crates: the repository, workflow `cd.yml` and environment `crates-io`. The workflow then skips the hand-published version and publishes later ones.
