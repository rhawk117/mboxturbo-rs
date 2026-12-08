"""A read after the mbox is truncated names it and dies by SIGBUS; other SIGBUS do not.

Every fault happens in a child interpreter, because a SIGBUS in the test process would end
the whole pytest run.
"""

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(sys.platform == 'win32', reason='SIGBUS is a POSIX signal'),
]

MESSAGES = 200

MBOX = b'From a@example.com Mon Jan  1 00:00:00 2024\nSubject: one\n\nbody\n\n' * MESSAGES

TRUNCATED_READ = """
import faulthandler, os, sys
from mboxturbo import Mailbox

path, order = sys.argv[1], sys.argv[2]
if order == 'before':
    faulthandler.enable()
mailbox = Mailbox(path)
if order == 'after':
    faulthandler.enable()
message = mailbox[len(mailbox) - 1]
os.truncate(path, 0)
message.raw
"""

RAISED = """
import faulthandler, signal, sys
from mboxturbo import Mailbox

faulthandler.enable()
mailbox = Mailbox(sys.argv[1])
signal.raise_signal(signal.SIGBUS)
"""

HOLDING = """
import sys, time
from mboxturbo import Mailbox

mailbox = Mailbox(sys.argv[1])
print('open', flush=True)
time.sleep(60)
"""


@pytest.fixture
def mbox_path(tmp_path: Path) -> Path:
    path = tmp_path / 'inbox.mbox'
    path.write_bytes(MBOX)
    return path


def child_environment() -> dict[str, str]:
    environment = dict(os.environ)
    environment.pop('PYTHONFAULTHANDLER', None)
    return environment


def run_child(script: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - the interpreter running these tests
        [sys.executable, '-c', script, *arguments],
        capture_output=True,
        text=True,
        env=child_environment(),
        timeout=60,
        check=False,
    )


def truncated_line(path: Path) -> str:
    return (
        f'mboxturbo: {path.resolve()} was truncated or could not be read '
        'while it was being read; the process cannot continue\n'
    )


def test_a_truncated_read_with_faulthandler_first_prints_the_line_and_dies_by_sigbus(
    mbox_path: Path,
) -> None:
    child = run_child(TRUNCATED_READ, str(mbox_path), 'before')

    assert child.returncode == -signal.SIGBUS, child.stderr
    assert child.stderr.count(truncated_line(mbox_path)) == 1, child.stderr
    assert 'Fatal Python error: Bus error' in child.stderr, child.stderr


def test_a_truncated_read_with_faulthandler_after_open_prints_the_line_and_dies(
    mbox_path: Path,
) -> None:
    child = run_child(TRUNCATED_READ, str(mbox_path), 'after')

    assert child.returncode == -signal.SIGBUS, child.stderr
    assert child.stderr.count(truncated_line(mbox_path)) == 1, child.stderr


def test_a_raised_sigbus_reaches_faulthandler_without_the_line(mbox_path: Path) -> None:
    child = run_child(RAISED, str(mbox_path))

    assert child.returncode == -signal.SIGBUS, child.stderr
    assert 'Fatal Python error: Bus error' in child.stderr, child.stderr
    assert 'mboxturbo:' not in child.stderr, child.stderr


def test_kill_bus_terminates_a_process_holding_an_open_mailbox(mbox_path: Path) -> None:
    with subprocess.Popen(  # noqa: S603 - the interpreter running these tests
        [sys.executable, '-c', HOLDING, str(mbox_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=child_environment(),
    ) as child:
        assert child.stdout is not None
        assert child.stdout.readline() == 'open\n'
        child.send_signal(signal.SIGBUS)
        _, stderr = child.communicate(timeout=60)

    assert child.returncode == -signal.SIGBUS, stderr
    assert 'mboxturbo:' not in stderr, stderr
