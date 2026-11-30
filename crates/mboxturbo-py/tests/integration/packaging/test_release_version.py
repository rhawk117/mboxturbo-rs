"""Release script: the PEP 440 to SemVer mapping that aligns Cargo and Python."""

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

REPOSITORY_ROOT = Path(__file__).resolve().parents[5]

SOURCE_AND_CALL = (
    'source scripts/log.sh && source .github/scripts/release.sh && cargo_version_for "$1"'
)
BASH = shutil.which('bash') or 'bash'


def cargo_version_for(pep440_version: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [BASH, '-c', SOURCE_AND_CALL, 'bash', pep440_version],
        cwd=REPOSITORY_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ('pep440_version', 'cargo_version'),
    [
        ('0.1.0', '0.1.0'),
        ('0.1.0a1', '0.1.0-alpha.1'),
        ('0.1.0b2', '0.1.0-beta.2'),
        ('0.1.0rc3', '0.1.0-rc.3'),
    ],
)
def test_cargo_version_for_maps_pep440_to_semver(
    pep440_version: str, cargo_version: str
) -> None:
    result = cargo_version_for(pep440_version)

    assert result.returncode == 0
    assert result.stdout == f'{cargo_version}\n'


@pytest.mark.parametrize('pep440_version', ['0.1.0.post1', '0.1.0.dev1'])
def test_cargo_version_for_rejects_versions_without_a_semver_form(
    pep440_version: str,
) -> None:
    result = cargo_version_for(pep440_version)

    assert result.returncode != 0
