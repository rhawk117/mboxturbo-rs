"""Locate the mboxturbo command-line executable installed by the cli extra."""

import os
import sysconfig
from collections.abc import Sequence
from pathlib import Path

from mboxturbo._core import MboxTurboError

_EXECUTABLE = 'mboxturbo' + (sysconfig.get_config_var('EXE') or '')
_EXECUTABLE_NOT_FOUND_MESSAGE = (
    'The mboxturbo executable was not found after searching the following installation '
    'sites {searched}.\n'
    'You can install the cli by running either `pip install "mboxturbo[cli]"` '
    'or `uv add "mboxturbo[cli]"`.'
)


class MboxTurboBinNotFoundError(FileNotFoundError, MboxTurboError):
    """The mboxturbo executable is not installed in the current environment."""


def _collect_install_sites() -> list[Path]:
    scripts = Path(sysconfig.get_path('scripts'))
    user_schemes = dict.fromkeys((
        f'{os.name}_user',
        sysconfig.get_preferred_scheme('user'),
    ))
    candidates = [
        scripts,
        *(Path(sysconfig.get_path('scripts', scheme)) for scheme in user_schemes),
        Path(__file__).resolve().parent.parent / scripts.name,
    ]
    return list(dict.fromkeys(candidates))


def _is_mboxturbo_binary(directory: Path) -> bool:
    candidate_bin = directory.joinpath(_EXECUTABLE)
    return candidate_bin.is_file() and os.access(candidate_bin, os.X_OK)


def _executable_missing_exception(sites: Sequence[Path]) -> MboxTurboBinNotFoundError:
    searched = ', '.join(map(str, sites))
    err_message = _EXECUTABLE_NOT_FOUND_MESSAGE.format(searched=searched)
    return MboxTurboBinNotFoundError(err_message)


def find_mboxturbo_binary() -> Path:
    """Return the path of the mboxturbo executable installed in this environment.

    Searches the interpreter's scripts directory, the user scripts directory and the
    scripts directory beside the package for a ``pip install --target`` install. The
    ``PATH`` is not consulted, so the binary always matches this installation.

    Returns
    -------
    pathlib.Path
        The first executable ``mboxturbo`` found, in that search order.

    Raises
    ------
    MboxTurboBinNotFoundError
        When no directory holds the executable; the message lists every directory
        searched. Install it with ``pip install "mboxturbo[cli]"``.
    """
    installation_sites = _collect_install_sites()
    candidates = filter(_is_mboxturbo_binary, installation_sites)

    if not (install_site := next(candidates, None)):
        raise _executable_missing_exception(installation_sites)

    return install_site.joinpath(_EXECUTABLE)
