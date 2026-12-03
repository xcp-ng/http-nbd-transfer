# Copyright (C) 2022  Vates SAS
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.

from functools import lru_cache
from pathlib import Path
import re

from http_nbd_transfer.version import (
    is_matching_version,
    parse_version,
    Version,
    VersionOperator,
)

from http_nbd_transfer.typing import (
    Dict,
    Final,
    Mapping,
    NamedTuple,
    Optional,
    Tuple,
)

# ==============================================================================
# Attributes that depend on the execution environment.
# Its primary purpose is to decouple the logic from the underlying host's
# specificities (OS, paths of executables, ...).
# ==============================================================================

# ------------------------------------------------------------------------------
# OS helpers.
# ------------------------------------------------------------------------------

_OS_RELEASE_PATH: Final = Path("/etc/os-release")

_OS_RELEASE_VERSION_OPERATORS_REGEX: Final = "|".join(
    re.escape(operator.value) for operator in sorted(VersionOperator, key=lambda operator: -len(operator.value))
)
_OS_RELEASE_ID_KEY_REGEX: Final = re.compile(
    rf"^(?P<os_id>[^<>=]+)(?:(?P<operator>{_OS_RELEASE_VERSION_OPERATORS_REGEX})(?P<version>[^<>=]+))?$"
)

# ------------------------------------------------------------------------------

class _OsIdKey(NamedTuple):
    os_id: str
    operator: Optional[VersionOperator]
    version: Version

@lru_cache(maxsize=None)
def _get_os_release() -> Dict[str, str]:
    """
    Get the key/value pairs of `/etc/os-release`. The result is cached. An empty
    dict is returned if the file can't be read.
    """

    try:
        lines = _OS_RELEASE_PATH.read_text(encoding="utf-8").splitlines()
    except OSError:
        return {}

    os_release = {}
    for line in lines:
        key, separator, value = line.partition("=")
        if separator:
            os_release[key.strip()] = value.strip().strip("\"'")
    return os_release

def _parse_os_id_key(os_id_key: str) -> _OsIdKey:
    match = _OS_RELEASE_ID_KEY_REGEX.match(os_id_key)
    if match is None:
        raise ValueError(f"Invalid OS ID key: `{os_id_key}`.")

    operator_text = match.group("operator")
    operator = VersionOperator(operator_text) if operator_text else None
    version = parse_version(match.group("version")) if operator else ()
    if operator and not version:
        raise ValueError(f"Invalid version in OS ID key: `{os_id_key}`.")

    return _OsIdKey(match.group("os_id"), operator, version)

# ------------------------------------------------------------------------------

def get_os_ids() -> Tuple[str, ...]:
    """
    Get the IDs of the current distribution, most specific first: `ID` followed
    by the values of `ID_LIKE` (e.g. `("ubuntu", "debian")`). An empty tuple is
    returned if `/etc/os-release` can't be read.
    """

    os_release = _get_os_release()
    return tuple(os_release.get("ID", "").split() + os_release.get("ID_LIKE", "").split())

def get_os_version() -> Version:
    """
    Get the `VERSION_ID` of the current distribution as a comparable tuple of its
    leading numeric components (e.g. `"8.99.0"` -> `(8, 99, 0)`). An empty tuple
    is returned if it is unknown.
    """

    return parse_version(_get_os_release().get("VERSION_ID", ""))

def get_exec_path(default: str, by_os_id: Mapping[str, str]) -> str:
    """
    Get the path of an executable: the one registered for the first matching OS
    ID, otherwise `default`.

    An OS can be restricted to a version range of the distribution with `>=`, `>`,
    `<=` or `<`. Such a restriction only applies to `ID`, not to the `ID_LIKE` values,
    never matches an unknown version, and wins over the plain `ID` key.
    Furthermore, if multiple ranges match, the first one declared takes precedence.

    `ValueError` is raised for a malformed key.
    """

    os_ids = get_os_ids()
    os_version = get_os_version()

    # Only `ID` has a version (`VERSION_ID`), not the `ID_LIKE` values.
    versioned_os_id = os_ids[0] if os_ids else None

    plain_paths = {}
    restricted_path = None
    for os_id_key, exec_path in by_os_id.items():
        os_id, operator, version = _parse_os_id_key(os_id_key)
        if operator is None:
            plain_paths[os_id] = exec_path
        elif (
            restricted_path is None and os_id == versioned_os_id
            and is_matching_version(os_version, operator, version)
        ):
            restricted_path = exec_path

    if restricted_path is not None:
        return restricted_path

    for os_id in os_ids:
        path = plain_paths.get(os_id)
        if path is not None:
            return path

    return default

# ------------------------------------------------------------------------------
# Executables.
# ------------------------------------------------------------------------------

EXEC_PATH_DMESG: Final = get_exec_path("/usr/bin/dmesg", {})
EXEC_PATH_DRBDSETUP: Final = get_exec_path("/usr/sbin/drbdsetup", {})
EXEC_PATH_LSOF: Final =  get_exec_path("/usr/bin/lsof", { # XCP-ng 9.x.
    "xenenterprise<8.99": "/usr/sbin/lsof" # XCP-ng 8.x.
})
EXEC_PATH_MODPROBE: Final = get_exec_path("/usr/sbin/modprobe", {})
EXEC_PATH_NBD_CLIENT: Final = get_exec_path("/usr/sbin/nbd-client", {})
EXEC_PATH_NBDKIT: Final = get_exec_path("/usr/sbin/nbdkit", {"debian": "/usr/bin/nbdkit"})
