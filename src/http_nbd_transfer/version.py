# Copyright (C) 2026  Vates SAS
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

from enum import Enum

from http_nbd_transfer.check import is_str_unsigned_integer

from http_nbd_transfer.typing import Callable, Final, Mapping, Tuple

# ==============================================================================

Version = Tuple[int, ...]

class VersionOperator(Enum):
    GREATER_OR_EQUAL = ">="
    GREATER = ">"
    LESS_OR_EQUAL = "<="
    LESS = "<"

_VERSION_COMPARISONS: Final[Mapping[VersionOperator, Callable[[Version, Version], bool]]] = {
    VersionOperator.GREATER_OR_EQUAL: lambda version, reference: version >= reference,
    VersionOperator.GREATER: lambda version, reference: version > reference,
    VersionOperator.LESS_OR_EQUAL: lambda version, reference: version <= reference,
    VersionOperator.LESS: lambda version, reference: version < reference,
}

# ------------------------------------------------------------------------------

def parse_version(text: str) -> Version:
    """
    Convert a version text to a `Version`: its leading numeric components
    (e.g. `"8.99.0"` -> `(8, 99, 0)`, `"8.99.0-beta1"` -> `(8, 99)`).
    An empty tuple is returned if it has none.
    """

    numbers = []
    for component in text.split("."):
        if not is_str_unsigned_integer(component):
            break
        numbers.append(int(component))
    return tuple(numbers)

def is_matching_version(version: Version, operator: VersionOperator, reference: Version) -> bool:
    """
    Return whether `version` satisfies `operator` against `reference`, compared
    on the components of `reference` only: `8.99` is a series, so `8.99.0` is in
    `<=8.99` and not in `>8.99`.
    An empty version matches nothing.
    """

    return bool(version) and _VERSION_COMPARISONS[operator](version[:len(reference)], reference)
