"""The paths a record cites: every field that is a ``MemberPath``, wherever it sits in the record, and the rules about
the paths together."""

from __future__ import annotations

import typing
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

from iltero_schemas.models.common.archive_names import RECORD_FILE_NAME, UNITS_FOLDER, is_inside_another
from iltero_schemas.models.common.fields import MemberPath

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR

__all__ = [
    "MEMBER_PATH_CHECK",
    "MIN_UPLOADED_PATH_PARTS",
    "RECORD_FILE_PART",
    "check_cited_paths",
    "check_uploaded_paths",
    "cited_paths",
    "paths_differing_only_by_case",
]

# The check every path inside the record's directory is held to: a field holds it exactly when it is a ``MemberPath``.
MEMBER_PATH_CHECK = typing.get_args(MemberPath)[-1]
# A cited path in a record as uploaded: ``units/<unit>/``, a folder, then the file, so four parts at least.
MIN_UPLOADED_PATH_PARTS = 4
RECORD_FILE_PART = 2


def cited_paths(value: Any) -> Iterator[str]:
    """Every ``MemberPath`` the model ``value`` holds, in the models, lists and maps it holds, with repeats."""
    if isinstance(value, BaseModel):
        for name, info in type(value).model_fields.items():
            held = getattr(value, name)
            if MEMBER_PATH_CHECK in info.metadata:
                yield held
            else:
                yield from cited_paths(held)
    elif isinstance(value, list):
        for item in value:
            yield from cited_paths(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from cited_paths(item)


def paths_differing_only_by_case(paths: Iterable[str]) -> bool:
    """Whether two of ``paths`` are different but the same once case is folded."""
    by_folded: dict[str, str] = {}
    return any(by_folded.setdefault(path.casefold(), path) != path for path in paths)


def check_cited_paths(car: CAR) -> None:
    """Raise ``ValueError`` unless the paths the record cites hold together: no two differ only by letter case, and
    none lies inside another."""
    paths = set(cited_paths(car))
    if paths_differing_only_by_case(paths):
        raise ValueError("a record cites two paths that differ only by letter case")
    folded = frozenset(path.casefold() for path in paths)
    if any(is_inside_another(path, folded) for path in folded):
        raise ValueError("a record cites a path that lies inside another path it cites")


def check_uploaded_paths(car: CAR) -> None:
    """Raise ``ValueError`` unless every path the record cites, as the record is uploaded, lies in a folder inside its
    own unit's folder ``units/<unit>/``, and none is named as the record's own file is."""
    unit_folder = f"{UNITS_FOLDER}/{car.unit}/"
    for path in cited_paths(car):
        parts = path.split("/")
        if not path.startswith(unit_folder):
            raise ValueError(
                f"a record cites only paths that start {unit_folder!r}, its own unit's folder, not {path!r}"
            )
        if len(parts) > RECORD_FILE_PART and parts[RECORD_FILE_PART].casefold() == RECORD_FILE_NAME:
            raise ValueError(
                f"a record cites nothing named {RECORD_FILE_NAME!r}, in any letter case, directly in its unit's "
                f"folder, as the record itself is, so {path!r} is refused"
            )
        if len(parts) < MIN_UPLOADED_PATH_PARTS:
            raise ValueError(f"a record cites only paths inside a folder of {unit_folder!r}, not {path!r}")
