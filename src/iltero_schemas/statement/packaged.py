"""A packaged record, and the record it was packaged from.

A record package keeps every file a record cites somewhere of its own, so it rewrites every path field of the record
to where it keeps the file (``record_path_fields``): each evidence register entry's ``path``, each stage's
``events.path`` and ``assertions.index``, its scanner files' ``copy_path``, ``observations`` and ``redacted_plan``, and
the ``copy_path`` of its copies of the exceptions it applied. Everything else stays as it was.

The server accepted the record as it was before it was packaged, so a run statement names that record's digest.
``package_record`` rewrites a record and returns, with the packaged record, the path each rewritten field held before
(``unpackaged_paths``, by the field's JSON Pointer, RFC 6901), which a package keeps beside the record.
``unpackaged_record`` puts them back, so a reader recomputes the digest the statement names
(``unpackaged_record_digest``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.register_order import in_register_order

__all__ = [
    "PackagedRecord",
    "PackagedRecordError",
    "package_record",
    "record_path_fields",
    "unpackaged_record",
    "unpackaged_record_digest",
]


class PackagedRecordError(ValueError):
    """A packaged record and the paths given for it do not make a record; the message says why."""


@dataclass(frozen=True)
class PackagedRecord:
    """A record as a package keeps it, and the path each rewritten field held before, by its JSON Pointer."""

    record: CAR
    unpackaged_paths: Mapping[str, str]


def _pointer(*parts: str | int) -> str:
    return "".join("/" + str(part).replace("~", "~0").replace("/", "~1") for part in parts)


def record_path_fields(record: CAR) -> dict[str, str]:
    """Every path field of ``record``, by its JSON Pointer, with the path it holds."""
    fields = {_pointer("evidence_refs", index, "path"): ref.path for index, ref in enumerate(record.evidence_refs)}
    for stage, kept in record.stages.items():
        name = stage.value
        if kept.events is not None:
            fields[_pointer("stages", name, "events", "path")] = kept.events.path
        fields[_pointer("stages", name, "assertions", "index")] = kept.assertions.index
        if kept.served_exceptions is not None:
            fields[_pointer("stages", name, "served_exceptions", "copy_path")] = kept.served_exceptions.copy_path
        scanners = kept.scanners
        if scanners is None:
            continue
        for index, used in enumerate(scanners.scanner_check_mappings):
            fields[_pointer("stages", name, "scanners", "scanner_check_mappings", index, "copy_path")] = used.copy_path
        for index, report in enumerate(scanners.reports):
            fields[_pointer("stages", name, "scanners", "reports", index, "observations")] = report.observations
        if scanners.redacted_plan is not None:
            fields[_pointer("stages", name, "scanners", "redacted_plan")] = scanners.redacted_plan
        if scanners.local_exceptions is not None:
            fields[_pointer("stages", name, "scanners", "local_exceptions", "copy_path")] = (
                scanners.local_exceptions.copy_path
            )
    return fields


def _set(document: dict[str, Any], pointer: str, value: str) -> None:
    """Set the field at ``pointer``, one of ``record_path_fields``, in ``document``."""
    parts = [part.replace("~1", "/").replace("~0", "~") for part in pointer.split("/")[1:]]
    target: Any = document
    for part in parts[:-1]:
        target = target[int(part)] if isinstance(target, list) else target[part]
    target[parts[-1]] = value


def _with_paths(record: CAR, paths: Mapping[str, str], *, order: Sequence[int] | None = None) -> CAR:
    """``record`` with each path field set, its register first listed in ``order`` (indexes of its entries, as the
    pointers in ``paths`` count them) and then, as a record's register always is, in order of the entries' paths."""
    document = record.model_dump(mode="json", by_alias=True)
    if order is not None:
        document["evidence_refs"] = [document["evidence_refs"][index] for index in order]
    for pointer, path in paths.items():
        _set(document, pointer, path)
    document["evidence_refs"] = in_register_order(document["evidence_refs"], lambda ref: (ref["path"], ref["ref_id"]))
    try:
        return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    except ValidationError as error:
        raise PackagedRecordError(
            f"the record with its paths rewritten is not a record: {error.errors()[0]['msg']}"
        ) from None


_REGISTER_PATH = re.compile(r"^/evidence_refs/(\d+)/path$")


def package_record(record: CAR, moved: Mapping[str, str]) -> PackagedRecord:
    """``record`` with every path field rewritten to where the package keeps the file, ``moved`` giving the new path
    of each path the record names, and its register listed in order of the new paths. Raises ``PackagedRecordError``
    when ``moved`` gives none for a path, or the rewritten record is not a record."""
    fields = record_path_fields(record)
    missing = sorted({path for path in fields.values() if path not in moved})
    if missing:
        raise PackagedRecordError(f"no place in the package is given for {len(missing)} of the record's files")
    refs = record.evidence_refs
    order = in_register_order(range(len(refs)), lambda index: (moved[refs[index].path], refs[index].ref_id))
    position = {index: place for place, index in enumerate(order)}

    def listed(pointer: str) -> str:
        found = _REGISTER_PATH.match(pointer)
        return pointer if found is None else _pointer("evidence_refs", position[int(found.group(1))], "path")

    packaged = _with_paths(record, {listed(pointer): moved[path] for pointer, path in fields.items()}, order=order)
    return PackagedRecord(packaged, {listed(pointer): path for pointer, path in fields.items()})


def unpackaged_record(packaged: CAR, unpackaged_paths: Mapping[str, str]) -> CAR:
    """The record ``packaged`` was packaged from, every path field holding its path from ``unpackaged_paths`` again.

    Raises ``PackagedRecordError`` unless ``unpackaged_paths`` names exactly the packaged record's path fields, or when
    the result is not a record. Only the paths are put back: what else the record says is the packaged record's.
    """
    if set(unpackaged_paths) != set(record_path_fields(packaged)):
        raise PackagedRecordError("the paths given before packaging are not exactly those of the record's path fields")
    return _with_paths(packaged, unpackaged_paths)


def unpackaged_record_digest(packaged: CAR, unpackaged_paths: Mapping[str, str]) -> str:
    """The digest of the record ``packaged`` was packaged from (``unpackaged_record``): the digest a run statement
    names for it."""
    return digest_of(unpackaged_record(packaged, unpackaged_paths).model_dump(mode="json", by_alias=True))
