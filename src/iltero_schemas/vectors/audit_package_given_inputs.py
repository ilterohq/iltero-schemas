"""Reading the files of a case of the population table and period report vectors as a reader holds them: a record
read with or without its integrity checks, the files given beside a package opened once each, the cited files a reader
holds, and the files given for each record of a package's runs.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from typing import Any

from pydantic import ValidationError

from iltero_schemas.audit_package import PackagedRun, cited_file_store_key
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.strict_json import strict_json

__all__ = ["OpenedGiven", "given_files", "held_files", "read_record"]


def read_record(data: bytes, skip_integrity: bool) -> tuple[CAR, dict[str, Any]] | None:
    """The record in ``data`` and its document, or None when it is not a record the reader reads."""
    try:
        document = strict_json(data, "a record")
        return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True} if skip_integrity else None), document
    except (ValueError, ValidationError):
        return None


class OpenedGiven(Mapping[str, bytes]):
    """The files given beside a package as a reader opens them: each is asked for at most once, and the bytes it was
    given are kept for the reader's own later use, so that nothing asks for a file a second time."""

    def __init__(self, given: Mapping[str, bytes]) -> None:
        self._given = given
        self.opened: dict[str, bytes] = {}

    def __getitem__(self, key: str) -> bytes:
        if key in self.opened:
            raise RuntimeError("a file given beside the package is asked for once")
        self.opened[key] = self._given[key]
        return self.opened[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._given)

    def __len__(self) -> int:
        return len(self._given)


def held_files(
    car: CAR, packaged: PackagedRun, files: Mapping[str, bytes], opened: Mapping[str, bytes], sources: Mapping[str, str]
) -> dict[str, bytes]:
    """The cited files the reader holds, by the path the record names them by: from the package or from what was given
    beside it and opened, as ``sources`` says."""
    return {
        ref.path: files[f"{packaged.folder}/{ref.path}"]
        if sources[ref.path] == "package"
        else opened[cited_file_store_key(packaged.run_id, ref.digest, ref.path)]
        for ref in car.evidence_refs
        if ref.path in sources
    }


def given_files(
    runs: Sequence[PackagedRun],
    records: Mapping[str, bytes],
    source: Mapping[str, bytes],
    given: str | Sequence[str],
) -> dict[str, bytes]:
    """The cited files given beside a package: for each record of ``runs``, the file the record names at each path of
    ``given`` (``"all"``, or the paths), taken from ``source`` by its path under the run's folder."""
    found: dict[str, bytes] = {}
    for packaged in runs:
        for file in packaged.record_files.values():
            read = read_record(records[file.name], skip_integrity=True)
            if read is None:
                continue
            for ref in read[0].evidence_refs:
                data = source.get(f"{packaged.folder}/{ref.path}")
                if data is not None and (given == "all" or ref.path in given):
                    found[cited_file_store_key(packaged.run_id, ref.digest, ref.path)] = data
    return found
