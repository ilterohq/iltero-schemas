"""A generated record of a runtime check as a reader is given it: the record read back from its folder, with the
files its checks read."""

from __future__ import annotations

import dataclasses
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from large_runtime_records import FILES_FOLDER, RECORD_FILE

from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.vectors.reader_files import reader_kept_files


class FolderFiles(Mapping[str, bytes]):
    """Files given by digest, each read from its path in a folder when it is asked for, so a reader holds no more than
    the file it is reading."""

    def __init__(self, folder: Path, paths: Mapping[str, str]) -> None:
        self._folder = folder
        self._paths = paths

    def __getitem__(self, key: str) -> bytes:
        return (self._folder / FILES_FOLDER / self._paths[key]).read_bytes()

    def __iter__(self) -> Iterator[str]:
        return iter(self._paths)

    def __len__(self) -> int:
        return len(self._paths)


@dataclass(frozen=True)
class Read:
    """A generated record as a reader is given it: its model and the files its checks read."""

    car: CAR
    change: Any
    files: KeptFiles


# The names a register gives the files that are read one at a time, from their folder.
_LARGE_FOLDERS = ("runtime/evaluations/", "runtime/resolutions/")
_APPLIED = "runtime/applied-identities-"


def read_generated(folder: Path, *, applied_documents_held: bool) -> Read:
    """The record in ``folder`` with the files its checks read. The evaluation files and the resolution files are read
    from disk when asked for; the applied identities documents are held in memory as bytes when
    ``applied_documents_held`` (as a server that holds them while it checks), and otherwise read when asked for."""
    document = json.loads((folder / RECORD_FILE).read_text())
    refs = document["evidence_refs"]
    large = [ref for ref in refs if ref["ref_id"].startswith(_LARGE_FOLDERS)]
    applied = [ref for ref in refs if ref["ref_id"].startswith(_APPLIED)]
    skipped = {ref["path"] for ref in [*large, *applied]}
    by_path = {
        ref["path"]: (folder / FILES_FOLDER / ref["path"]).read_bytes() for ref in refs if ref["path"] not in skipped
    }
    held = reader_kept_files(document, by_path)
    paths = {ref["digest"]: ref["path"] for ref in applied}
    unresolved_ref = next(ref for ref in refs if ref["ref_id"] == "runtime/unresolved-resources.json")
    identities: Mapping[str, bytes]
    if applied_documents_held:
        identities = {digest_: (folder / FILES_FOLDER / path).read_bytes() for digest_, path in paths.items()}
        identities = {**identities, unresolved_ref["digest"]: by_path[unresolved_ref["path"]]}
    else:
        identities = FolderFiles(folder, {**paths, unresolved_ref["digest"]: unresolved_ref["path"]})
    files = dataclasses.replace(
        held,
        identities=identities,
        evaluation_files=FolderFiles(
            folder, {ref["digest"]: ref["path"] for ref in large if "evaluations" in ref["ref_id"]}
        ),
        resolution_files=FolderFiles(
            folder, {ref["digest"]: ref["path"] for ref in large if "resolutions" in ref["ref_id"]}
        ),
    )
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    return Read(car, car.change, files)
