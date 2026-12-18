"""The cases of the numbered files of a runtime check's resolutions: the sample files made from the runtime check
records, and what reading each file of ``runtime_resolution_files_invalid`` gives.

- ``runtime_resolution_files/``: the first resolution file of each record of a runtime check that lists any, as the
  record's sample kept files hold it. Each names the run, unit and reading of its record, and the digest of the applied
  identities document of its unit.
- ``runtime_resolution_files_invalid/``: a case names a file above (``vector``), the changes made to it (``set`` and
  ``remove``, JSON Pointers), how its bytes are written (``bytes``: ``canonical``, or ``indented`` for a reader that
  would write them differently), the digest the record names for it (``named_digest``: ``own``, or ``another`` file's),
  whether the file is given at all (``given``), the number the record's list puts it at (``number``), the unit the
  record is of when it is not the file's own (``reader_unit``) and the limits of a file when they are not the contract's
  (``entries_per_file`` and ``bytes_per_file``). ``problem`` is what ``read_numbered_file`` gives: its ``type`` and
  ``message``, or null for a file that is read.

The cuts and sequences of resolution files are those of ``numbered_files``, which ``runtime_evaluation_file_cases``
describes.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.numbered_files import FileProblem, NumberedFileKind, read_numbered_file
from iltero_schemas.models.iac.runtime_resolution_files import (
    RESOLUTION_FILES,
    RuntimeResolutionEntry,
    resolution_file_path,
    resolution_files_identity,
)
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer
from iltero_schemas.vectors.runtime_evaluation_file_cases import inputs_of

__all__ = ["FILES", "INVALID_FILES", "invalid_file_case", "invalid_file_cases", "sample_files"]

FILES = "runtime_resolution_files"
INVALID_FILES = "runtime_resolution_files_invalid"


def sample_files() -> dict[str, dict[str, Any]]:
    """The first resolution file each runtime check record under ``vectors/records/iac`` keeps, by the record's file
    name, as its sample file under ``vectors/kept_files/iac`` holds it."""
    files: dict[str, dict[str, Any]] = {}
    for path in sorted((VECTORS / "records" / "iac").iterdir(), key=lambda each: each.name):
        if "runtime_check" not in path.name:
            continue
        record = json.loads(path.read_bytes())
        kept = json.loads((VECTORS / "kept_files" / "iac" / path.name).read_bytes())["files"]
        found = kept.get(resolution_file_path(record["unit"], 1))
        if found is not None:
            files[path.name] = json.loads(found["text"])
    return files


def _kind_under(case: Mapping[str, Any]) -> NumberedFileKind[RuntimeResolutionEntry]:
    """The kind of the resolution files, with the limits ``case`` names (the contract's own where it names none)."""
    limits = RESOLUTION_FILES.limits
    changed = replace(
        limits,
        **{name: case[name] for name in ("entries_per_file", "bytes_per_file") if case.get(name) is not None},
    )
    return replace(RESOLUTION_FILES, limits=changed)


def invalid_file_case(case: Mapping[str, Any], files: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """What reading the file of ``case`` gives."""
    document = copy.deepcopy(files[case["vector"]])
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, value)
    for pointer in case["remove"]:
        remove_pointer(document, pointer)
    own = canonical_bytes(document)
    data: bytes | None = own
    if case["bytes"] == "indented":
        data = json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")
    if not case["given"]:
        data = None
    named = digest(own) if case["named_digest"] == "own" else digest(b"another file")
    if data is not None and case["bytes"] == "indented" and case["named_digest"] == "own":
        named = digest(data)
    sample = files[case["vector"]]
    unit = case["reader_unit"] or sample["unit"]
    identity = resolution_files_identity(sample["run"], unit, sample["reading_digest"], sample["identities_digest"])
    read = read_numbered_file(_kind_under(case), identity, data, named, case["number"])
    problem = {"type": read.type, "message": read.message} if isinstance(read, FileProblem) else None
    return {**case, "problem": problem}


def invalid_file_cases(files: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """The ``cases.json`` of ``runtime_resolution_files_invalid``."""
    return {"cases": [invalid_file_case(case, files) for case in inputs_of(INVALID_FILES)]}
