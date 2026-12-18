"""The files the conformance vectors' records and cases kept, by the path each record's register names them by.

A record that keeps files beside it, such as its evaluation inputs and the copy of the exceptions the server served, is
read with them. The vectors hold those files in one JSON file per record, ``kept_files/<change type>/<record>.json``,
and one per case that keeps files of its own, ``kept_files/<change type>/cases/<case name without its change type>
.json``. Each maps the path the record's register names a file by to its bytes: as text when they are UTF-8, as base64
otherwise. A consumer writes each file at its path beside the record before it reads the record. One file per record
keeps every shipped path short enough for every platform.
"""

from __future__ import annotations

import base64
import binascii
import json
from collections.abc import Mapping
from pathlib import PurePosixPath
from types import MappingProxyType
from typing import Any

from iltero_schemas.vectors.paths import VECTORS

__all__ = [
    "CASE_FOLDER",
    "KEPT_FILES",
    "case_files_of",
    "is_inside_its_folder",
    "kept_files_by_digest",
    "kept_files_of",
    "kept_files_of_case",
    "kept_served_bundles",
]

KEPT_FILES = "kept_files"
# The folder of a change type's kept files that holds those of its cases.
CASE_FOLDER = "cases"


def is_inside_its_folder(path: str) -> bool:
    """Whether ``path`` is a relative path that stays inside the folder it is read from: not empty, not absolute, with
    no ``..``, backslash or colon."""
    # A colon names a drive or a stream on Windows, so it could lead outside the folder too.
    return (
        bool(path)
        and "\\" not in path
        and ":" not in path
        and not path.startswith("/")
        and ".." not in PurePosixPath(path).parts
    )


def _bytes(where: str, path: str, entry: Any) -> bytes:
    if not is_inside_its_folder(path):
        raise ValueError(f"{where}: {path!r} is not a relative path inside the record's folder")
    if not isinstance(entry, dict) or len(entry) != 1 or not isinstance(next(iter(entry.values())), str):
        raise ValueError(f"{where}: {path} holds exactly one of text or base64")
    if "text" in entry:
        return str(entry["text"]).encode("utf-8")
    if "base64" not in entry:
        raise ValueError(f"{where}: {path} holds exactly one of text or base64")
    try:
        return base64.b64decode(entry["base64"], validate=True)
    except binascii.Error as error:
        raise ValueError(f"{where}: {path} is not base64") from error


def _read(*parts: str) -> Mapping[str, bytes]:
    where = "/".join((KEPT_FILES, *parts))
    path = VECTORS.joinpath(KEPT_FILES, *parts)
    if not path.is_file():
        return MappingProxyType({})
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {"files"} or not isinstance(document["files"], dict):
        raise ValueError(f"{where} holds only its files")
    return MappingProxyType({name: _bytes(where, name, entry) for name, entry in document["files"].items()})


def kept_files_of(vector: str) -> Mapping[str, bytes]:
    """The files the record ``vector`` (``iac/local_run``, or ``iac/local_run.json``) kept, by the path its register
    names each by; empty for a record the vectors hold no kept files of. ``KeyError`` for a record the vectors do not
    hold."""
    change_type, name = vector.removesuffix(".json").split("/")
    if not VECTORS.joinpath("records", change_type, f"{name}.json").is_file():
        raise KeyError(f"the vectors hold no record {vector}")
    return _read(change_type, f"{name}.json")


def kept_files_by_digest(vector: str) -> dict[str, bytes]:
    """The files the record ``vector`` (``iac/local_run``, or ``iac/local_run.json``) kept that the vectors hold, by the
    digest its register names each by."""
    change_type, name = vector.removesuffix(".json").split("/")
    record = json.loads(VECTORS.joinpath("records", change_type, f"{name}.json").read_text(encoding="utf-8"))
    files = kept_files_of(vector)
    return {ref["digest"]: files[ref["path"]] for ref in record["evidence_refs"] if ref["path"] in files}


def case_files_of(case: Mapping[str, Any]) -> Mapping[str, bytes]:
    """The files a case of the vectors (an entry of a ``cases.json``, with its ``name`` and ``vector``) kept of its own,
    by path; empty when it keeps none."""
    change_type = str(case["vector"]).split("/")[0]
    return _read(change_type, CASE_FOLDER, f"{str(case['name']).removeprefix(f'{change_type}_')}.json")


def kept_files_of_case(case: Mapping[str, Any]) -> Mapping[str, bytes]:
    """The files a case of the vectors kept: those of the record it is built on, plus the case's own. A case file at a
    path the record already keeps replaces it; one at a new path, such as an input named by its own digest, is added
    beside the record's file, which stays. A reader that wants the case's file first reads ``case_files_of``."""
    return MappingProxyType({**kept_files_of(str(case["vector"])), **case_files_of(case)})


def kept_served_bundles(record: Mapping[str, Any], by_path: Mapping[str, bytes]) -> Mapping[str, bytes]:
    """The tarball of each served bundle the stages of ``record`` (a record document) ran over, among the kept files
    ``by_path``, by its digest: each register entry with a digest a stage's bundle names, wherever the entry's path is,
    as in a record package."""
    digests = {
        stage["execution"]["bundle"]["tarball_digest"]
        for stage in record["stages"].values()
        if stage["execution"].get("bundle") is not None
    }
    return MappingProxyType(
        {
            ref["digest"]: by_path[ref["path"]]
            for ref in record["evidence_refs"]
            if ref["digest"] in digests and ref["path"] in by_path
        }
    )
