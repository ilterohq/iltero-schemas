"""The bytes each case of ``scanner_reports/image/cases.json`` reads, and the kept documents the folder ships.

A case names a file of the folder (``given``): a scanner's report, a CycloneDX file, a Trivy database's metadata file,
a platform manifest or a staged layout's index as the tool or registry wrote it, or a kept document. It reads that
file's bytes as they are, or, when it sets values or removes them by JSON Pointer (``set``, then ``remove``, as
``vectors.plans`` do), the edited document written as indented JSON; with ``repeated`` true, those bytes twice, one
document after the other, as a scanner writes two outputs to one stream.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.image.package_counts import package_counts_of
from iltero_schemas.models.image.scanner_reports.readers import kept_image_report
from iltero_schemas.models.image.scanner_reports.trivy_database import kept_trivy_database_metadata
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer

__all__ = ["CASES", "FOLDER", "case_bytes", "file_digests", "kept_vectors"]

FOLDER = VECTORS.joinpath("scanner_reports", "image")
CASES: list[dict[str, Any]] = json.loads((FOLDER / "cases.json").read_text(encoding="utf-8"))


def case_bytes(case: Mapping[str, Any]) -> bytes:
    """The bytes ``case`` reads."""
    data: bytes = FOLDER.joinpath(case["given"]).read_bytes()
    if case["set"] or case["remove"]:
        document = json.loads(data)
        for pointer, value in case["set"].items():
            set_pointer(document, pointer, copy.deepcopy(value))
        for pointer in case["remove"]:
            remove_pointer(document, pointer)
        data = json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")
    return data + data if case["repeated"] else data


def kept_vectors() -> dict[str, bytes]:
    """Every kept document a case names, by its path from the folder, as the contract keeps it from the case's bytes:
    a kept report, a counts document or a Trivy database's kept metadata, each as canonical JSON."""
    kept: dict[str, bytes] = {}
    for case in CASES:
        if case["kept"] is None:
            continue
        if case["document"] == "scanner_report":
            kept[case["kept"]] = kept_image_report(case["tool"], case_bytes(case))
        elif case["document"] == "trivy_database_metadata":
            kept[case["kept"]] = canonical_bytes(kept_trivy_database_metadata(case_bytes(case)))
        else:
            kept[case["kept"]] = canonical_bytes(package_counts_of(case_bytes(case)))
    return kept


def file_digests(kept: Mapping[str, bytes]) -> dict[str, str]:
    """The digest of every file of the folder but its cases and digests, by its path from the folder, sorted: the given
    files as they are on disk, and the kept documents as ``kept`` gives them."""
    given = {
        f"given/{path.name}": digest(path.read_bytes())
        for path in FOLDER.joinpath("given").iterdir()
        if not path.name.startswith(".")
    }
    every = given | {path: digest(data) for path, data in kept.items()}
    return {path: every[path] for path in sorted(every)}
