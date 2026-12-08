"""The run list vectors ``refresh_vectors.py`` writes: the digest of each run list under ``vectors/run_lists`` (of its
payload, read as a run list first), and the run list statements the model refuses (``run_list_invalid_cases.py``)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from run_list_invalid_cases import cases

from iltero_schemas.canonical import digest
from iltero_schemas.run_list import read_envelope, read_run_list_statement


def _dump(document: Any) -> bytes:
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def run_list_vectors(vectors: Path) -> dict[Path, bytes]:
    """The files of ``vectors/run_lists`` and ``vectors/run_lists_invalid`` that are written from the run lists the
    signing script wrote: ``digests.json``, which names each run list's payload digest by its file name, and
    ``cases.json``."""
    folder = vectors / "run_lists"
    digests = {}
    for path in sorted(folder.glob("*.json")):
        if path.name in ("trust_sets.json", "digests.json"):
            continue
        payload = read_envelope(path.read_bytes()).payload
        read_run_list_statement(payload)
        digests[path.name] = digest(payload)
    return {
        folder / "digests.json": _dump(digests),
        vectors / "run_lists_invalid" / "cases.json": _dump(cases(folder)),
    }
