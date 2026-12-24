"""What each case of ``scan_documents_invalid/image/cases.json`` is refused with.

Each case names a check (``check``) and the input it reads, and the refusal it expects: its sentence (``message``), and
for a document a stage sends, its reason (``reason``) and, for a raw image index, the platform images the file lists
(``platform_digests``) when they could be read.

- ``stage_limits``: the limits of the stage ``stage`` of a record of ``activity`` (``sent_document_limits``);
- ``image_index``, ``platform_manifest``, ``package_counts``, ``kept_report``: the file a stage sends, read as the
  register entry it is, or as one of ``named_digest`` when the case names one, with the reader of its kind
  (``read_image_index``, ``read_platform_manifest``, ``read_package_counts``, ``read_kept_image_report``). The file
  is the text ``text``, or the file ``given``, edited by JSON Pointer (``set``) and filled to a count (``fill``: the
  list or object at each pointer is made of ``count`` copies of ``item``); a package counts document and a kept report
  are written as canonical JSON, an index and a manifest as given;
- ``given_scanner_report``: the report a scanner of tool ``tool`` wrote, as ``text`` or ``given``, kept
  (``kept_image_report``);
- ``stage_file_not_sent``: the file ``data`` received as the entry ``ref_id`` of the record ``record``, whose plan stage
  does not send it (``check_sent_document``);
- ``served_database``: the served database ``database`` (``ServedVulnerabilityDatabase``).
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from typing import Any

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.sent_documents import SentDocumentError
from iltero_schemas.models.image.package_counts import read_package_counts
from iltero_schemas.models.image.platform_manifest import read_platform_manifest
from iltero_schemas.models.image.raw_index import ImageIndexError, read_image_index
from iltero_schemas.models.image.scanner_reports.readers import kept_image_report, read_kept_image_report
from iltero_schemas.models.image.sent_document_limits import sent_document_limits
from iltero_schemas.models.image.served_databases import ServedVulnerabilityDatabase
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from iltero_schemas.redaction.image.sent_documents import check_sent_document
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer

__all__ = ["CASES", "REFUSAL_KEYS", "refusal_of"]

# The fields of a case that hold what its check is refused with, in the order ``refusal_of`` gives them.
REFUSAL_KEYS = ("message", "reason", "platform_digests")

CASES: list[dict[str, Any]] = json.loads(
    VECTORS.joinpath("scan_documents_invalid", "image", "cases.json").read_text(encoding="utf-8")
)

# The reader of each kind of file a case reads, and whether the kind is kept as canonical JSON.
_READERS: dict[str, Callable[..., object]] = {
    "image_index": read_image_index,
    "platform_manifest": read_platform_manifest,
    "package_counts": read_package_counts,
    "kept_report": read_kept_image_report,
}
_CANONICAL = frozenset({"package_counts", "kept_report"})


def _filled(count: int, item: Any, *, as_object: bool) -> Any:
    if as_object:
        return {f"key_{number}": copy.deepcopy(item) for number in range(count)}
    return [copy.deepcopy(item) for _ in range(count)]


def _file_bytes(case: dict[str, Any]) -> bytes:
    if "text" in case:
        return str(case["text"]).encode("utf-8")
    document = json.loads(VECTORS.joinpath(case["given"]).read_bytes())
    for pointer, value in case.get("set", {}).items():
        set_pointer(document, pointer, copy.deepcopy(value))
    for pointer, fill in case.get("fill", {}).items():
        set_pointer(document, pointer, _filled(fill["count"], fill["item"], as_object=fill.get("as") == "object"))
    if case["check"] in _CANONICAL:
        return canonical_bytes(document)
    return json.dumps(document, indent=2).encode("utf-8")


def refusal_of(case: dict[str, Any]) -> dict[str, Any]:
    """What the check of ``case`` refuses with: its ``message``, and for a document a stage sends, its ``reason``; for
    an index also its ``platform_digests``. Raises ``AssertionError`` when the check refuses nothing."""
    check = case["check"]
    try:
        if check == "stage_limits":
            sent_document_limits(case["activity"], Stage(case["stage"]))
        elif check == "stage_file_not_sent":
            car = CAR.model_validate(json.loads(VECTORS.joinpath("records", case["record"]).read_bytes()))
            entry = next(ref for ref in car.evidence_refs if ref.ref_id == case["ref_id"])
            check_sent_document(car, Stage.PLAN, entry, case["data"].encode("utf-8"))
        elif check == "served_database":
            ServedVulnerabilityDatabase.model_validate(case["database"])
        elif check == "given_scanner_report":
            kept_image_report(case["tool"], _file_bytes(case))
        else:
            data = _file_bytes(case)
            _READERS[check](
                data,
                size_bytes=len(data),
                named_digest=case.get("named_digest", digest(data)),
                policy=BUILT_IN_REDACTION_POLICY,
            )
    except ImageIndexError as refused:
        return {"message": str(refused), "reason": refused.reason, "platform_digests": list(refused.platform_digests)}
    except SentDocumentError as refused:
        return {"message": str(refused), "reason": refused.reason}
    except ValidationError as refused:
        return {"message": str(refused.errors(include_input=False)[0]["msg"]).removeprefix("Value error, ")}
    except ValueError as refused:
        return {"message": str(refused)}
    raise AssertionError(f"the case {case['name']} is not refused")
