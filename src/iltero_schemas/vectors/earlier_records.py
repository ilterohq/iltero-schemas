"""The records a vector run statement lists for the stages before a record's latest.

The vectors keep only the final record of each run. The record the server accepted at an earlier stage is that record
as it stood after the stage: the stages after it, the change parts they own and their files left out, and the counts,
verdict and evidence status worked out again from the stages that remain. ``earlier_record`` builds it, and it holds
every integrity check of a record, so a reader that is given it reads it as any record. The checks are skipped only
when the final record itself fails them.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.stages import record_outcome
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.unit_record_cases import STAGE_ORDER
from iltero_schemas.verifier.unit_records import CHANGE_PARTS_BY_OWNER_STAGE

__all__ = [
    "NOT_A_RECORD",
    "earlier_record",
    "earlier_record_bytes",
    "earlier_records_by_digest",
    "replaced_records_by_digest",
]

# The bytes of a file a package holds under a record's digest that are no record.
NOT_A_RECORD: Final = b"these bytes are no record"


def _fails_integrity(car: CAR) -> bool:
    """Whether ``car``, read with its integrity checks skipped, breaks one of them."""
    try:
        CAR.model_validate(car.model_dump(mode="json", by_alias=True))
    except ValidationError:
        return True
    return False


def earlier_record(car: CAR, stage: str) -> CAR:
    """The record the upload of ``stage`` made, as ``car`` stood after that stage. A record that breaks one of its own
    integrity checks is cut into one read with its integrity checks skipped; the cut of any other record must pass
    them (``ValidationError`` otherwise). Raises ``KeyError`` for a stage ``car`` has not reported."""
    document: dict[str, Any] = car.model_dump(mode="json", by_alias=True)
    if stage not in document["stages"]:
        raise KeyError(stage)
    dropped = [
        each
        for each in STAGE_ORDER
        if each in document["stages"] and STAGE_ORDER.index(each) > STAGE_ORDER.index(stage)
    ]
    for each in dropped:
        document["stages"].pop(each)
        for part in CHANGE_PARTS_BY_OWNER_STAGE.get(document["change"]["activity"], {}).get(Stage(each), ()):
            document["change"][part] = None
    if document["events"] is not None:
        document["events"] = [event for event in document["events"] if event["evaluation"]["stage"] not in dropped]
    document["all_expected_stages_reported"] = set(document["stages"]) == set(document["expected_stages"])
    document["evidence_refs"] = [
        ref
        for ref in document["evidence_refs"]
        if not any(ref["path"].startswith(f"units/{document['unit']}/{each}/") for each in dropped)
    ]
    outcome = record_outcome(CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True}))
    document |= {
        "coverage": outcome.coverage.model_dump(mode="json"),
        "verdict": outcome.verdict.model_dump(mode="json"),
        "evidence_status": outcome.evidence_status.model_dump(mode="json"),
    }
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True} if _fails_integrity(car) else None)


def earlier_record_bytes(car: CAR, stage: str) -> bytes:
    """The bytes of ``earlier_record(car, stage)`` as the server keeps it: canonical JSON. A run statement names the
    record by the digest of these bytes."""
    return canonical_bytes(earlier_record(car, stage).model_dump(mode="json", by_alias=True))


def earlier_records_by_digest(car: CAR) -> dict[str, bytes]:
    """The bytes of the record of each stage ``car`` reported before its latest, by their digest, in the order of the
    stages: the other accepted records of its unit that a vector run statement lists."""
    reported = [stage for stage in STAGE_ORDER if stage in {key.value for key in car.stages}]
    files = (earlier_record_bytes(car, stage) for stage in reported[:-1])
    return {digest(data): data for data in files}


def replaced_records_by_digest(car: CAR, replaced: Sequence[Mapping[str, Any]]) -> dict[str, bytes]:
    """The bytes of each record a later upload replaced at a stage of ``car``'s run, by their digest, as ``replaced``
    describes them: each has a ``stage`` and a ``file``, ``a_record`` (the record as ``earlier_record`` cuts it after
    the stage, with each JSON Pointer of ``set`` set and, when ``adds_an_evidence_entry``, one more entry in its
    evidence register; it must hold every integrity check of a record) or ``not_a_record`` (``NOT_A_RECORD``, bytes
    that are no record)."""
    found: dict[str, bytes] = {}
    for spec in replaced:
        if spec["file"] == "not_a_record":
            data = NOT_A_RECORD
        elif spec["file"] == "a_record":
            document = earlier_record(car, spec["stage"]).model_dump(mode="json", by_alias=True)
            for pointer, value in spec["set"].items():
                set_pointer(document, pointer, value)
            if spec.get("adds_an_evidence_entry"):
                last = document["evidence_refs"][-1]
                added = {
                    **last,
                    "ref_id": "added-file.json",
                    "path": last["path"].rsplit("/", 1)[0] + "/added-file.json",
                }
                document["evidence_refs"].append(added)
                document["evidence_refs"].sort(key=lambda ref: ref["path"].encode())
            data = canonical_bytes(CAR.model_validate(document).model_dump(mode="json", by_alias=True))
        else:
            raise RuntimeError('a replaced record is "a_record" or "not_a_record"')
        found[digest(data)] = data
    return found
