"""Runs a case of ``vectors/evaluation_inputs``: a sample image record, the edits that break it, what the server
served and the reason the inputs of a stage cannot be worked out, or the error of a wrong call.

A case names its sample record (``vector``), the ``stage``, ``record_set`` (edits to the record, JSON Pointer to value),
``files`` (a kept file kind of the record that is removed or changed), ``served`` (``kept``: the parts the record's own
kept input carries; ``none``: nothing was served), ``served_set`` (edits to that input before the parts are read from
it; a null drops the served part), ``served_of`` (``run_id``, ``unit`` or ``stage`` to give another one's),
``max_input_bytes``, ``scan_settings`` (``recorded``, or ``none``) with ``scan_settings_set`` (edits to the recorded
settings: ``age_limit_days``, ``scanner_requirements`` or the served ``databases``),
``served_assertions`` (``the_records_assertions``, ``no_assertions`` or ``not_checked``), and
``inputs_written_by`` (``cli``: the kept inputs of the sample are the Iltero CLI's; ``this_function``: they were worked
out by ``stage_evaluation_inputs`` and kept, so a shared mistake would not show). ``expect`` is the result.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from typing import Any

from iltero_schemas.change_types.image.evaluation_input import (
    NotBuilt,
    ServedStageParts,
    StageInputs,
    recorded_settings_of,
    stage_evaluation_inputs,
)
from iltero_schemas.change_types.image.vulnerability_scan_problems import ScanSettings
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.context_parts import Environment
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.image.deploy import AcceptedBuild
from iltero_schemas.models.image.external_images import AcceptedExternalImage
from iltero_schemas.models.image.served_databases import ServedVulnerabilityDatabase
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files

__all__ = ["digests_the_record_names", "kept_input", "run_case", "served_of"]

# The served parts a case drops by a null at one of these places of the kept input.
_DROPPED_BY = {
    "/approvals": "approvals",
    "/commit_review": "commit_review",
    "/evaluations": "evaluations",
    "/verified_source": "verified_source",
    "/attestation_outcome": "attestation_outcome",
    "/reference_time": "reference_time",
    "/organization_scope/environment": "environment",
    "/change/build": "accepted_build",
    "/change/accepted_external_image": "accepted_external_image",
}


def kept_input(car: CAR, files: KeptFiles, stage: Stage) -> dict[str, Any] | None:
    """The first evaluation input of ``stage`` the record kept, as JSON."""
    for event in car.listed_events:
        if event.evaluation.stage == stage and event.provenance.input_digest is not None:
            return dict(json.loads(files.inputs[event.provenance.input_digest]))
    return None


def _model_or_none(model: Any, value: Any) -> Any:
    return model.model_validate(value) if isinstance(value, dict) and "__unknown" not in value else None


def served_of(car: CAR, files: KeptFiles, stage: Stage, edits: dict[str, Any]) -> ServedStageParts | None:
    """What the server served ``stage``: the parts of the first kept input, with ``edits`` (JSON Pointers into it); none
    for a run the tool opened or a stage that kept no input."""
    document = kept_input(car, files, stage)
    if document is None or car.run.opened_by != "server":
        return None
    for pointer, value in edits.items():
        if value is not None:
            set_pointer(document, pointer, copy.deepcopy(value))
    kept = AssuranceContext.model_validate(document)
    change = document.get("change") or {}
    environment = (document.get("organization_scope") or {}).get("environment")
    served = ServedStageParts(
        run_id=car.run.id,
        unit=car.unit,
        stage=stage,
        reference_time=document["reference_time"]["value"],
        verified_source=kept.verified_source,
        attestation_outcome=kept.attestation_outcome,
        evaluations=kept.evaluations,
        approvals=kept.approvals,
        commit_review=kept.commit_review,
        accepted_build=_model_or_none(AcceptedBuild, change.get("build")),
        accepted_external_image=_model_or_none(AcceptedExternalImage, change.get("accepted_external_image")),
        environment=_model_or_none(Environment, environment),
    )
    dropping: dict[str, Any] = {_DROPPED_BY[pointer]: None for pointer, value in edits.items() if value is None}
    return dataclasses.replace(served, **dropping)


def _settings(car: CAR, stage: Stage, case: dict[str, Any]) -> ScanSettings | None:
    if case["scan_settings"] == "none":
        return None
    recorded = recorded_settings_of(car, stage)
    edits = case["scan_settings_set"]
    if not edits:
        return recorded
    if recorded is None:
        recorded = ScanSettings(car.stages[stage].reference_time, [], None, None)
    changes: dict[str, Any] = {}
    if "age_limit_days" in edits:
        changes["age_limit_days"] = edits["age_limit_days"]
    if "scanner_requirements" in edits:
        changes["scanner_requirements"] = [
            ScannerRequirement.model_validate(each) for each in edits["scanner_requirements"]
        ]
    if "databases" in edits:
        changes["databases"] = [ServedVulnerabilityDatabase.model_validate(each) for each in edits["databases"]]
    return dataclasses.replace(recorded, **changes)


def _served_assertions(car: CAR, case: dict[str, Any]) -> list[tuple[str, str]] | None:
    named = case["served_assertions"]
    if named == "not_checked":
        return None
    if named == "no_assertions":
        return []
    return sorted({(event.assertion.id, event.assertion.version) for event in car.listed_events})


def digests_the_record_names(case: dict[str, Any]) -> dict[str, str]:
    """The input digest each evaluation of the case's stage names in its record, by ``assertion id@version``."""
    name = str(case["vector"])
    car = CAR.model_validate(
        json.loads((VECTORS / "records" / name).read_bytes()), context={SKIP_INTEGRITY_CHECKS: True}
    )
    stage = Stage(case["stage"])
    return {
        f"{event.assertion.id}@{event.assertion.version}": event.provenance.input_digest
        for event in car.listed_events
        if event.evaluation.stage == stage and event.provenance.input_digest is not None
    }


def run_case(case: dict[str, Any]) -> StageInputs | NotBuilt:
    """The result of the case; a wrong call raises the error it is."""
    name = str(case["vector"])
    document = json.loads((VECTORS / "records" / name).read_bytes())
    stage = Stage(case["stage"])
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    files = reader_kept_files(document, kept_files_of(name.removesuffix(".json")))
    served = served_of(car, files, stage, case["served_set"])
    if case["served"] == "none":
        served = None
    for pointer, value in case["record_set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    for field, change in case["files"].items():
        held = dict(getattr(files, field))
        if change == "remove":
            held = {}
        else:
            held = {key: bytes([data[0] ^ 1]) + data[1:] for key, data in held.items()}
        files = dataclasses.replace(files, **{field: held})
    if served is not None and case["served_of"] is not None:
        changed: dict[str, Any] = {case["served_of"]: "another"}
        served = dataclasses.replace(served, **changed)
    limit = case["max_input_bytes"]
    arguments: dict[str, Any] = {} if limit is None else {"max_input_bytes": limit}
    return stage_evaluation_inputs(
        car,
        stage,
        files,
        served,
        scan_settings=_settings(car, stage, case),
        served_assertions=_served_assertions(car, case),
        **arguments,
    )
