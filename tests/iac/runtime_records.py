"""A record of a runtime check built from the parts of a case of ``identity_resolution/cases.json``: the applied
identities documents and the unresolved resources document the case names, kept as entries of its evidence register,
and the resolutions it lists, on the record of the vectors that has none. No tracked line holds a cloud identifier."""

from __future__ import annotations

import copy
import json
from typing import Any

from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes, digest, record_uuid, required_assertion_digest
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.coverage_gaps import NOT_IN_THE_READING, READ_BEFORE_THE_APPLIED_IDENTITIES, CountGap
from iltero_schemas.models.common.stages import record_outcome
from iltero_schemas.models.providers.aws import account_and_region_of_arn
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from tests.iac.identity_resolution import applied_documents, arn_of, identity_of

RECORD = "iac/tracked_run_runtime_check"
# The record whose one evaluation has no subject, which a case that evaluates an assertion takes it from.
NO_SUBJECT_RECORD = "iac/tracked_run_runtime_check_empty_reading_no_selected_type"
FOLDER = "units/root/runtime"


def _keep(document: dict[str, Any], files: dict[str, bytes], name: str, data: bytes) -> str:
    """Keep ``data`` as the register entry ``runtime/<name>`` of ``document``, and return its digest."""
    template = next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/events.json")
    entry = {**copy.deepcopy(template), "ref_id": f"runtime/{name}", "path": f"{FOLDER}/{name}"}
    entry.update(digest=digest(data), size_bytes=len(data), canonicalization=CANONICALIZATION)
    document["evidence_refs"].append(entry)
    files[entry["path"]] = data
    return str(entry["digest"])


def _covers(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The accounts and regions the ARNs of ``entries`` name, as the reading that named them covered."""
    accounts: set[str] = set()
    regions: set[str] = set()
    for entry in entries:
        account, region = account_and_region_of_arn(arn_of(entry["identity_parts"]))
        accounts |= {account} if account else set()
        regions |= {region} if region else set()
    if not accounts and not regions:
        return []
    return [{"provider": "aws", "accounts": sorted(accounts), "regions": sorted(regions)}]


def _without_evaluations(document: dict[str, Any], files: dict[str, bytes]) -> None:
    """Take the evaluations out of the base record: a case here is about what the resolutions and documents say, not
    about the evaluations of the report the base was built from, which no longer follow its resources."""
    # The cases name the unit ``root``, as the base of the vectors names its own.
    text = json.dumps(document).replace("units/database/", "units/root/")
    document.clear()
    document.update(json.loads(text), unit="root")
    document["subject"]["unit"] = "root"
    document["metadata"]["uuid"] = record_uuid(document["run"]["id"], "root")
    for path in [path for path in files if path.startswith("units/database/")]:
        files[path.replace("units/database/", "units/root/")] = files.pop(path)
    stage = document["stages"]["runtime"]
    # The cases' times are those of the first base of the vectors.
    stage.update(observed_at="2026-11-26T00:30:00.000Z")
    stage["reference_time"]["value"] = "2026-11-26T00:18:00Z"
    document["change"]["read_at"] = "2026-11-26T00:30:00.000Z"
    document["events"] = []
    path = stage["events"]["path"]
    old = json.loads(files[path])
    files[path] = canonical_bytes({"apiVersion": old["apiVersion"], "kind": old["kind"], "events": []})
    stage["events"].update(count=0, digest=digest(files[path]))
    for ref in document["evidence_refs"]:
        if ref["path"] == path:
            ref.update(digest=digest(files[path]), size_bytes=len(files[path]))
    compiled = json.loads(files[stage["assertions"]["index"]])
    compiled["assertions"] = []
    index = stage["assertions"]["index"]
    files[index] = (json.dumps(compiled, indent=2, sort_keys=True) + "\n").encode()
    stage["assertions"].update(count=0, digest=digest(files[index]))
    for ref in document["evidence_refs"]:
        if ref["path"] == index:
            ref.update(digest=digest(files[index]), size_bytes=len(files[index]))
    stage["coverage"]["assertions_required"].update(value=0, required_assertion_digest=required_assertion_digest([]))
    counts = dict.fromkeys(stage["coverage"]["status_counts"], 0)
    stage["coverage"].update(
        evaluations=0,
        status_counts=counts,
        evaluator_status_counts={},
        assertions_evaluated=0,
        subjects_evaluated=0,
        subjects_per_assertion={},
    )


def _keep_events(document: dict[str, Any], files: dict[str, bytes]) -> None:
    """Write the stage's events file from the record's events, and name its digest in the stage and the register."""
    stage = document["stages"]["runtime"]
    path = stage["events"]["path"]
    old = json.loads(files[path])
    files[path] = canonical_bytes({"apiVersion": old["apiVersion"], "kind": old["kind"], "events": document["events"]})
    stage["events"].update(count=len(document["events"]), digest=digest(files[path]))
    for ref in document["evidence_refs"]:
        if ref["path"] == path:
            ref.update(digest=digest(files[path]), size_bytes=len(files[path]))


def _evaluating_one_assertion(document: dict[str, Any], files: dict[str, bytes], compiled: bytes) -> None:
    """Give the record back the one assertion the base evaluates, as an evaluation without a subject, so a case can say
    which resource types its checks select. Its content is named once the case's documents are known."""
    stage = document["stages"]["runtime"]
    index = stage["assertions"]["index"]
    files[index] = compiled
    stage["assertions"].update(count=1, digest=digest(compiled))
    entries = json.loads(compiled)["assertions"]
    event = copy.deepcopy(json.loads((VECTORS / "records" / f"{NO_SUBJECT_RECORD}.json").read_bytes())["events"][0])
    event["provenance"]["run"]["unit"] = "root"
    document["events"] = [event]
    _keep_events(document, files)
    for ref in document["evidence_refs"]:
        if ref["path"] == index:
            ref.update(digest=digest(files[index]), size_bytes=len(files[index]))
    statuses = dict.fromkeys(stage["coverage"]["status_counts"], 0)
    statuses["not_applicable"] = 1
    key = f"{event['assertion']['id']}@{event['assertion']['version']}"
    stage["coverage"]["assertions_required"].update(
        value=1,
        required_assertion_digest=required_assertion_digest(
            (entry["id"], entry["version"], entry["document_digest"]) for entry in entries
        ),
    )
    stage["coverage"].update(
        evaluations=1,
        status_counts=statuses,
        evaluator_status_counts={"none": statuses},
        assertions_evaluated=1,
        subjects_evaluated=0,
        subjects_per_assertion={key: 0},
    )


def runtime_record(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The document of a record of the runtime check of the vectors, with the resolutions and documents ``case`` names,
    and the files it kept, by path."""
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{RECORD}.json").read_bytes())
    files = dict(kept_files_of(RECORD))
    compiled = files[document["stages"]["runtime"]["assertions"]["index"]]
    _without_evaluations(document, files)
    if case.get("keeps_the_base_evaluation"):
        _evaluating_one_assertion(document, files, compiled)
    old = {
        ref["path"]
        for ref in document["evidence_refs"]
        if ref["ref_id"].startswith(("runtime/applied", "runtime/unres"))
    }
    document["evidence_refs"] = [ref for ref in document["evidence_refs"] if ref["path"] not in old]
    files = {path: data for path, data in files.items() if path not in old}
    served = applied_documents(case["applied"])
    entries = []
    for each in served:
        data = canonical_bytes(each.identities.model_dump(mode="json", by_alias=True))
        entries.append(
            {
                **each.entry.model_dump(mode="json"),
                "digest": _keep(document, files, f"applied-{each.entry.unit}.json", data),
            }
        )
    resources = sorted(
        (
            {"identity": identity_of(entry["identity_parts"]), "resolution": entry["resolution"]}
            for entry in case["unresolved"]
        ),
        key=lambda resource: resource["identity"]["value"],
    )
    unresolved_document = {
        "apiVersion": "iltero.com/v1",
        "kind": "UnresolvedResources",
        "read_at": case.get("unresolved_read_at", document["change"]["read_at"]),
        "reading_digest": case.get(
            "unresolved_reading_digest", document["stages"]["runtime"]["redaction"]["input"]["digest"]
        ),
        "resources": resources,
        "run": case.get("unresolved_run", document["run"]["id"]),
    }
    unresolved = canonical_bytes(unresolved_document)
    if case.get("not_canonical") == "unresolved":
        unresolved = json.dumps(unresolved_document, indent=1).encode()
    unresolved_digest = _keep(document, files, "unresolved-resources.json", unresolved)
    resolutions = [
        {"identity": identity_of(entry["identity_parts"]), "resolution": entry["resolution"]}
        for entry in case["resolutions"]
    ]
    if not case.get("unsorted"):
        resolutions.sort(key=lambda resolution: resolution["identity"]["value"])
    covers = case.get("reading_covers", _covers([*case["resolutions"], *case["unresolved"]]))
    if covers == "of_the_resolutions":
        covers = _covers(case["resolutions"])
    document["change"].update(
        applied_identities=entries,
        resolutions=resolutions,
        unresolved_resources_digest=unresolved_digest,
        reading_covers=covers,
    )
    if "read_at" in case:
        document["change"]["read_at"] = case["read_at"]
    stage = document["stages"]["runtime"]
    listed = {
        NOT_IN_THE_READING: case["listed_gap_count"],
        READ_BEFORE_THE_APPLIED_IDENTITIES: case.get("listed_read_before_count", 0),
        **case.get("listed_gaps", {}),
    }
    gaps = [CountGap(kind=kind, count=count).model_dump(mode="json") for kind, count in listed.items() if count]
    if case.get("keeps_the_base_evaluation"):
        content = {**document["events"][0]["provenance"]["checked_content"]}
        content["identities_digests"] = sorted(entry["digest"] for entry in entries)
        content["reading_digest"] = stage["redaction"]["input"]["digest"]
        document["events"][0]["provenance"]["checked_content"] = content
        _keep_events(document, files)
    stage["coverage"].update(gaps=gaps)
    stage["coverage"]["subjects_in_scope"]["value"] = len(resolutions)
    outcome = stage_outcome(Coverage.model_validate(stage["coverage"]))
    stage["verdict"] = outcome.verdict.model_dump(mode="json")
    stage["evidence_status"] = outcome.evidence_status.model_dump(mode="json")
    # The record's own coverage and verdict come from its stage, counted over no resolution so a refused one is still
    # written; only the number of resources in scope is then the case's.
    neutral = copy.deepcopy(document)
    neutral["change"]["resolutions"] = []
    neutral["change"]["read_at"] = document["stages"]["runtime"]["observed_at"]
    neutral["stages"]["runtime"]["coverage"]["subjects_in_scope"]["value"] = 0
    combined = record_outcome(CAR.model_validate(neutral, context={SKIP_INTEGRITY_CHECKS: True}))
    document["coverage"] = combined.coverage.model_dump(mode="json")
    document["coverage"]["subjects_in_scope"]["value"] = len(resolutions)
    document["verdict"] = combined.verdict.model_dump(mode="json")
    document["evidence_status"] = combined.evidence_status.model_dump(mode="json")
    dropped = case.get("drop_from_register")
    if dropped is not None:
        name = "unresolved-resources.json" if dropped == "unresolved" else "applied-root.json"
        document["evidence_refs"] = [ref for ref in document["evidence_refs"] if not ref["ref_id"].endswith(name)]
    dropped = case.get("drop_from_files")
    if dropped is not None:
        files = {
            path: data
            for path, data in files.items()
            if not path.endswith("unresolved-resources.json" if dropped == "unresolved" else "applied-root.json")
        }
    return document, files
