"""The checks of ``check_wheel_verifies.py`` over the files a record keeps and the problems a reader lists when one is
missing, changed or does not follow from the others."""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
from collections.abc import Mapping
from pathlib import PurePosixPath
from typing import Any

from wheel_check_support import (
    CHANGE_TYPES,
    NotReproducedError,
    cases,
    change_of,
    kept_files_of_parts,
    problem_lists,
    read_vector,
    require,
    verify_es256,
)

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast.document import load_document
from iltero_schemas.canonical import canonical_bytes, digest, digest_of
from iltero_schemas.change_types.common.kept_assertion_applicability import kept_assertion_applicability_problems
from iltero_schemas.change_types.common.kept_file_problems import kept_file_problems
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.kept_attestation import kept_attestation_problems
from iltero_schemas.change_types.image.kept_build_metadata import kept_build_metadata_problems
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import MAX_INPUT_BYTES
from iltero_schemas.models.common.events_file import EVENTS_FILE_KIND
from iltero_schemas.models.common.kept_bundles import served_bundle_problems
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.kept_inputs import kept_input_problems
from iltero_schemas.models.iac.exception_evidence import local_exception_problems
from iltero_schemas.models.iac.plan_digests import kept_plan_digest_problems
from iltero_schemas.models.iac.plan_stage_recount import plan_stage_recount_problems
from iltero_schemas.models.iac.post_verify_identities import (
    POST_VERIFY_IDENTITIES_REF_ID,
    post_verify_identities_problems,
)
from iltero_schemas.models.iac.replan_recount import replan_recount_problems
from iltero_schemas.models.iac.runtime_scanner_problems import runtime_scanner_problems
from iltero_schemas.models.iac.scanner_result_problems import scanner_evidence_problems
from iltero_schemas.redaction.iac.sent_documents import kept_document_redaction_problems
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.kept_assertion_applicability_cases import edited_assertion_case
from iltero_schemas.vectors.kept_files import (
    CASE_FOLDER,
    KEPT_FILES,
    case_files_of,
    kept_files_by_digest,
    kept_files_of,
    kept_files_of_case,
    kept_served_bundles,
)
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plan_stage_recount_cases import plan_stage_recount_case
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.record_cases import case_document, valid_case
from iltero_schemas.vectors.served_exceptions_kept_cases import iac_case_problems, image_case_problems
from iltero_schemas.vectors.vector_signing_keys import vector_signing_keys
from iltero_schemas.vectors.vector_trust_sets import KEPT_BUNDLE_TRUST_SETS, vector_trust_sets

# A packaged record cites the package's paths, so a reader reads it without the checks of a record as uploaded.
PACKAGED = {SKIP_INTEGRITY_CHECKS: True}


def bundle_case_inputs(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes], Mapping[str, SigningKey]]:
    """What the kept-bundle check reads for ``case``: its record with ``set`` applied, the tarballs ``tarballs`` names
    (the record's kept ones, none, or the kept ones and the bytes it holds, under their own digest or under the
    ``digest`` it names) and the trust set it names."""
    record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    bundles = dict(kept_served_bundles(record, kept_files_of(case["vector"])))
    for pointer, value in case["set"].items():
        set_pointer(record, pointer, copy.deepcopy(value))
    given = case["tarballs"]
    if given == "none":
        bundles = {}
    elif given != "kept":
        data = base64.b64decode(given["base64"])
        bundles[given.get("digest", digest(data))] = data
    return record, bundles, vector_trust_sets(KEPT_BUNDLE_TRUST_SETS)[case["trust_set"]]


def check_kept_bundles() -> None:
    for path, case in cases("kept_bundles", change_types=CHANGE_TYPES):
        record, bundles, keys = bundle_case_inputs(case)
        car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
        found = served_bundle_problems(car, bundles, keys, verify_es256)
        require(problem_lists(found) == case["problems"], path)


def check_kept_identities() -> None:
    for path, case in cases("kept_identities", change_types=("iac",)):
        record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
        entry = next(ref for ref in record["evidence_refs"] if ref["ref_id"] == POST_VERIFY_IDENTITIES_REF_ID)
        given: dict[str, bytes] = {}
        if case["identities"] is not None:
            document = json.loads(kept_files_of(case["vector"])[entry["path"]])
            for pointer, value in case["identities"]["set"].items():
                set_pointer(document, pointer, copy.deepcopy(value))
            data = canonical_bytes(document)
            if case["identities"]["register_follows"]:
                entry["digest"], entry["size_bytes"] = digest(data), len(data)
            given[entry["digest"]] = data
        car = CAR.model_validate(record)
        change = change_of(car, IacChange, path)
        found = post_verify_identities_problems(car, change, kept_files_of_parts(identities=given))
        require(problem_lists(found) == case["problems"], path)


def _edited_input(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The record of a kept-input case with its changes made, and the kept inputs its reader is given."""
    record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    for pointer, value in case["record_set"].items():
        set_pointer(record, pointer, copy.deepcopy(value))
    kept = kept_files_by_digest(case["vector"].removesuffix(".json"))
    stage, carrying = case["input"]["stage"], case["input"]["carrying"]
    decided = [
        index
        for index, event in enumerate(record["events"])
        if event["evaluation"]["stage"] == stage
        and event["provenance"]["input_digest"] is not None
        and event["provenance"]["scanner_checks"] is None
        and json.loads(kept[event["provenance"]["input_digest"]]).get(carrying) is not None
    ]
    named = record["events"][decided[0]]["provenance"]["input_digest"]
    context = copy.deepcopy(json.loads(kept[named]))
    for pointer, value in case["set"].items():
        set_pointer(context, pointer, copy.deepcopy(value))
    data = json.dumps(context, indent=2).encode("utf-8") if case["kept_as"] == "indented" else canonical_bytes(context)
    edited = [
        index
        for index in decided
        if case.get("edits") != "first_input" or record["events"][index]["provenance"]["input_digest"] == named
    ]
    for index in edited:
        record["events"][index]["provenance"]["input_digest"] = digest(data)
    for ref in record["evidence_refs"]:
        if ref["digest"] == named:
            ref.update(digest=digest(data), size_bytes=len(data))
    _keep_events_files(record)
    given = {
        "canonical": data,
        "indented": data,
        "with_a_byte_added": data + b" ",
        "too_large": b" " * (MAX_INPUT_BYTES + 1),
    }.get(case["kept_as"])
    inputs = {key: value for key, value in kept.items() if key != named}
    if given is not None:
        inputs[digest(data)] = given
    return record, inputs


def _keep_events_files(document: dict[str, Any]) -> None:
    """Each stage of ``document`` naming its own events file by the digest of its events, kept in the register at that
    digest and size."""
    entries = document["evidence_refs"]
    named: set[str] = set()
    for name, kept in document["stages"].items():
        events = [event for event in document["events"] if event["evaluation"]["stage"] == name]
        data = canonical_bytes({"apiVersion": API_VERSION, "kind": EVENTS_FILE_KIND, "events": events})
        old = kept["events"]["path"]
        entry = next(ref for ref in entries if ref["path"] == old)
        if old in named:
            path = f"units/{document['unit']}/{name}/events.json"
            entry = {**copy.deepcopy(entry), "path": path, "ref_id": f"{name}/events.json"}
            entries.append(entry)
            kept["events"]["path"] = path
        named.add(kept["events"]["path"])
        kept["events"]["digest"] = digest(data)
        entry.update(digest=digest(data), size_bytes=len(data))


def check_kept_inputs() -> None:
    for path, case in cases("kept_inputs", change_types=CHANGE_TYPES):
        record, inputs = _edited_input(case)
        car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
        stage = Stage(case["stage"]) if "stage" in case else None
        require(problem_lists(kept_input_problems(car, inputs, stage=stage)) == case["problems"], path)


def _plans_for(record: dict[str, Any], kept: Mapping[str, bytes], given: dict[str, Any] | None) -> dict[str, object]:
    """The plans a reader is given: none, or each plan the record's register names that is kept (or only those
    ``only`` names), with the case's values set in each."""
    if given is None:
        return {}
    plans: dict[str, object] = {}
    for ref in record["evidence_refs"]:
        if (
            ref["collector"]["tool"] == "terraform_plan"
            and ref["digest"] in kept
            and ref["digest"] in given.get("only", [ref["digest"]])
        ):
            plan = copy.deepcopy(json.loads(kept[ref["digest"]]))
            for pointer, value in given["set"].items():
                set_pointer(plan, pointer, copy.deepcopy(value))
            plans[ref["digest"]] = plan
    return plans


def check_kept_assertion_applicability() -> None:
    for path, case in cases("kept_assertion_applicability", change_types=CHANGE_TYPES):
        car, files = edited_assertion_case(case)
        require(problem_lists(kept_assertion_applicability_problems(car, files)) == case["problems"], path)


def check_kept_plans() -> None:
    for path, case in cases("kept_plans", change_types=("iac",)):
        record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
        kept = kept_files_by_digest(case["vector"].removesuffix(".json"))
        car = CAR.model_validate(record)
        change = change_of(car, IacChange, path)
        files = kept_files_of_parts(plans=_plans_for(record, kept, case["plans"]))
        require(problem_lists(kept_plan_digest_problems(car, change, files)) == case["problems"], path)


def check_plan_stage_recounts() -> None:
    for path, case in cases("plan_stage_recounts", change_types=("iac",)):
        car, files = plan_stage_recount_case(case)
        problems = plan_stage_recount_problems(car, change_of(car, IacChange, path), files)
        require(problem_lists(problems) == case["problems"], path)


def check_replan_recounts() -> None:
    for path, case in cases("replan_recounts", change_types=("iac",)):
        record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
        for pointer, value in case["set"].items():
            set_pointer(record, pointer, copy.deepcopy(value))
        kept: dict[str, bytes] = {}
        given = case["plans"]
        for named in [case["vector"], *([] if given is None else given.get("also", []))]:
            kept.update(kept_files_by_digest(named.removesuffix(".json")))
        car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
        change = change_of(car, IacChange, path)
        files = kept_files_of_parts(plans=_plans_for(record, kept, given))
        require(problem_lists(replan_recount_problems(car, change, files)) == case["problems"], path)


def check_kept_sent_documents() -> None:
    for path, case in cases("kept_sent_documents", change_types=("iac",)):
        car = CAR.model_validate(json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8")))
        entry = car.evidence_refs[case["evidence_ref"]]
        document = json.loads(kept_files_of(case["vector"])[entry.path])
        for pointer, value in case["set"].items():
            set_pointer(document, pointer, copy.deepcopy(value))
        files = kept_files_of_parts(plans={entry.digest: document})
        require(problem_lists(kept_document_redaction_problems(car, files)) == case["problems"], path)


def _given_build_metadata(case: dict[str, Any], kept: bytes) -> bytes | None:
    given = case["metadata"]
    if given == "kept":
        return kept
    if given == "none":
        return None
    if "text" in given:
        return str(given["text"]).encode("utf-8")
    document = json.loads(kept)
    for pointer, value in given["set"].items():
        set_pointer(document, pointer, copy.deepcopy(value))
    return json.dumps(document, indent=2).encode("utf-8")


def check_kept_build_metadata() -> None:
    for path, case in cases("kept_build_metadata", change_types=("image",)):
        document = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
        files = reader_kept_files(document, kept_files_of(case["vector"]))
        ((named, kept),) = files.build_metadata.items()
        for pointer, value in case["set"].items():
            set_pointer(document, pointer, copy.deepcopy(value))
        data = _given_build_metadata(case, kept)
        if data is not None and isinstance(case["metadata"], dict) and case["metadata"]["register_follows"]:
            entry = next(ref for ref in document["evidence_refs"] if ref["digest"] == named)
            entry.update(digest=digest(data), size_bytes=len(data))
            entry["source"] = {**entry["source"], "digest": digest(data)}
            named = digest(data)
        files = dataclasses.replace(files, build_metadata={} if data is None else {named: data})
        car = CAR.model_validate(document, context=PACKAGED)
        change = change_of(car, ImageBuild, path)
        require(problem_lists(kept_build_metadata_problems(car, change, files)) == case["problems"], path)


def _given_attestation(case: dict[str, Any], kept: bytes) -> bytes | None:
    given = case["attestation"]
    if given == "kept":
        return kept
    if given == "none":
        return None
    bundle = json.loads(kept)
    statement = json.loads(base64.b64decode(bundle["dsseEnvelope"]["payload"]))
    for pointer, value in given["set_statement"].items():
        set_pointer(statement, pointer, copy.deepcopy(value))
    bundle["dsseEnvelope"]["payload"] = base64.b64encode(json.dumps(statement).encode("utf-8")).decode("ascii")
    for pointer, value in given["set_bundle"].items():
        set_pointer(bundle, pointer, copy.deepcopy(value))
    return json.dumps(bundle, indent=2).encode("utf-8")


def check_kept_attestations() -> None:
    for path, case in cases("kept_attestations", change_types=("image",)):
        document = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
        files = reader_kept_files(document, kept_files_of(case["vector"]))
        ((named, kept),) = files.attestations.items()
        for pointer, value in case["set"].items():
            set_pointer(document, pointer, copy.deepcopy(value))
        data = _given_attestation(case, kept)
        if data is not None and isinstance(case["attestation"], dict) and case["attestation"]["register_follows"]:
            entry = next(ref for ref in document["evidence_refs"] if ref["digest"] == named)
            entry.update(digest=digest(data), size_bytes=len(data))
            entry["source"] = {**entry["source"], "digest": digest(data)}
            named = digest(data)
        files = dataclasses.replace(files, attestations={} if data is None else {named: data})
        car = CAR.model_validate(document, context=PACKAGED)
        change = change_of(car, ImageBuild, path)
        require(problem_lists(kept_attestation_problems(car, change, files)) == case["problems"], path)


def _record_and_files(document: dict[str, Any], by_path: Mapping[str, bytes]) -> tuple[CAR, KeptFiles]:
    return CAR.model_validate(document, context=PACKAGED), reader_kept_files(document, by_path)


def check_kept_files() -> None:
    """Every record, and every valid case, that keeps files passes every check a reader makes with them, and each kept
    file holds the bytes its register entry names."""
    signing_keys = vector_signing_keys()
    for change_type in CHANGE_TYPES:
        for held in sorted((VECTORS / KEPT_FILES / change_type).iterdir(), key=lambda node: node.name):
            if not held.name.endswith(".json"):
                continue
            name = f"{change_type}/{held.name.removesuffix('.json')}"
            path = f"{KEPT_FILES}/{name}.json"
            document = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
            record, files = _record_and_files(document, kept_files_of(name))
            require(kept_input_problems(record, files.inputs) == [], path)
            require(kept_file_problems(record, files, signing_keys, verify_es256) == [], path)
            by_path = {ref["path"]: ref for ref in document["evidence_refs"]}
            for relative, data in kept_files_of(name).items():
                ref = by_path[relative]
                require((digest(data), len(data)) == (ref["digest"], ref["size_bytes"]), path)
        root = VECTORS / KEPT_FILES / change_type / CASE_FOLDER
        valid = {each["name"]: each for each in read_vector("records_valid", change_type, "cases.json")}
        for held in sorted(root.iterdir(), key=lambda node: node.name) if root.is_dir() else []:
            stem = held.name.removesuffix(".json")
            case_name = next((each for each in (f"{change_type}_{stem}", stem) if each in valid), None)
            if case_name is None:
                raise NotReproducedError(
                    f"the installed wheel does not reproduce {KEPT_FILES}/{change_type}/{CASE_FOLDER}/{held.name}"
                )
            path = f"{KEPT_FILES}/{change_type}/{CASE_FOLDER}/{held.name}"
            document = case_document(valid_case(change_type, case_name))
            record, files = _record_and_files(document, kept_files_of_case(valid[case_name]))
            require(kept_input_problems(record, files.inputs) == [], path)
            require(kept_file_problems(record, files, signing_keys, verify_es256) == [], path)
            by_path = {ref["path"]: ref for ref in document["evidence_refs"]}
            for relative, data in case_files_of({"name": stem, "vector": f"{change_type}/"}).items():
                ref = by_path[relative]
                require((digest(data), len(data)) == (ref["digest"], ref["size_bytes"]), path)


def check_served_exceptions_kept() -> None:
    """The failed results a record names as excepted against the copy of the served exceptions its stage kept."""
    for path, case in cases("served_exceptions_kept", change_types=("iac",)):
        require(iac_case_problems(case) == case["problems"], path)
    for path, case in cases("served_exceptions_kept", change_types=("image",)):
        require(image_case_problems(case) == case["problems"], path)


# The vector each scanner check mapping a scanned record applies is a copy of: the project's own, the shipped one, or
# the one the server served.
SCANNER_CHECK_MAPPING_FILES = {
    "file": "iac/payments.json",
    "shipped": "iac/starter.json",
    "served": "iac/served_catalog.json",
}


def _scanner_evidence_files(record: dict[str, Any], folder: str) -> dict[str, Any]:
    """The files a scanned record's plan stage kept, read from the folder ``scanner_evidence/iac/<folder>``, keyed as
    ``KeptFiles`` keys them: the exceptions file as its bytes."""
    node = VECTORS / "scanner_evidence" / "iac" / folder

    def read(name: str) -> Any:
        return json.loads((node / name).read_text(encoding="utf-8"))

    scanners = record["stages"]["plan"]["scanners"]
    used = scanners["local_exceptions"]
    exceptions = {} if used is None else {used["digest"]: (node / PurePosixPath(used["copy_path"]).name).read_bytes()}
    reports = {report["tool"]: report for report in scanners["reports"]}
    documents = {
        digest_of(document): document
        for document in (
            load_document(path.read_text(encoding="utf-8"))
            for path in (*SHIPPED_DOCUMENTS.values(), *(VECTORS / "assertions").iterdir())
            if path.name.endswith(".yaml")
        )
    }
    return {
        "scanner_check_mappings": {
            each["copy_path"]: read_vector("scanner_check_mappings", SCANNER_CHECK_MAPPING_FILES[each["origin"]])
            for each in scanners["scanner_check_mappings"]
        },
        "observations": {reports[tool]["observations"]: read(f"{tool}_observations.json") for tool in reports},
        "reports": {reports[tool]["report_digest"]: read(f"{tool}_report.json") for tool in reports},
        "plans": {digest_of(read("plan.json")): read("plan.json")},
        "assertions": documents,
        "local_exceptions": exceptions,
        "served_exceptions": {},
        "inputs": {},
        "identities": {},
        "build_metadata": {},
        "attestations": {},
        "served_bundles": {},
        "platform_manifests": {},
        "package_counts": {},
        "vulnerability_database_metadata": {},
        "plan_readings": {},
        "image_indexes": {},
        "evaluation_files": {},
        "resolution_files": {},
    }


def check_scanner_evidence() -> None:
    """Each scanner evaluation of a scanned record that does not follow from what its stage kept is listed."""
    root = VECTORS / "scanner_evidence" / "iac"
    for folder in sorted(root.iterdir(), key=lambda node: node.name):
        if not (folder / "cases.json").is_file() or folder.name.endswith("runtime_check"):
            continue
        for path, case in cases("scanner_evidence", change_types=(f"iac/{folder.name}",)):
            given = json.loads((VECTORS / "records" / "iac" / f"{folder.name}.json").read_text(encoding="utf-8"))
            record = copy.deepcopy(given)
            for pointer, value in case.get("set_record", {}).items():
                set_pointer(record, pointer, copy.deepcopy(value))
            files = _scanner_evidence_files(given, folder.name)
            for part, key in case.get("drop_file", []):
                files[part].pop(key if key != "<plan>" else next(iter(files["plans"])))
            for part, key, pointer, value in case.get("edit_file", []):
                document = files[part][key if key != "<plan>" else next(iter(files["plans"]))]
                set_pointer(document, pointer, copy.deepcopy(value))
            car = CAR.model_validate(record, context={SKIP_INTEGRITY_CHECKS: True})
            kept = KeptFiles(**files)
            found = scanner_evidence_problems(car, kept) + local_exception_problems(car, kept)
            require(problem_lists(found) == case["problems"], path)


def check_runtime_scanner_evidence() -> None:
    """What does not follow from the report a runtime check kept, listed by the runtime scanner-problems reader."""
    for name in ("tracked_run_runtime_check", "local_run_runtime_check"):
        for path, case in cases("scanner_evidence", change_types=(f"iac/{name}",)):
            # A case changes the record of its folder unless it names another record of the vectors.
            vector = case.get("vector", name)
            document = json.loads((VECTORS / "records" / "iac" / f"{vector}.json").read_text(encoding="utf-8"))
            files = dict(kept_files_of(f"iac/{vector}"))
            for pointer, value in case.get("set_record", {}).items():
                set_pointer(document, pointer, copy.deepcopy(value))
            for file_path, pointer, value in case.get("edit_file", []):
                edited = json.loads(files[file_path])
                set_pointer(edited, pointer, copy.deepcopy(value))
                files[file_path] = canonical_bytes(edited)
                for ref in document["evidence_refs"]:
                    if ref["path"] == file_path:
                        ref["digest"], ref["size_bytes"] = digest(files[file_path]), len(files[file_path])
            car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
            change = change_of(car, IacRuntimeCheck, path)
            found = runtime_scanner_problems(car, change, reader_kept_files(document, files))
            require(problem_lists(found) == case["problems"], path)
