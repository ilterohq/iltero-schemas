"""The checks of ``check_wheel_verifies.py`` over records, reports and the documents a reader refuses or accepts."""

from __future__ import annotations

import copy
from functools import partial
from typing import Any

from wheel_check_support import (
    CHANGE_TYPES,
    NOTES,
    cases,
    patched,
    problem_lists,
    read_vector,
    refused_with,
    require,
    verify_es256,
)

from iltero_schemas.canonical import canonical_bytes, digest_of
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.served_exceptions import ServedExceptions
from iltero_schemas.models.common.stages import integrity_problems
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.iac.local_exceptions import LocalExceptions
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping, check_project_mapping
from iltero_schemas.models.iac.scanner_check_mapping_descriptor import ScannerCheckMappingDescriptor
from iltero_schemas.models.image.attached_build_record import read_attached_build_record
from iltero_schemas.scanner_check_mappings.iac.descriptor import check_scanner_check_mapping_descriptor
from iltero_schemas.scanner_check_mappings.iac.served import served_mapping_problems
from iltero_schemas.vectors.paths import HAND_MADE_RECORDS, VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer
from iltero_schemas.vectors.vector_reports import REPORT_VECTORS, report_source, vector_report
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import scanner_check_mapping_keys
from iltero_schemas.verifier.record_results import record_results


def check_reports_expected() -> None:
    """The result a verifier gives each property of each case, and each whole report of ``reports/``."""
    for change_type in CHANGE_TYPES:
        for path, case in cases("reports_expected", change_types=(change_type,)):
            source: dict[str, Any] = {
                "every_accepted_record_required": False,
                **{key: case[key] for key in ("record", "run_statement", "operator_trust_file") if key in case},
            }
            if "case" in case["record"]:
                given = report_source(change_type, source)
                problems = ACTIVITIES[given.record.change.activity].kept_scanner_report_problems(
                    given.record, given.files
                )
                found = record_results(given.record, given.files, finished=False, scanner_report_problems=problems)[
                    case["property"]
                ]
            elif case["record"].get("vector") in HAND_MADE_RECORDS:
                NOTES.append(f"not reproduced, the record keeps no file a reader could check: {path}")
                continue
            else:
                found = getattr(vector_report(change_type, source, verify_es256).properties, case["property"])
            require((found.state, found.reason) == (case["state"], case["reason"]), path)
    for name, report_of in REPORT_VECTORS.items():
        report = vector_report(name.split("/")[0], report_of, verify_es256).model_dump(mode="json", by_alias=True)
        require(report == read_vector("reports", *name.split("/")), f"reports/{name}")


def check_records() -> None:
    for path, case in cases("records_invalid", change_types=CHANGE_TYPES):
        refused_with(path, case["message"], CAR.model_validate, patched(case, "records"), exact=False)
    for path, case in cases("records_valid", change_types=CHANGE_TYPES):
        document = patched(case, "records")
        dumped = CAR.model_validate(document).model_dump(mode="json", by_alias=True)
        require(canonical_bytes(document) == canonical_bytes(dumped), path)
    for path, case in cases("records_integrity_failed", change_types=CHANGE_TYPES):
        document = patched(case, "records")
        refused_with(path, " ".join(case["problems"][0]), CAR.model_validate, document, exact=False)
        car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
        require(problem_lists(integrity_problems(car)) == case["problems"], path)


def check_documents() -> None:
    """Each invalid document a reader refuses with the sentence its case holds, and each valid one it accepts."""
    models: tuple[tuple[str, str, Any, tuple[str, ...]], ...] = (
        ("reports_invalid", "reports", VerificationReport, CHANGE_TYPES),
        ("contexts_invalid", "contexts", AssuranceContext, CHANGE_TYPES),
        ("identities_invalid", "identities", ResourceIdentities, ("",)),
        ("local_exceptions_invalid", "", LocalExceptions, ("",)),
        ("served_exceptions_invalid", "served_exceptions", ServedExceptions, ("",)),
        ("scanner_check_mappings_invalid", "scanner_check_mappings", ScannerCheckMapping, ("iac",)),
    )
    for folder, base, model, change_types in models:
        for path, case in cases(folder, change_types=change_types):
            refused_with(path, case["message"], model.model_validate, patched(case, base), exact=False)
    for path, case in cases("identities_valid"):
        require(ResourceIdentities.model_validate(patched(case, "identities")) is not None, path)
    for path, case in cases("scanner_check_mappings_project_invalid", change_types=("iac",)):
        mapping = ScannerCheckMapping.model_validate(patched(case, "scanner_check_mappings"))
        refused_with(path, case["message"], check_project_mapping, mapping, exact=False)
    for path, case in cases("scanner_check_mappings_served_invalid", change_types=("iac",)):
        mapping = ScannerCheckMapping.model_validate(patched(case, "scanner_check_mappings"))
        require(problem_lists(served_mapping_problems(mapping)) == case["problems"], path)


def _read_attached(case: dict[str, Any]) -> object:
    return read_attached_build_record(case["manifest"].encode("utf-8"), case["image_digest"])


def check_attached_build_records() -> None:
    folder = VECTORS / "attached_build_records"
    for path, case in cases("attached_build_records", "cases.json"):
        read = read_attached_build_record((folder / case["manifest"]).read_bytes(), case["image_digest"])
        require({"digest": read.record.digest, "size": read.record.size} == case["record_layer"], path)
        statement = {"digest": read.run_statement.digest, "size": read.run_statement.size}
        require(statement == case["run_statement_layer"], path)
    for path, case in cases("attached_build_records_invalid"):
        refused_with(path, case["message"], _read_attached, case)


def check_scanner_check_mapping_descriptors() -> None:
    folder = ("scanner_check_mapping_descriptors", "iac")
    served = read_vector(*folder, "served_catalog.json")
    keys = {**run_statement_vector_keys(), **scanner_check_mapping_keys()}
    checked = check_scanner_check_mapping_descriptor(ScannerCheckMappingDescriptor.model_validate(served), keys)
    path = "/".join((*folder, "served_catalog.json"))
    require(checked.descriptor_digest == digest_of(served), path)
    for path, case in cases("scanner_check_mapping_descriptors_invalid", change_types=("iac",)):
        document = copy.deepcopy(served)
        for pointer, value in case["set"].items():
            set_pointer(document, pointer, copy.deepcopy(value))
        for pointer in case["remove"]:
            remove_pointer(document, pointer)
        if case["refused_by"] == "model":
            refused_with(path, case["message"], ScannerCheckMappingDescriptor.model_validate, document, exact=False)
        else:
            descriptor = ScannerCheckMappingDescriptor.model_validate(document)
            refused_with(
                path,
                case["message"],
                partial(check_scanner_check_mapping_descriptor, keys=keys),
                descriptor,
                exact=False,
            )
