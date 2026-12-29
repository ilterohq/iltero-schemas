"""The conformance vectors are reproduced by this implementation.

A consumer that reproduces these files is conformant: canonical bytes and
digests, the AST and digest of every assertion, the compiled module bytes,
and the rejection path of every invalid document. The evaluation vectors run
each compiled module under the pinned evaluator with the capabilities
allowlist and compare the result.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, TypeAdapter

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast import AssertionSyntaxError, parse, source_digest, to_json
from iltero_schemas.ast.parse import parse_document
from iltero_schemas.bundle.build import member
from iltero_schemas.canonical import (
    CANONICALIZATION,
    KEYED_PLAN_DIGEST_VERSIONS,
    REDACTED_PLAN_DIGEST_VERSIONS,
    canonical_assertion_set_bytes,
    canonical_bytes,
    canonical_change_bytes,
    canonical_keyed_plan_bytes,
    canonical_redacted_plan_bytes,
    change_digest,
    digest,
    digest_of,
    keyed_given_file_digest,
    keyed_plan_digest,
    record_uuid,
    redacted_plan_digest_of_kept,
    required_assertion_digest,
)
from iltero_schemas.compiler import COMPILER_VERSION, RUNTIME_REGO, compile, package_of
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.events_file import events_file_bytes
from iltero_schemas.models.common.pinned_evaluator import evaluator_binary_result
from iltero_schemas.models.common.reference_time import ReferenceTime
from iltero_schemas.models.common.served_exceptions import ServedExceptions
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_evaluation_files import RuntimeEvaluationFile
from iltero_schemas.models.iac.runtime_resolution_files import RuntimeResolutionFile
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_check_mapping_descriptor import ScannerCheckMappingDescriptor
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.checkov import read_checkov
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_reports.trivy import read_trivy
from iltero_schemas.vectors import VECTORS as PACKAGED_VECTORS
from iltero_schemas.vectors.run_digest_key import vector_run_digest_key
from iltero_schemas.vectors.vector_reports import REPORT_VECTORS, report_source, vector_report
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD
from tests.conftest import (
    CHANGE_TYPES,
    EVALUATION_CASE_FILES,
    SPLIT_CASE_FOLDERS,
    VECTORS,
    documents,
    evaluate_with_opa,
    run_opa,
    visible,
)
from tests.records import (
    case_record,
)
from tests.server_runs import verify_es256

COMPILER = VECTORS / "compiler"
ASSERTION_FILES = [Path(str(path)) for path in SHIPPED_DOCUMENTS.values()] + sorted(
    (VECTORS / "assertions").glob("*.yaml")
)
CANONICAL_CASES = json.loads((VECTORS / "canonical" / "cases.json").read_text(encoding="utf-8"))
PLAN_DIGEST_DOCUMENT = json.loads(
    (VECTORS / "canonical" / "iac" / "plan_digest_cases.json").read_text(encoding="utf-8")
)
GIVEN_FILE_DIGEST_CASES = json.loads(
    (VECTORS / "canonical" / "given_file_digest_cases.json").read_text(encoding="utf-8")
)
ASSERTION_SET_CASES = json.loads((VECTORS / "canonical" / "assertion_set_cases.json").read_text(encoding="utf-8"))
CHANGE_DIGEST_CASES = json.loads((VECTORS / "canonical" / "change_digest_cases.json").read_text(encoding="utf-8"))
EVALUATION_CASES = [
    case
    for name in EVALUATION_CASE_FILES
    for case in json.loads((VECTORS / "evaluation" / name).read_text(encoding="utf-8"))
]
SERVER_HELD_PARTS_UNKNOWN = json.loads(
    (VECTORS / "evaluation" / "server_held_parts_unknown.json").read_text(encoding="utf-8")
)
APPROVALS = json.loads((VECTORS / "evaluation" / "approvals.json").read_text(encoding="utf-8"))
INVALID_EXPECTED = json.loads((VECTORS / "assertions_invalid" / "expected.json").read_text(encoding="utf-8"))
# Each folder holds one kind of document.
DOCUMENT_MODELS: dict[str, type[BaseModel]] = {
    "scanner_check_mappings": ScannerCheckMapping,
    "scanner_check_mapping_descriptors": ScannerCheckMappingDescriptor,
    "contexts": AssuranceContext,
    "events": AssuranceEvent,
    "identities": ResourceIdentities,
    "records": CAR,
    "reports": VerificationReport,
    "scanner_observations": ScannerObservations,
    "served_exceptions": ServedExceptions,
    "runtime_evaluation_files": RuntimeEvaluationFile,
    "runtime_resolution_files": RuntimeResolutionFile,
}
# Every document folder but scanner check mappings and identities, and every folder of their cases, holds one subfolder
# per change type it has documents of; events are of IaC changes only. A document folder also holds its one
# digests.json.
# Folders whose digests.json refresh_vectors.py writes without a document model: the run statements, whose digests are
# those of their payloads.
DIGESTED_WITHOUT_A_MODEL = frozenset({"run_statements"})
# The one file a split folder holds beside its change types' subfolders, where its cases of every change type share it:
# the trust sets the kept-bundle cases name, and those the run statement cases name.
SHARED_FILES = {"kept_bundles": "trust_sets.json", "run_statements_valid": "trust_sets.json"}
SPLIT_FOLDERS = (
    {
        folder: set(CHANGE_TYPES)
        for folder in (
            "contexts",
            "kept_bundles",
            "kept_files",
            "kept_inputs",
            "records",
            "reports",
            "run_statements",
            "run_statements_invalid",
            "run_statements_valid",
            "scanner_reports",
            "served_exceptions_kept",
            *SPLIT_CASE_FOLDERS,
        )
    }
    | {folder: {"image"} for folder in ("admission",)}
    | {
        folder: {"iac"}
        for folder in (
            "events",
            "scanner_check_mappings",
            "scanner_check_mappings_invalid",
            "scanner_check_mappings_project_invalid",
            "scanner_check_mappings_served_invalid",
            "scanner_check_mapping_descriptors",
            "scanner_check_mapping_descriptors_invalid",
            "scanner_observations",
            "scanner_evidence",
            "scanner_run_fills",
        )
    }
)
DIGESTS_FILE = "digests.json"
# Each document by its folder and its path from that folder.
DOCUMENT_FILES = sorted(
    (folder, path.relative_to(VECTORS / folder).as_posix()) for folder in DOCUMENT_MODELS for path in documents(folder)
)


# The three state assertions of the plan-stage scenario the context vector describes.
CONTEXT_SCENARIO = (
    "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",
    "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
    "ILT.IAC.RESOURCE.AWS.RDS.BACKUPS_KEPT_7_DAYS",
)


def _name(path: Path) -> str:
    return path.stem


@pytest.mark.parametrize("case", CANONICAL_CASES, ids=[c["name"] for c in CANONICAL_CASES])
def test_canonical_vector_is_reproduced(case: dict[str, Any]) -> None:
    encoded = canonical_bytes(case["value"])
    assert encoded.decode("utf-8") == case["canonical"]
    assert digest(encoded) == case["digest"]


@pytest.mark.parametrize("case", PLAN_DIGEST_DOCUMENT["cases"], ids=[c["name"] for c in PLAN_DIGEST_DOCUMENT["cases"]])
def test_plan_digest_vector_is_reproduced(case: dict[str, Any]) -> None:
    assert canonical_keyed_plan_bytes(case["tool"], case["plan"]).decode("utf-8") == case["keyed_canonical"]
    assert canonical_redacted_plan_bytes(case["tool"], case["plan"]).decode("utf-8") == case["redacted_canonical"]
    assert keyed_plan_digest(case["tool"], case["plan"], vector_run_digest_key()) == case["keyed_digest"]
    assert redacted_plan_digest_of_kept(case["tool"], case["plan"]) == case["redacted_digest"]


@pytest.mark.parametrize(
    "case", GIVEN_FILE_DIGEST_CASES["cases"], ids=[c["name"] for c in GIVEN_FILE_DIGEST_CASES["cases"]]
)
def test_given_file_digest_vector_is_reproduced(case: dict[str, Any]) -> None:
    if "refused" in case:
        assert "keyed_digest" not in case
        with pytest.raises(ValueError, match=re.escape(case["refused"])):
            keyed_given_file_digest(case["plain_digest"], vector_run_digest_key())
    else:
        assert keyed_given_file_digest(case["plain_digest"], vector_run_digest_key()) == case["keyed_digest"]


def test_the_given_file_digest_vectors_hold_keyed_and_refused_cases() -> None:
    assert {"keyed_digest" in case for case in GIVEN_FILE_DIGEST_CASES["cases"]} == {True, False}


@pytest.mark.parametrize("case", ASSERTION_SET_CASES["cases"], ids=[c["name"] for c in ASSERTION_SET_CASES["cases"]])
def test_required_assertion_digest_vector_is_reproduced(case: dict[str, Any]) -> None:
    triples = [tuple(triple) for triple in case["assertions"]]
    assert canonical_assertion_set_bytes(triples).decode("utf-8") == case["canonical"]
    assert required_assertion_digest(tuple(triple) for triple in case["assertions"]) == case["digest"]


@pytest.mark.parametrize("case", CHANGE_DIGEST_CASES["cases"], ids=[c["name"] for c in CHANGE_DIGEST_CASES["cases"]])
def test_change_digest_vector_is_reproduced(case: dict[str, Any]) -> None:
    parts = (case["change_type"], case["unit"], case["environment_key"], case["checked_content"])
    assert canonical_change_bytes(*parts).decode("utf-8") == case["canonical"]
    assert change_digest(*parts) == case["digest"]


def test_each_part_of_a_change_gives_another_change_digest() -> None:
    digests = [case["digest"] for case in CHANGE_DIGEST_CASES["cases"]]
    assert len(set(digests)) == len(digests)


def test_the_reversed_starter_set_names_the_same_assertions_in_reverse() -> None:
    cases = {case["name"]: case for case in ASSERTION_SET_CASES["cases"]}
    assert cases["starter_set_reversed"]["assertions"] == cases["starter_set"]["assertions"][::-1]
    assert cases["starter_set_reversed"]["digest"] == cases["starter_set"]["digest"]


def test_the_starter_set_vector_holds_every_starter_assertion() -> None:
    starter = next(c for c in ASSERTION_SET_CASES["cases"] if c["name"] == "starter_set")
    assert sorted(tuple(triple) for triple in starter["assertions"]) == sorted(
        (shipped.id, shipped.version, shipped.digest)
        for shipped in (member(path.read_text(encoding="utf-8")) for path in SHIPPED_DOCUMENTS.values())
    )


def test_the_pre_deploy_vector_names_its_change_by_the_change_digest() -> None:
    context = json.loads((VECTORS / "contexts" / "iac" / "pre_deploy_change.json").read_text(encoding="utf-8"))
    environment = context["organization_scope"]["environment"]
    key = environment["name"] if environment is not None else None
    plan = context["plan"]
    checked = {"kind": "plan", "digest": plan["digest"], "digest_version": plan["digest_version"], "tool": plan["tool"]}
    assert context["change"]["digest"] == change_digest("iac_change", "root", key, checked)


@pytest.mark.parametrize("case", PLAN_DIGEST_DOCUMENT["cases"], ids=[c["name"] for c in PLAN_DIGEST_DOCUMENT["cases"]])
def test_plan_digest_vectors_record_the_current_version_of_their_tool(case: dict[str, Any]) -> None:
    assert case["keyed_version"] == KEYED_PLAN_DIGEST_VERSIONS[case["tool"]]
    assert case["redacted_version"] == REDACTED_PLAN_DIGEST_VERSIONS[case["tool"]]


def test_compiler_vectors_record_the_compiler_version_and_runtime_digest() -> None:
    assert (COMPILER / "COMPILER_VERSION").read_text(encoding="utf-8") == f"{COMPILER_VERSION}\n"
    assert (COMPILER / "RUNTIME.digest").read_text(encoding="utf-8") == f"{digest(RUNTIME_REGO.encode('utf-8'))}\n"


def test_the_vectors_ship_inside_the_package() -> None:
    assert PACKAGED_VECTORS.joinpath("compiler", "COMPILER_VERSION").is_file()
    assert PACKAGED_VECTORS.joinpath("evaluation", "cases.json").is_file()


@pytest.mark.parametrize("path", ASSERTION_FILES, ids=_name)
def test_ast_and_source_digest_are_reproduced(path: Path) -> None:
    assertion = parse(path.read_text(encoding="utf-8"))
    expected = json.loads((COMPILER / f"{path.stem}.ast.json").read_text(encoding="utf-8"))
    assert to_json(assertion) == expected
    assert source_digest(assertion) == (COMPILER / f"{path.stem}.digest").read_text(encoding="utf-8").strip()


@pytest.mark.parametrize("path", ASSERTION_FILES, ids=_name)
def test_compiled_module_is_byte_identical(path: Path) -> None:
    module = compile(parse(path.read_text(encoding="utf-8")))
    assert module.source == (COMPILER / f"{path.stem}.rego").read_bytes()
    assert module.digest == (COMPILER / f"{path.stem}.rego.digest").read_text(encoding="utf-8").strip()
    assert module.assertion_id == path.stem
    assert module.package == package_of(path.stem)


def test_every_compiled_vector_has_its_source_and_nothing_else() -> None:
    stems = {p.stem for p in ASSERTION_FILES}
    generated = {p.name for p in visible(COMPILER)} - {"COMPILER_VERSION", "RUNTIME.digest"}
    assert generated == {f"{s}{suffix}" for s in stems for suffix in (".ast.json", ".digest", ".rego", ".rego.digest")}


@pytest.mark.parametrize("name", sorted(INVALID_EXPECTED), ids=str)
def test_invalid_document_is_rejected_at_the_expected_path(name: str) -> None:
    text = (VECTORS / "assertions_invalid" / f"{name}.yaml").read_text(encoding="utf-8")
    with pytest.raises(AssertionSyntaxError) as raised:
        parse(text)
    assert raised.value.issues[0].path == INVALID_EXPECTED[name]["path"]
    assert INVALID_EXPECTED[name]["message"] in raised.value.issues[0].message


def test_every_invalid_document_is_listed() -> None:
    assert {p.stem for p in (VECTORS / "assertions_invalid").glob("*.yaml")} == set(INVALID_EXPECTED)


def _context(path: str | Path) -> dict[str, bool] | None:
    """How a record vector is read: the packaged record cites package-root paths, so it is read as a reader reads a
    packaged record, without the checks that hold only for a record as uploaded."""
    return {SKIP_INTEGRITY_CHECKS: True} if Path(path).name == Path(PACKAGED_RECORD).name else None


@pytest.mark.parametrize(("folder", "path"), DOCUMENT_FILES, ids=str)
def test_document_vector_validates_and_its_digest_is_reproduced(folder: str, path: str) -> None:
    file = VECTORS / folder / path
    document = json.loads(file.read_text(encoding="utf-8"))
    DOCUMENT_MODELS[folder].model_validate(document, context=_context(path))
    digests = json.loads((VECTORS / folder / DIGESTS_FILE).read_text(encoding="utf-8"))
    assert digest_of(document) == digests[path]


@pytest.mark.parametrize(("folder", "path"), DOCUMENT_FILES, ids=str)
def test_document_vector_is_written_as_its_model_dumps_it(folder: str, path: str) -> None:
    # One form per document: every optional field written, null when it has no value.
    document = json.loads((VECTORS / folder / path).read_text(encoding="utf-8"))
    dumped = (
        DOCUMENT_MODELS[folder].model_validate(document, context=_context(path)).model_dump(mode="json", by_alias=True)
    )
    assert canonical_bytes(document) == canonical_bytes(dumped)


@pytest.mark.parametrize(("report", "source"), REPORT_VECTORS.items(), ids=list(REPORT_VECTORS))
def test_a_report_vector_is_the_report_the_verifier_gives_its_source(report: str, source: dict[str, Any]) -> None:
    written = json.loads((VECTORS / "reports" / report).read_text(encoding="utf-8"))
    given = vector_report(report.split("/")[0], source, verify_es256)
    assert written == given.model_dump(mode="json", by_alias=True)


def test_the_report_vectors_are_exactly_those_of_their_table() -> None:
    held = {path.relative_to(VECTORS / "reports").as_posix() for path in documents("reports")}
    assert held == set(REPORT_VECTORS)


@pytest.mark.parametrize(("report", "source"), REPORT_VECTORS.items(), ids=list(REPORT_VECTORS))
def test_a_report_vector_names_its_record_by_id_and_digest(report: str, source: dict[str, Any]) -> None:
    named = json.loads((VECTORS / "reports" / report).read_text(encoding="utf-8"))
    record = report_source(report.split("/")[0], source).record.model_dump(mode="json", by_alias=True)
    assert named["record"] == {"uuid": record["metadata"]["uuid"], "digest": digest_of(record)}


@pytest.mark.parametrize(("report", "source"), REPORT_VECTORS.items(), ids=list(REPORT_VECTORS))
def test_a_report_vectors_evaluator_binary_is_the_one_its_record_gives(report: str, source: dict[str, Any]) -> None:
    written = json.loads((VECTORS / "reports" / report).read_text(encoding="utf-8"))
    result = written["properties"]["evaluator_binary"]
    if written["trust_level"]["reason"] == "integrity_failed":
        # Nothing a record says of itself is taken once its integrity check failed.
        assert (result["state"], result["reason"]) == ("could_not_decide", "integrity_failed")
        return
    if source.get("without_evaluation_files") or source.get("without_resolution_files"):
        # A record whose files are not given decides no property.
        assert (result["state"], result["reason"]) == ("could_not_decide", "runtime_files_not_given")
        return
    events = report_source(report.split("/")[0], source).record.events_if_listed
    assert result == evaluator_binary_result(events).model_dump(mode="json")


@pytest.mark.parametrize("path", documents("records"), ids=lambda path: path.name)
def test_each_stage_names_its_events_file_by_the_digest_of_its_events(path: Path) -> None:
    record = CAR.model_validate(json.loads(path.read_text(encoding="utf-8")), context=_context(path.name))
    register = {ref.path: ref for ref in record.evidence_refs}
    for stage, kept in record.stages.items():
        if kept.events is None:
            # A runtime check keeps its evaluations in files its body lists, and no events file.
            assert record.events is None
            continue
        data = events_file_bytes([event for event in record.events_if_listed if event.evaluation.stage is stage])
        entry = register[kept.events.path]
        assert kept.events.digest == entry.digest == digest(data), stage
        assert (entry.size_bytes, entry.canonicalization) == (len(data), CANONICALIZATION), stage


@pytest.mark.parametrize("path", documents("records"), ids=lambda path: path.name)
def test_each_record_vector_has_the_id_its_run_and_unit_give(path: Path) -> None:
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["metadata"]["uuid"] == record_uuid(record["run"]["id"], record["unit"])


def test_the_vectors_hold_exactly_the_known_folders() -> None:
    folders = {path.name for path in visible(VECTORS) if path.is_dir() and path.name != "__pycache__"}
    known = {
        "admission",
        "attached_build_records",
        "attached_build_records_invalid",
        "apply_job_timing",
        "assertion_applicability",
        "assertion_origins",
        "identity_resolution",
        "external_scans",
        "scanner_run_fills",
        "audit_package_archives",
        "unsigned_audit_package_archives",
        "unsigned_audit_package_statements",
        "audit_package_period_reports",
        "audit_package_population_tables",
        "audit_package_reissues",
        "audit_package_runs",
        "audit_package_with_cited_files",
        "csv_files",
        "audit_packages",
        "audit_packages_invalid",
        "audit_packages_valid",
        "audit_packages_with_given_files",
        "audit_packages_with_run_lists",
        "run_list_chains",
        "run_list_reissues",
        "run_lists",
        "run_lists_invalid",
        "run_lists_valid",
        "assertions",
        "assertions_invalid",
        "attestations",
        "scanner_check_mappings_invalid",
        "scanner_check_mappings_project_invalid",
        "scanner_check_mappings_served_invalid",
        "scan_documents_invalid",
        "sent_document_splits",
        "sent_documents_invalid",
        "sent_documents_valid",
        "scanner_check_mapping_descriptors",
        "scanner_check_mapping_descriptors_invalid",
        "signing_keys",
        "run_digest_keys",
        "raw_plans",
        "raw_states",
        "saved_plans",
        "buildx",
        "canonical",
        "compiler",
        "contexts_invalid",
        "display_words",
        "evaluation",
        "identities_invalid",
        "identities_valid",
        "local_exceptions_invalid",
        "served_exceptions_invalid",
        "served_exceptions_kept",
        "kept_assertion_applicability",
        "scanner_results_not_required",
        "values_only_a_server_supplies",
        "kept_attestations",
        "kept_build_metadata",
        "evaluation_input_redaction",
        "evaluation_inputs",
        "unit_records",
        "kept_bundles",
        "kept_identities",
        "kept_inputs",
        "kept_plans",
        "kept_sent_documents",
        "opa",
        "records_integrity_failed",
        "records_invalid",
        "records_valid",
        "redaction",
        "redaction_problems",
        "plan_stage_recounts",
        "arguments_left_out",
        "arguments_that_refer_to_a_resource",
        "replan_recounts",
        "reports_expected",
        "reports_invalid",
        "run_statement_reissues",
        "run_statements",
        "run_statements_invalid",
        "run_statements_valid",
        "kept_files",
        "scanner_evidence",
        "scanner_reports",
        "scanner_verdicts",
        "subjects",
        "vulnerability_exceptions",
        "vulnerability_findings",
        "opa_output",
        "evaluation_fields",
        "policy_result_differences",
        "input_event_ties",
        "served_input_parts",
        "runtime_evaluation_files_invalid",
        "runtime_resolution_files_invalid",
        "numbered_files",
    }
    assert folders == known | set(DOCUMENT_MODELS)


@pytest.mark.parametrize("folder", sorted(SPLIT_FOLDERS))
def test_a_split_folder_holds_only_its_change_types_subfolders(folder: str) -> None:
    entries = [
        path
        for path in visible(VECTORS / folder)
        if not ((folder in DOCUMENT_MODELS or folder in DIGESTED_WITHOUT_A_MODEL) and path.name == DIGESTS_FILE)
        and path.name != SHARED_FILES.get(folder)
    ]
    assert {path.name for path in entries} == SPLIT_FOLDERS[folder]
    assert all(path.is_dir() for path in entries)


@pytest.mark.parametrize("folder", sorted(SPLIT_CASE_FOLDERS))
def test_a_change_types_cases_folder_holds_its_cases_file_and_nothing_else(folder: str) -> None:
    for change_type in SPLIT_FOLDERS[folder]:
        assert [path.name for path in visible(VECTORS / folder / change_type)] == ["cases.json"]


@pytest.mark.parametrize("folder", sorted(DOCUMENT_MODELS))
def test_every_document_vector_has_its_digest_and_nothing_else(folder: str) -> None:
    root = VECTORS / folder
    shipped = {
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() and not any(part.startswith(".") for part in path.relative_to(root).parts)
    }
    digests = json.loads((root / DIGESTS_FILE).read_text(encoding="utf-8"))
    assert shipped == {DIGESTS_FILE, *digests}
    assert list(digests) == sorted(digests)


# --- under the pinned evaluator ---------------------------------------------


@pytest.mark.parametrize("path", ASSERTION_FILES, ids=_name)
def test_compiled_module_checks_under_the_capabilities_and_is_fmt_stable(
    opa: Path, capabilities: Path, path: Path
) -> None:
    module = COMPILER / f"{path.stem}.rego"
    checked = run_opa(opa, "check", "--strict", "--capabilities", str(capabilities), str(module))
    assert checked.returncode == 0, checked.stderr
    formatted = run_opa(opa, "fmt", "--diff", str(module))
    assert formatted.returncode == 0 and formatted.stdout == "", formatted.stdout


def _build(opa: Path, capabilities: Path, directory: Path) -> subprocess.CompletedProcess[str]:
    return run_opa(
        opa, "build", "--capabilities", str(capabilities), "-b", str(directory), "-o", str(directory / "b.tar.gz")
    )


def test_all_compiled_modules_build_into_one_bundle(opa: Path, capabilities: Path, tmp_path: Path) -> None:
    for path in ASSERTION_FILES:
        (tmp_path / f"{path.stem}.rego").write_bytes((COMPILER / f"{path.stem}.rego").read_bytes())
    built = _build(opa, capabilities, tmp_path)
    assert built.returncode == 0, built.stderr


def test_an_id_that_prefixes_another_still_bundles(opa: Path, capabilities: Path, tmp_path: Path) -> None:
    for assertion_id in ("ACME.IAC.RESOURCE.AWS.RDS.STATUS", "ACME.IAC.RESOURCE.AWS.RDS.STATUS_EVALUATE"):
        document = {
            "apiVersion": "iltero.com/v1",
            "kind": "TechnicalAssertion",
            "metadata": {"id": assertion_id, "version": "1.0.0", "title": "t"},
            "spec": {
                "change_type": "iac_change",
                "stage": "plan",
                "target": {
                    "kind": "resource",
                    "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}],
                },
                "assert": {"path": "resource.after.x", "equal": 1},
            },
        }
        (tmp_path / f"{assertion_id}.rego").write_bytes(compile(parse_document(document)).source)
    built = _build(opa, capabilities, tmp_path)
    assert built.returncode == 0, built.stderr


@pytest.mark.parametrize(
    "policy",
    [
        "http.send({})",
        "time.now_ns()",
        'regex.match("a", "a")',
        "opa.runtime()",
        'rand.intn("a", 2)',
        'net.lookup_ip_addr("a")',
        'io.jwt.decode("a")',
    ],
)
def test_forbidden_builtin_is_refused_by_the_capabilities(
    opa: Path, capabilities: Path, tmp_path: Path, policy: str
) -> None:
    module = tmp_path / "policy.rego"
    module.write_text(f"package x\n\nr := {policy}\n", encoding="utf-8")
    checked = run_opa(opa, "check", "--capabilities", str(capabilities), str(module))
    assert checked.returncode != 0 and "undefined function" in checked.stderr


def _reference_times(value: Any) -> list[Any]:
    """Every reference time an evaluation input holds."""
    if isinstance(value, list):
        return [found for item in value for found in _reference_times(item)]
    if not isinstance(value, dict):
        return []
    here = [value["reference_time"]] if "reference_time" in value else []
    return here + [found for item in value.values() for found in _reference_times(item)]


@pytest.mark.parametrize("case", EVALUATION_CASES, ids=[c["name"] for c in EVALUATION_CASES])
def test_an_evaluation_input_states_each_reference_time_as_a_record_does(case: dict[str, Any]) -> None:
    for time in _reference_times(case["input"]):
        ReferenceTime.model_validate(time)


# The parts of a build's input, whose shapes no other activity shares: an evaluation case that gives one gives it whole.
BUILD_PARTS = ("artifact", "tests", "vulnerability_findings")


@pytest.mark.parametrize("case", EVALUATION_CASES, ids=[c["name"] for c in EVALUATION_CASES])
def test_each_build_part_an_evaluation_case_gives_is_one_an_input_may_carry(case: dict[str, Any]) -> None:
    # Most cases give only what their check reads, so only the parts a build's input carries whole are validated, each
    # against its own field of the input: a field the contract no longer has is refused.
    given = case["input"] if isinstance(case["input"], dict) else {}
    for part in BUILD_PARTS:
        if given.get(part) is not None:
            TypeAdapter(AssuranceContext.model_fields[part].annotation).validate_python(given[part])


@pytest.mark.parametrize("case", EVALUATION_CASES, ids=[c["name"] for c in EVALUATION_CASES])
def test_evaluation_vector_is_reproduced(opa: Path, capabilities: Path, case: dict[str, Any]) -> None:
    module = COMPILER / f"{case['assertion']}.rego"
    query = f"data.{package_of(case['assertion'])}.evaluate"
    evaluated = run_opa(
        opa,
        "eval",
        "--format",
        "json",
        "--strict-builtin-errors",
        "--capabilities",
        str(capabilities),
        "--data",
        str(module),
        "--stdin-input",
        query,
        stdin=json.dumps(case["input"]),
    )
    assert evaluated.returncode == 0, evaluated.stderr
    results = json.loads(evaluated.stdout)["result"][0]["expressions"][0]["value"]
    assert len(results) == 1
    result = results[0]
    expected = case["expected"]
    default_subject = case["input"].get("subject") if isinstance(case["input"], dict) else None
    assert result["subject"] == expected.get("subject", default_subject)
    assert result["status"] == expected["status"]
    assert result["reason"] == expected["reason"]
    assert result["observations"]["unknown"] == expected["unknown"]
    assert result["observations"]["when"] == expected["when"]
    if "predicates" in expected:
        assert result["observations"]["predicates"] == expected["predicates"]


@pytest.mark.parametrize(
    "case", SERVER_HELD_PARTS_UNKNOWN["cases"], ids=[c["name"] for c in SERVER_HELD_PARTS_UNKNOWN["cases"]]
)
def test_missing_server_held_parts_are_unknown_never_fail(opa: Path, capabilities: Path, case: dict[str, Any]) -> None:
    context = json.loads((VECTORS / "contexts" / SERVER_HELD_PARTS_UNKNOWN["context"]).read_text(encoding="utf-8"))
    context["evaluation"]["assertion"]["id"] = case["assertion"]
    assert case["server_held_parts"] in ("unknown_marker", "empty_list")
    if case["server_held_parts"] == "empty_list":
        for part in ("evaluations", "approvals"):
            context[part] = []
    result = evaluate_with_opa(
        opa, capabilities, COMPILER / f"{case['assertion']}.rego", package_of(case["assertion"]), context
    )
    expected = case["expected"]
    assert (result["status"], result["reason"]) == (expected["status"], expected["reason"])
    assert result["observations"]["unknown"] == expected["unknown"]
    assert result["observations"]["when"] == expected["when"]


@pytest.mark.parametrize("case", APPROVALS["cases"], ids=[c["name"] for c in APPROVALS["cases"]])
def test_an_approval_counts_for_its_change_or_its_run(opa: Path, capabilities: Path, case: dict[str, Any]) -> None:
    context = json.loads((VECTORS / "contexts" / APPROVALS["context"]).read_text(encoding="utf-8"))
    context["evaluation"]["assertion"]["id"] = case["assertion"]
    context.update(case["set"])
    AssuranceContext.model_validate(context)
    result = evaluate_with_opa(
        opa, capabilities, COMPILER / f"{case['assertion']}.rego", package_of(case["assertion"]), context
    )
    expected = case["expected"]
    assert (result["status"], result["reason"]) == (expected["status"], expected["reason"])
    exists = [
        p["status"] for p in result["observations"]["predicates"] if (p["clause"], p["op"]) == ("assert", "exists")
    ]
    assert exists == expected["branches"]


@pytest.mark.parametrize("assertion_id", CONTEXT_SCENARIO)
def test_the_scenario_assertions_pass_on_the_context_vector(opa: Path, capabilities: Path, assertion_id: str) -> None:
    context = json.loads((VECTORS / "contexts" / "iac" / "plan_resource.json").read_text(encoding="utf-8"))
    context["evaluation"]["assertion"]["id"] = assertion_id
    evaluated = run_opa(
        opa,
        "eval",
        "--format",
        "json",
        "--strict-builtin-errors",
        "--capabilities",
        str(capabilities),
        "--data",
        str(COMPILER / f"{assertion_id}.rego"),
        "--stdin-input",
        f"data.{package_of(assertion_id)}.evaluate",
        stdin=json.dumps(context),
    )
    assert evaluated.returncode == 0, evaluated.stderr
    result = json.loads(evaluated.stdout)["result"][0]["expressions"][0]["value"][0]
    assert result["status"] == "pass"
    assert result["subject"] == {"kind": "resource", "key": context["subject"]["key"]}


@pytest.mark.parametrize(
    ("applied", "status"),
    [({}, "pass"), ({"digest": "sha256:" + "b" * 64}, "fail")],
    ids=["the evaluated plan", "another plan"],
)
def test_plan_binding_decides_on_the_post_deploy_vector(
    opa: Path, capabilities: Path, applied: dict[str, str], status: str
) -> None:
    context = json.loads((VECTORS / "contexts" / "iac" / "post_deploy.json").read_text(encoding="utf-8"))
    context["deployment"]["plan"].update(applied)
    evaluated = run_opa(
        opa,
        "eval",
        "--format",
        "json",
        "--strict-builtin-errors",
        "--capabilities",
        str(capabilities),
        "--data",
        str(COMPILER / "ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES.rego"),
        "--stdin-input",
        f"data.{package_of('ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES')}.evaluate",
        stdin=json.dumps(context),
    )
    assert evaluated.returncode == 0, evaluated.stderr
    result = json.loads(evaluated.stdout)["result"][0]["expressions"][0]["value"][0]
    assert result["status"] == status
    assert result["subject"] == {"kind": "deployment", "key": context["subject"]["key"]}


_READS_THE_SUMMARY = """\
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.DEPLOYMENT.TEST.ONE_CHANGE
  version: "1.0.0"
  title: The apply changed one resource
spec:
  change_type: iac_change
  stage: post_deploy
  target:
    kind: deployment
  assert:
    path: deployment.apply.tool_data.summary.changed
    equal: 1
"""


def test_a_value_the_apply_log_lost_is_unknown_to_a_check_that_reads_it_and_nothing_to_one_that_does_not(
    opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    context = json.loads((VECTORS / "contexts" / "iac" / "post_deploy.json").read_text(encoding="utf-8"))
    context["deployment"]["apply"]["tool_data"]["summary"] = {"__unknown": True, "reason": "deployment_log_incomplete"}
    module = compile(parse(_READS_THE_SUMMARY))
    path = tmp_path / "one_change.rego"
    path.write_bytes(module.source)
    reads = evaluate_with_opa(opa, capabilities, path, module.package, context)
    assert reads["status"] == "unknown" and "deployment_log_incomplete" in json.dumps(reads)
    entry = COMPILER / "ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES.rego"
    ignores = evaluate_with_opa(
        opa,
        capabilities,
        entry,
        package_of("ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES"),
        context,
    )
    assert ignores["status"] == "pass"


@pytest.mark.parametrize("path", documents("scanner_check_mappings"), ids=_name)
def test_a_scanner_checks_digest_is_over_the_assertion_and_the_entry_as_the_copy_holds_them(path: Path) -> None:
    """An event names a scanner checks entry by this digest; a reader recomputes it from the copy's raw entry."""
    document = json.loads(path.read_text(encoding="utf-8"))
    for raw, entry in zip(
        document["spec"]["assertion_mappings"],
        ScannerCheckMapping.model_validate(document).spec.assertion_mappings,
        strict=True,
    ):
        for raw_checks, checks in zip(raw["scanner_checks"], entry.scanner_checks, strict=True):
            assert digest_of(
                {"assertion": raw["assertion"], "scanner_checks": raw_checks}
            ) == entry.scanner_checks_digest(checks)


SCANNER_REPORT_CASES = json.loads((VECTORS / "scanner_reports" / "iac" / "cases.json").read_text(encoding="utf-8"))
REPORT_READERS = {"checkov": read_checkov, "trivy": read_trivy}


@pytest.mark.parametrize("case", SCANNER_REPORT_CASES, ids=[c["name"] for c in SCANNER_REPORT_CASES])
def test_a_scanner_report_reads_into_its_observations(case: dict[str, Any]) -> None:
    """A real report, trimmed to what a reader reads, gives the same observations everywhere."""
    folder = VECTORS / "scanner_reports" / "iac"
    report = json.loads((folder / case["report"]).read_text(encoding="utf-8"))
    addresses = json.loads((folder / case["plan_addresses"]).read_text(encoding="utf-8"))
    source = Source(
        report_digest=digest_of(report),
        kept_plan_digest=case["kept_plan_digest"],
        rules_digest=None,
        configuration_digest=None,
        ran_by="pipeline",
        input_kind=None,
    )
    observed = REPORT_READERS[case["tool"]](report, addresses, source).model_dump(mode="json", by_alias=True)
    expected = json.loads((VECTORS / "scanner_observations" / "iac" / case["observations"]).read_text(encoding="utf-8"))
    assert observed == expected


def _case_records() -> list[tuple[str, dict[str, Any], dict[str, Any]]]:
    """Every record case's name, base record and record, its values set and removed."""
    out = []
    for folder in ("records_valid", "records_invalid", "records_integrity_failed"):
        for change_type in CHANGE_TYPES:
            path = VECTORS / folder / change_type / "cases.json"
            for case in json.loads(path.read_text(encoding="utf-8")):
                base = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
                out.append((case["name"], base, case_record(case)))
    return out


def test_a_cases_register_entry_for_a_file_of_its_record_names_that_files_size() -> None:
    stale = []
    for name, base, record in _case_records():
        sizes = {(ref["path"], ref["digest"]): ref["size_bytes"] for ref in base["evidence_refs"]}
        for ref in record.get("evidence_refs", []):
            if sizes.get((ref["path"], ref["digest"]), ref["size_bytes"]) != ref["size_bytes"]:
                stale.append(f"{name}: {ref['path']}")
    assert stale == []
