"""Regenerate the conformance vectors that are derived from code.

Compiler vectors: for every assertion under ``src/iltero_schemas/assertions``
and ``src/iltero_schemas/vectors/assertions``, the AST as JSON, its source
digest, and the compiled Rego module with its digest; ``COMPILER_VERSION``
and ``RUNTIME.digest`` (the digest of ``runtime.rego``) record what produced
them. Canonical vectors: the canonical bytes and digest of each value in
``src/iltero_schemas/vectors/canonical/values.json``, of each plan in
``canonical/iac/plan_values.json``, and of every case of the assertion-set and
change digests, from the inputs each case names; the keyed given file digest of each
plain digest of ``canonical/given_file_digest_cases.json`` under the vector key, or
why it is refused. Document vectors: the digest
of every scanner check mapping under ``vectors/scanner_check_mappings``, every context under
``vectors/contexts``, every event under ``vectors/events``, every identity
document under ``vectors/identities``, every record under ``vectors/records``,
every verification report under ``vectors/reports`` and every set of scanner
observations under ``vectors/scanner_observations``, each validated against
its model first. Redaction vectors: the built-in redaction policy, what
redaction and its check give for each case of ``vectors/redaction`` and
``vectors/redaction_problems``, what its check finds in each evaluation input of
``vectors/evaluation_input_redaction``, and the redacted state and its digest for each
state of ``redaction/iac/state_inputs.json``, inline or under ``raw_states``.
Run statement vectors: the digest of every run statement under
``vectors/run_statements``, its payload read as a run statement first (``sign_run_statement_vectors.py`` signs them).
Audit package vectors: the digest of every file of the sample audit package and of each statement's payload, each
statement read as an audit package statement first and checked to list exactly the files.
Audit package statements the model refuses: each case of ``audit_package_invalid_cases.py``, with its message. Audit
package archives: each archive of ``audit_package_archive_cases.py`` and what reading it gives. Audit package runs: each
case of ``audit_package_run_cases.py`` and what the run and cited file checks give. Audit package population tables and
period reports: the CSV file and the facts each case of ``audit_package_population_cases.py`` gives. Unsigned audit
packages: the archives of ``unsigned_audit_package_archives`` and each statement of
``unsigned_audit_package_statements``, with what reading each gives (``unsigned_audit_package_cases.py``).
CSV files: the file each case of ``csv_file_cases.py`` gives. Run list vectors:
the digest of each run list under ``vectors/run_lists``, and each case of ``run_list_invalid_cases.py`` with its
message.
Attached build record vectors: the manifests of ``attached_build_records`` and the manifests the reader refuses, in
``attached_build_records_invalid``, with the message each gives (``attached_build_record_vectors.py``).
Runtime evaluation file vectors: the sample file of each runtime check record, the files
``runtime_evaluation_files_invalid`` refuses and the cuts and sequences of ``numbered_files``, each with what reading,
cutting or checking it gives (``runtime_evaluation_file_cases.py``). Runtime resolution file vectors: the sample file
of each runtime check record that lists resolutions and the files ``runtime_resolution_files_invalid`` refuses, each
with what reading it gives (``runtime_resolution_file_cases.py``).
Report vectors: each verification report of ``vectors.vector_reports.REPORT_VECTORS``, as
``verifier.verification_report`` gives it for its source. Display words vectors: what ``display.render`` gives each
case of ``display_words/inputs.json``, its text or the message it is refused with. Image scanner report vectors: each
kept report and package counts document ``scanner_reports/image/cases.json`` names, kept from the file its case reads,
and the folder's ``digests.json``, the digest of every given and kept file. Prowler report vectors: the kept report,
observations and reading of ``scanner_reports/iac/prowler/report.json``, and its ``cases.json`` (from
``prowler_report_vector_cases.py``) with what reading each case gives. Vulnerability findings vectors: the input
part ``vulnerability_findings`` each case of ``vulnerability_findings/inputs.json`` gives. Vulnerability exception
vectors: the failed result the served exceptions cover, and each finding's outcome, in each case of
``vulnerability_exceptions/inputs.json``. Assertion applicability vectors: whether each activity evaluates each
shipped and vector assertion. Policy result vectors: what the evaluator's output, the four values of an evaluation, the
comparison of the policy results a server decides again, the ties of an input to its evaluation and the check of the
parts the server served give for each case of ``opa_output``, ``evaluation_fields``, ``policy_result_differences``,
``input_event_ties`` and ``served_input_parts``.
Each document folder but ``identities`` keeps its documents in the ``iac/`` or
``image/`` subfolder of their change type; the folder's one ``digests.json`` names each
document by its path from the folder. A ``digests.json`` this script does not
write is reported.

A changed runtime changes ``RUNTIME.digest``; review the diff of the vectors
as carefully as the code.

JSON Schema files: the schema of each document kind a model reads, under ``json_schemas`` (``schema_files``).
The table of vector folders in ``docs/03-conformance-vectors.md`` is written from ``vectors/folders.json``.

Usage: python scripts/refresh_vectors.py [--check]
"""

from __future__ import annotations

import json
import sys
from collections.abc import Collection
from pathlib import Path
from typing import Any

from assertion_applicability_cases import cases as assertion_applicability_cases
from attached_build_record_vectors import attached_build_record_vectors
from audit_package_archive_cases import audit_package_archive_vectors
from audit_package_given_files_cases import cases as audit_package_given_files_cases
from audit_package_invalid_cases import cases as audit_package_invalid_cases
from audit_package_population_cases import audit_package_population_vectors
from audit_package_run_cases import cases as audit_package_run_cases
from audit_package_vector_builders import check_cited_files_statement, digests_of
from csv_file_cases import csv_file_cases
from es256 import verify_es256
from pydantic import BaseModel
from redaction_vector_cases import redaction_vectors
from run_list_vector_digests import run_list_vectors
from scanner_report_vectors import scanner_report_vectors
from scanner_results_not_required_cases import cases as scanner_results_not_required_cases
from unsigned_audit_package_cases import unsigned_audit_package_vectors
from values_only_a_server_supplies_cases import cases as values_only_a_server_supplies_cases

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast import parse, source_digest, to_json
from iltero_schemas.canonical import (
    KEYED_PLAN_DIGEST_VERSIONS,
    REDACTED_PLAN_DIGEST_VERSIONS,
    canonical_assertion_set_bytes,
    canonical_bytes,
    canonical_change_bytes,
    canonical_keyed_plan_bytes,
    canonical_redacted_plan_bytes,
    digest,
    digest_of,
    keyed_addresses_named_in_plan,
    keyed_given_file_digest,
    keyed_plan_address_digest,
    keyed_plan_digest,
    redacted_plan_digest_of_kept,
)
from iltero_schemas.canonical.common.run_digest_key import PLAN_ADDRESS_DIGEST_RULE
from iltero_schemas.compiler import COMPILER_VERSION, RUNTIME_REGO, compile
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.served_exceptions import ServedExceptions
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH, MAX_RESOURCES
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_evaluation_files import RuntimeEvaluationFile
from iltero_schemas.models.iac.runtime_resolution_files import RuntimeResolutionFile
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_check_mapping_descriptor import ScannerCheckMappingDescriptor
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.schema_files import SCHEMA_FOLDER, schema_files
from iltero_schemas.statement import read_envelope, read_run_statement
from iltero_schemas.vectors.csv_files import CSV_FILE_VECTORS
from iltero_schemas.vectors.folder_table import with_folder_table
from iltero_schemas.vectors.policy_result_cases import (
    difference_cases,
    evaluation_field_cases,
    output_cases,
    served_part_cases,
    tie_cases,
)
from iltero_schemas.vectors.run_digest_key import vector_run_digest_key
from iltero_schemas.vectors.runtime_evaluation_file_cases import (
    FILES as RUNTIME_EVALUATION_FILES,
)
from iltero_schemas.vectors.runtime_evaluation_file_cases import (
    INVALID_FILES as RUNTIME_EVALUATION_FILES_INVALID,
)
from iltero_schemas.vectors.runtime_evaluation_file_cases import (
    NUMBERED as NUMBERED_FILES,
)
from iltero_schemas.vectors.runtime_evaluation_file_cases import (
    invalid_file_cases,
    numbered_file_cases,
    sample_files,
    written,
)
from iltero_schemas.vectors.runtime_resolution_file_cases import (
    FILES as RUNTIME_RESOLUTION_FILES,
)
from iltero_schemas.vectors.runtime_resolution_file_cases import (
    INVALID_FILES as RUNTIME_RESOLUTION_FILES_INVALID,
)
from iltero_schemas.vectors.runtime_resolution_file_cases import (
    invalid_file_cases as invalid_resolution_file_cases,
)
from iltero_schemas.vectors.runtime_resolution_file_cases import (
    sample_files as sample_resolution_files,
)
from iltero_schemas.vectors.vector_display_words import rendered_case
from iltero_schemas.vectors.vector_reports import REPORT_VECTORS, vector_report
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD
from iltero_schemas.vectors.vulnerability_exception_cases import expected_cases as expected_exception_cases
from iltero_schemas.vectors.vulnerability_findings_cases import expected_cases

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "src" / "iltero_schemas"
VECTORS = PACKAGE / "vectors"
COMPILER_VECTORS = VECTORS / "compiler"
CANONICAL_VECTORS = VECTORS / "canonical"
RUN_STATEMENT_VECTORS = VECTORS / "run_statements"
AUDIT_PACKAGE_VECTORS = VECTORS / "audit_packages"
AUDIT_PACKAGE_WITH_CITED_FILES_VECTORS = VECTORS / "audit_package_with_cited_files"
AUDIT_PACKAGE_INVALID_VECTORS = VECTORS / "audit_packages_invalid"
AUDIT_PACKAGE_ARCHIVE_VECTORS = VECTORS / "audit_package_archives"
AUDIT_PACKAGE_RUN_VECTORS = VECTORS / "audit_package_runs"
AUDIT_PACKAGE_GIVEN_FILES_VECTORS = VECTORS / "audit_packages_with_given_files"
REPORT_VECTORS_FOLDER = VECTORS / "reports"
DISPLAY_WORDS_VECTORS = VECTORS / "display_words"
VULNERABILITY_FINDINGS_VECTORS = VECTORS / "vulnerability_findings"
VULNERABILITY_EXCEPTION_VECTORS = VECTORS / "vulnerability_exceptions"
ASSERTION_APPLICABILITY_VECTORS = VECTORS / "assertion_applicability"
SCANNER_RESULTS_NOT_REQUIRED_VECTORS = VECTORS / "scanner_results_not_required"
CONFORMANCE_DOCUMENT = ROOT / "docs" / "03-conformance-vectors.md"
# Each folder holds one kind of document, and one digests.json that lists them all.
DOCUMENT_VECTORS: dict[Path, type[BaseModel]] = {
    VECTORS / "scanner_check_mappings": ScannerCheckMapping,
    VECTORS / "scanner_check_mapping_descriptors": ScannerCheckMappingDescriptor,
    VECTORS / "contexts": AssuranceContext,
    VECTORS / "events": AssuranceEvent,
    VECTORS / "identities": ResourceIdentities,
    VECTORS / "records": CAR,
    VECTORS / "reports": VerificationReport,
    VECTORS / "scanner_observations": ScannerObservations,
    VECTORS / RUNTIME_EVALUATION_FILES: RuntimeEvaluationFile,
    VECTORS / RUNTIME_RESOLUTION_FILES: RuntimeResolutionFile,
    VECTORS / "served_exceptions": ServedExceptions,
}


def _dump(document: object, *, ascii_only: bool = False) -> bytes:
    return json.dumps(document, indent=2, ensure_ascii=ascii_only).encode("utf-8") + b"\n"


def plan_address_vectors() -> dict[str, Any]:
    """``iac/plan_address_cases.json``: the rule, the message it keys, the limits and one worked address, then the cases
    with the keyed digests of each case's addresses, or the sentence that refuses its plan, written from the plan; the
    addresses a case lists are kept as written."""
    source = CANONICAL_VECTORS / "iac" / "plan_address_cases.json"
    cases: list[dict[str, Any]] = json.loads(source.read_text(encoding="utf-8"))["cases"]
    for case in cases:
        case.pop("keyed_digests", None)
        case.pop("refused", None)
        try:
            case["keyed_digests"] = keyed_addresses_named_in_plan(case["tool"], case["plan"], vector_run_digest_key())
        except ValueError as error:
            case["refused"] = str(error)
    worked = 'module.app.aws_s3_bucket.logs["a"]'
    message = {"rule": PLAN_ADDRESS_DIGEST_RULE, "tool": "terraform", "address": worked}
    return {
        "rule": PLAN_ADDRESS_DIGEST_RULE,
        "message": "the RFC 8785 canonical JSON of an object with the keys rule, tool and address, keyed as the other "
        "keyed digests are: HMAC-SHA-256 under the run's digest key, written hmac-sha256:<hex>",
        "maximum_addresses": MAX_RESOURCES,
        "maximum_address_length": ADDRESS_MAX_LENGTH,
        "single_address": {
            "tool": "terraform",
            "address": worked,
            "canonical_message": canonical_bytes(message).decode("utf-8"),
            "keyed_digest": keyed_plan_address_digest("terraform", worked, vector_run_digest_key()),
        },
        "cases": cases,
    }


def compiler_vectors() -> dict[str, bytes]:
    files: dict[str, bytes] = {
        "COMPILER_VERSION": f"{COMPILER_VERSION}\n".encode(),
        "RUNTIME.digest": f"{digest(RUNTIME_REGO.encode('utf-8'))}\n".encode(),
    }
    for path in (*SHIPPED_DOCUMENTS.values(), *(VECTORS / "assertions").iterdir()):
        if not path.name.endswith(".yaml"):
            continue
        assertion = parse(path.read_text(encoding="utf-8"))
        module = compile(assertion)
        name = path.name.removesuffix(".yaml")
        files[f"{name}.ast.json"] = json.dumps(to_json(assertion), indent=2, sort_keys=True).encode() + b"\n"
        files[f"{name}.digest"] = f"{source_digest(assertion)}\n".encode()
        files[f"{name}.rego"] = module.source
        files[f"{name}.rego.digest"] = f"{module.digest}\n".encode()
    return files


def canonical_vectors() -> dict[str, bytes]:
    values = json.loads((CANONICAL_VECTORS / "values.json").read_text(encoding="utf-8"))
    cases = []
    for name, value in values.items():
        encoded = canonical_bytes(value)
        cases.append({"name": name, "value": value, "canonical": encoded.decode("utf-8"), "digest": digest(encoded)})
    plans = json.loads((CANONICAL_VECTORS / "iac" / "plan_values.json").read_text(encoding="utf-8"))
    plan_cases = [
        {
            "name": name,
            "description": entry["description"],
            "tool": entry["tool"],
            "plan": entry["plan"],
            "keyed_canonical": canonical_keyed_plan_bytes(entry["tool"], entry["plan"]).decode("utf-8"),
            "keyed_version": KEYED_PLAN_DIGEST_VERSIONS[entry["tool"]],
            "keyed_digest": keyed_plan_digest(entry["tool"], entry["plan"], vector_run_digest_key()),
            "redacted_canonical": canonical_redacted_plan_bytes(entry["tool"], entry["plan"]).decode("utf-8"),
            "redacted_version": REDACTED_PLAN_DIGEST_VERSIONS[entry["tool"]],
            "redacted_digest": redacted_plan_digest_of_kept(entry["tool"], entry["plan"]),
        }
        for name, entry in plans.items()
    ]
    document = {"cases": plan_cases}
    sets = json.loads((CANONICAL_VECTORS / "assertion_set_cases.json").read_text(encoding="utf-8"))
    for case in sets["cases"]:
        encoded = canonical_assertion_set_bytes(tuple(triple) for triple in case["assertions"])
        case.update({"canonical": encoded.decode("utf-8"), "digest": digest(encoded)})
    changes = json.loads((CANONICAL_VECTORS / "change_digest_cases.json").read_text(encoding="utf-8"))
    for case in changes["cases"]:
        encoded = canonical_change_bytes(
            case["change_type"], case["unit"], case["environment_key"], case["checked_content"]
        )
        case.update({"canonical": encoded.decode("utf-8"), "digest": digest(encoded)})
    given_files = json.loads((CANONICAL_VECTORS / "given_file_digest_cases.json").read_text(encoding="utf-8"))
    for case in given_files["cases"]:
        case.pop("keyed_digest", None)
        case.pop("refused", None)
        try:
            case["keyed_digest"] = keyed_given_file_digest(case["plain_digest"], vector_run_digest_key())
        except ValueError as error:
            case["refused"] = str(error)
    return {
        "cases.json": _dump(cases),
        "iac/plan_address_cases.json": _dump(plan_address_vectors()),
        "iac/plan_digest_cases.json": _dump(document),
        "given_file_digest_cases.json": _dump(given_files),
        "assertion_set_cases.json": _dump(sets),
        "change_digest_cases.json": _dump(changes),
    }


def display_word_vectors() -> dict[Path, bytes]:
    """What ``render`` gives each case of ``display_words/inputs.json``: its text, or why it is refused."""
    cases = json.loads((DISPLAY_WORDS_VECTORS / "inputs.json").read_text(encoding="utf-8"))["cases"]
    return {DISPLAY_WORDS_VECTORS / "cases.json": _dump({"cases": [rendered_case(case) for case in cases]})}


def document_files(folder: Path) -> list[Path]:
    """Every document under ``folder`` other than its digests.json files, sorted by its path from the folder; a
    hidden file or folder (a name that starts with a dot), such as a copy an editor or macOS left there, is not a
    vector."""
    return sorted(
        (
            path
            for path in folder.rglob("*.json")
            if path.name != "digests.json" and not any(part.startswith(".") for part in path.relative_to(folder).parts)
        ),
        key=lambda path: path.relative_to(folder).as_posix(),
    )


def report_vectors() -> dict[Path, bytes]:
    """Every verification report of ``REPORT_VECTORS``, as the verifier writes it for its source."""
    return {
        REPORT_VECTORS_FOLDER / path: _dump(
            vector_report(path.split("/")[0], source, verify_es256).model_dump(mode="json", by_alias=True)
        )
        for path, source in REPORT_VECTORS.items()
    }


def document_vectors(written: dict[Path, bytes]) -> dict[Path, bytes]:
    """The digest of every document vector, each validated against its model first: as ``written`` gives it, or else
    as it is on disk."""
    expected = {}
    for folder, model in DOCUMENT_VECTORS.items():
        # Each document by its path from the folder, the name a case gives it.
        digests = {}
        paths = sorted(
            {*document_files(folder), *(path for path in written if path.is_relative_to(folder))},
            key=lambda path: path.relative_to(folder).as_posix(),
        )
        for path in paths:
            document = json.loads(written[path] if path in written else path.read_bytes())
            name = path.relative_to(folder).as_posix()
            # The packaged record cites the package's paths, which a record as uploaded does not.
            packaged = folder.name == "records" and name == PACKAGED_RECORD
            model.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True} if packaged else None)
            digests[name] = digest_of(document)
        expected[folder / "digests.json"] = json.dumps(digests, indent=2).encode("utf-8") + b"\n"
    return expected


def run_statement_vectors() -> dict[Path, bytes]:
    """The digest of every run statement under ``vectors/run_statements``: of its payload, read as a run statement
    first. The signature is not checked here: the tests check it."""
    digests = {}
    for path in document_files(RUN_STATEMENT_VECTORS):
        payload = read_envelope(path.read_bytes()).payload
        read_run_statement(payload)
        digests[path.relative_to(RUN_STATEMENT_VECTORS).as_posix()] = digest(payload)
    return {RUN_STATEMENT_VECTORS / "digests.json": json.dumps(digests, indent=2).encode("utf-8") + b"\n"}


def audit_package_vectors() -> dict[Path, bytes]:
    """The digest of every file of the sample audit package under ``vectors/audit_packages``, and of each statement's
    payload, after reading each statement and checking that it lists exactly the package's files; and the statements
    ``audit_packages_invalid`` holds, each with the message the model refuses it with; and the archives of
    ``audit_package_archives`` with what reading each gives."""
    digests = digests_of(AUDIT_PACKAGE_VECTORS)
    with_cited_files = check_cited_files_statement(AUDIT_PACKAGE_WITH_CITED_FILES_VECTORS, AUDIT_PACKAGE_VECTORS)
    return (
        {
            AUDIT_PACKAGE_VECTORS / "digests.json": json.dumps(digests, indent=2).encode("utf-8") + b"\n",
            AUDIT_PACKAGE_WITH_CITED_FILES_VECTORS / "digests.json": json.dumps(with_cited_files, indent=2).encode(
                "utf-8"
            )
            + b"\n",
            AUDIT_PACKAGE_INVALID_VECTORS / "cases.json": _dump(audit_package_invalid_cases(AUDIT_PACKAGE_VECTORS)),
            AUDIT_PACKAGE_RUN_VECTORS / "cases.json": _dump(audit_package_run_cases()),
            AUDIT_PACKAGE_GIVEN_FILES_VECTORS / "cases.json": _dump(audit_package_given_files_cases()),
            Path(str(CSV_FILE_VECTORS)) / "cases.json": _dump(csv_file_cases(), ascii_only=True),
        }
        | audit_package_archive_vectors(AUDIT_PACKAGE_VECTORS, AUDIT_PACKAGE_ARCHIVE_VECTORS)
        | audit_package_population_vectors()
        | unsigned_audit_package_vectors()
    )


def vulnerability_findings_vectors() -> dict[Path, bytes]:
    """What ``vulnerability_findings_input`` gives each case of ``vulnerability_findings/inputs.json``."""
    return {VULNERABILITY_FINDINGS_VECTORS / "cases.json": _dump(expected_cases())}


def vulnerability_exception_vectors() -> dict[Path, bytes]:
    """What ``excepted_findings_failure`` gives each case of ``vulnerability_exceptions/inputs.json``."""
    return {VULNERABILITY_EXCEPTION_VECTORS / "cases.json": _dump(expected_exception_cases())}


def policy_result_vectors() -> dict[Path, bytes]:
    """What the evaluator's output, the four values of an evaluation, the comparison of policy results, the ties of an
    input to its evaluation and the check of the parts the server served give for each case of the folder's
    ``inputs.json``."""
    cases = {
        "opa_output": output_cases(),
        "evaluation_fields": evaluation_field_cases(),
        "policy_result_differences": difference_cases(),
        "input_event_ties": tie_cases(),
        "served_input_parts": served_part_cases(),
    }
    return {VECTORS / folder / "cases.json": _dump({"cases": found}) for folder, found in cases.items()}


def runtime_evaluation_file_vectors() -> dict[Path, bytes]:
    """The sample file of each runtime check record, and what reading each file of ``runtime_evaluation_files_invalid``
    and cutting and checking the lists of ``numbered_files`` give."""
    files = sample_files()
    return {
        **{VECTORS / RUNTIME_EVALUATION_FILES / name: written(document) for name, document in files.items()},
        VECTORS / RUNTIME_EVALUATION_FILES_INVALID / "cases.json": written(invalid_file_cases(files)),
        VECTORS / NUMBERED_FILES / "cases.json": written(numbered_file_cases()),
    }


def runtime_resolution_file_vectors() -> dict[Path, bytes]:
    """The sample file of each runtime check record that lists resolutions, and what reading each file of
    ``runtime_resolution_files_invalid`` gives."""
    files = sample_resolution_files()
    return {
        **{VECTORS / RUNTIME_RESOLUTION_FILES / name: written(document) for name, document in files.items()},
        VECTORS / RUNTIME_RESOLUTION_FILES_INVALID / "cases.json": written(invalid_resolution_file_cases(files)),
    }


def folder_table_document() -> dict[Path, bytes]:
    """The conformance document with the table of vector folders written between its two markers."""
    text = CONFORMANCE_DOCUMENT.read_text(encoding="utf-8")
    return {CONFORMANCE_DOCUMENT: with_folder_table(text).encode()}


def unwritten_digests(vectors: Path, written: Collection[Path]) -> list[Path]:
    """Every digests.json under ``vectors`` that is not in ``written``: nothing would check it."""
    return sorted(set(vectors.rglob("digests.json")) - set(written))


def main(argv: list[str]) -> int:
    check = argv[1:] == ["--check"]
    if argv[1:] and not check:
        print(__doc__, file=sys.stderr)
        return 2
    expected = {COMPILER_VECTORS / name: data for name, data in compiler_vectors().items()}
    expected.update({CANONICAL_VECTORS / name: data for name, data in canonical_vectors().items()})
    expected.update(report_vectors())
    expected.update(runtime_evaluation_file_vectors())
    expected.update(runtime_resolution_file_vectors())
    expected.update(document_vectors(expected))
    expected.update(redaction_vectors())
    expected.update(run_statement_vectors())
    expected.update(audit_package_vectors())
    expected.update(run_list_vectors(VECTORS))
    expected.update(display_word_vectors())
    expected.update(attached_build_record_vectors(VECTORS))
    expected.update(scanner_report_vectors(VECTORS))
    expected.update(vulnerability_findings_vectors())
    expected.update(vulnerability_exception_vectors())
    expected.update(policy_result_vectors())
    expected[ASSERTION_APPLICABILITY_VECTORS / "cases.json"] = _dump(assertion_applicability_cases())
    expected[SCANNER_RESULTS_NOT_REQUIRED_VECTORS / "cases.json"] = _dump(scanner_results_not_required_cases())
    expected[VECTORS / "values_only_a_server_supplies" / "cases.json"] = _dump(values_only_a_server_supplies_cases())
    expected.update({SCHEMA_FOLDER / name: data for name, data in schema_files().items()})
    expected.update(folder_table_document())
    unwritten = unwritten_digests(VECTORS, expected) + sorted(set(SCHEMA_FOLDER.glob("*")) - set(expected))
    for path in unwritten:
        print(f"not written by this script: {path.relative_to(ROOT)}", file=sys.stderr)
    stale = [path for path, data in expected.items() if not path.exists() or path.read_bytes() != data]
    if check:
        for path in stale:
            print(f"out of date: {path.relative_to(ROOT)}", file=sys.stderr)
        return 1 if stale or unwritten else 0
    for path in stale:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(expected[path])
        print(f"wrote {path.relative_to(ROOT)}")
    return 1 if unwritten else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
