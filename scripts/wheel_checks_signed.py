"""The checks of ``check_wheel_verifies.py`` over what the server signs: run statements, run lists, audit packages and
admission, with the cases that re-issue them, pack them and count the runs they list."""

from __future__ import annotations

import base64
import io
import json
from typing import Any

from wheel_check_support import cases, read_vector, refused_with, require, verify_es256

from iltero_schemas.admission import admit_image
from iltero_schemas.audit_package import (
    NO_GIVEN_FILES,
    ArchiveIncompleteError,
    AuditPackageError,
    PackagedRun,
    ReadAuditPackage,
    RecordRead,
    audit_package_reissue_differences,
    cited_files,
    packaged_runs,
    read_audit_package,
    read_audit_package_statement,
    read_unsigned_audit_package,
    read_unsigned_audit_package_statement,
    run_problems,
    server_files,
    verify_audit_package_statement,
)
from iltero_schemas.audit_package import read_envelope as read_audit_package_envelope
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.audit_package import AuditPackageStatement
from iltero_schemas.models.common.run_list import RunListStatement
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.run_list import (
    RunListError,
    listed_record_problems,
    listed_statement_problems,
    package_population,
    read_envelope,
    read_run_list_for_comparison,
    read_run_list_statement,
    run_list_chain_problems,
    run_list_content_digest,
    run_list_reissue_differences,
    verify_run_list,
)
from iltero_schemas.statement import (
    RunStatementError,
    compare_record,
    read_run_statement,
    reissue_differences,
    verify_run_statement,
)
from iltero_schemas.statement import read_envelope as read_run_statement_envelope
from iltero_schemas.vectors.audit_package_given_files import case_result as given_files_case_result
from iltero_schemas.vectors.audit_package_population_inputs import archive_files, case_csv, case_period_report
from iltero_schemas.vectors.audit_package_run_inputs import (
    cited_files_of,
    package_statement_with_cited_files,
    packaged_runs_of,
    run_problems_of,
    sample_record,
    sample_run_statement,
)
from iltero_schemas.vectors.csv_files import case_bytes as csv_file_case_bytes
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.run_statement_case_files import run_statement_case_paths
from iltero_schemas.vectors.vector_admission import ADMISSION_CASES, case_inputs, expectations_of
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys, tracked_records
from iltero_schemas.vectors.vector_trust_sets import (
    AUDIT_PACKAGE_TRUST_SETS,
    RUN_LIST_TRUST_SETS,
    RUN_STATEMENT_TRUST_SETS,
    vector_trust_sets,
)

CHANGE_TYPES = ("iac", "image")
RECORD_WITH_CITED_FILES = "iac/tracked_run_post_verify.json"


def _encoded(value: Any) -> bytes:
    return json.dumps(value).encode("utf-8")


def _read_run_statement_payload(envelope: bytes) -> RunStatement:
    return RunStatement.model_validate(strict_json(read_run_statement_envelope(envelope).payload, "a payload"))


def check_run_statements() -> None:
    trust_sets = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
    for name in tracked_records():
        path = f"run_statements/{name}"
        trust = trust_sets["development"]
        verified = verify_run_statement((VECTORS / "run_statements" / name).read_bytes(), trust, verify_es256)
        found = compare_record(case_record({"record": name}), verified, trust, case_kept_files({"record": name}))
        require(found.listed_as == "subject" and found.differences == [], path)
        record_digest = digest((VECTORS / "records" / name).read_bytes())
        require([each.record_digest for each in verified.statement.subject] == [record_digest], path)
    for folder, change_type, file in run_statement_case_paths():
        for path, case in cases(folder, file, change_types=(change_type,)):
            trust = trust_sets[case["trust_set"]]
            envelope = _encoded(case["envelope"])
            if "payload_rule" in case:
                refused_with(path, case["payload_rule"], _read_run_statement_payload, envelope)
            elif "refused" in case:
                try:
                    verify_run_statement(envelope, trust, verify_es256)
                except RunStatementError as refused:
                    require(refused.reason == case["refused"], path)
                else:
                    require(False, path)
            else:
                verified = verify_run_statement(envelope, trust, verify_es256)
                found = compare_record(
                    case_record(case), verified, trust, case_kept_files(case), case.get("unpackaged_paths")
                )
                require([each.reason for each in found.differences] == case["differences"], path)
                require((found.listed_as, found.replaced_by) == (case["listed_as"], case["replaced_by"]), path)
                require([each.reason for each in found.notes] == case["notes"], path)
                shown = [{"stage": each.stage, "part": each.part} for each in found.not_compared]
                require(shown == case["not_compared"], path)


def check_run_statement_reissues() -> None:
    for path, case in cases("run_statement_reissues"):
        reissued = read_run_statement(read_run_statement_envelope(_encoded(case["reissued"])).payload)
        found = reissue_differences(_encoded(case["replaced"]), reissued)
        require([each.reason for each in found] == case["differences"], path)


def check_run_lists() -> None:
    trust_sets = vector_trust_sets(RUN_LIST_TRUST_SETS)
    statement_trust_sets = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
    for path, case in cases("run_lists_valid"):
        verified = verify_run_list((VECTORS / case["file"]).read_bytes(), trust_sets[case["trust_set"]], verify_es256)
        predicate = verified.statement.predicate
        found = (predicate.period_start, predicate.listing, predicate.run_count)
        require(found == (case["period_start"], case["listing"], case["run_count"]), path)
        require(run_list_content_digest(verified.statement) == case["content_digest"], path)
    for path, case in cases("run_lists_invalid", "signed_cases.json"):
        try:
            verify_run_list(_encoded(case["envelope"]), trust_sets[case["trust_set"]], verify_es256)
        except RunListError as refused:
            require(refused.reason == case["refused"], path)
        else:
            require(False, path)
    for path, case in cases("run_lists_invalid"):
        refused_with(path, case["message"], RunListStatement.model_validate, case["statement"])
    for path, case in cases("run_list_reissues"):
        reissued = read_run_list_statement(read_envelope(_encoded(case["reissued"])).payload)
        differences = run_list_reissue_differences(_encoded(case["replaced"]), reissued)
        require([each.reason for each in differences] == case["differences"], path)
        require([each.problem for each in differences] == case["problems"], path)
    for path, case in cases("run_list_chains"):
        keys = trust_sets[case["trust_set"]]
        lists = [verify_run_list(_encoded(each), keys, verify_es256) for each in case["run_lists"]]
        compared = [read_run_list_for_comparison(_encoded(each), keys, verify_es256) for each in case["compared"]]
        statements = [
            verify_run_statement(_encoded(each["envelope"]), statement_trust_sets[each["trust_set"]], verify_es256)
            for each in case["run_statements"]
        ]
        records = [case_record({"record": name}) for name in case["records"]]
        checked_for = {"organization_id": case["organization_id"], "server": case["server"]}
        found_statements = listed_statement_problems(lists, statements, **checked_for)
        problems = [
            *run_list_chain_problems(lists, compared),
            *found_statements.problems,
            *listed_record_problems(lists, records, **checked_for),
        ]
        unique = list(dict.fromkeys((each.reason, each.problem) for each in problems))
        require([reason for reason, _ in unique] == case["problems"], path)
        require([each.reason for each in found_statements.notes] == case["notes"], path)


def _verified_package(case: dict[str, Any]) -> tuple[Any, list[PackagedRun]]:
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    package = ReadAuditPackage(verify_audit_package_statement(_encoded(case["package"]), keys, verify_es256))
    return package, packaged_runs(package)


def _population_of(case: dict[str, Any]) -> Any:
    """What ``package_population`` gives for a case of ``audit_packages_with_run_lists``: the package and its files as
    the case holds them, under the development trust sets."""
    statement_keys = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)["development"]
    list_keys = vector_trust_sets(RUN_LIST_TRUST_SETS)["development"]
    package, runs = _verified_package(case)
    statements = {
        each.run_id: verify_run_statement(_encoded(case["files"][each.statement_path]), statement_keys, verify_es256)
        for each in runs
        if each.statement_path is not None
    }
    packaged: dict[str, Any] = {}
    for name in sorted(name for name in case["files"] if name.startswith("run-lists/")):
        try:
            packaged[name] = verify_run_list(_encoded(case["files"][name]), list_keys, verify_es256)
        except RunListError as error:
            packaged[name] = error
    given = [verify_run_list(_encoded(each), list_keys, verify_es256) for each in case["given_run_lists"]]
    return package_population(package, runs, statements, packaged, given)


def check_audit_package_populations() -> None:
    for path, case in cases("audit_packages_with_run_lists"):
        population = _population_of(case)
        require([each.reason for each in population.problems] == case["problems"], path)
        require([each.reason for each in population.notes] == case["notes"], path)
        require(population.months_checked == case["months_checked"], path)
        not_checked = [{"month": each.month, "reason": each.reason} for each in population.months_not_checked]
        require(not_checked == case["months_not_checked"], path)


def check_audit_package_tables() -> None:
    """The population table and the period report facts of each case, built from the case's inputs and compared with
    the file the case names, byte for byte."""
    for folder, build in (
        ("audit_package_population_tables", case_csv),
        ("audit_package_period_reports", case_period_report),
    ):
        for path, case in cases(folder):
            require(build(case, verify_es256) == (VECTORS / folder / case["file"]).read_bytes(), path)


def check_csv_files() -> None:
    """The bytes of the CSV file each case of ``csv_files`` names, written from its header and rows."""
    for path, case in cases("csv_files"):
        require(csv_file_case_bytes(case) == case["csv"].encode("utf-8"), path)


def _archive_view(data: bytes, trust_set: str) -> dict[str, Any]:
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)[trust_set]
    try:
        opened = read_audit_package(io.BytesIO(data), keys, verify_es256)
        files = [{"path": file.path, "size": sum(map(len, file.chunks))} for file in opened.files()]
    except ArchiveIncompleteError as error:
        missing = [{"path": each.path, "digest": each.digest, "size": each.size} for each in error.missing]
        return {"refused": {"reason": error.reason, "message": str(error)}, "missing": {"files": missing}}
    except AuditPackageError as error:
        return {"refused": {"reason": error.reason, "message": str(error)}}
    verified = opened.package.verified
    return {"statement_digest": verified.digest, "key_id": verified.key.key_id, "files": files}


def check_audit_package_archives() -> None:
    """Each archive, read as a stream to its end: the files it gives, or the refusal and what it still lacked."""
    for path, case in cases("audit_package_archives"):
        data = (VECTORS / "audit_package_archives" / case["archive"]).read_bytes()
        expected = {
            key: value
            for key, value in case.items()
            if key in {"files", "missing", "refused", "statement_digest", "key_id"}
        }
        require(_archive_view(data, case["trust_set"]) == expected, path)


def check_unsigned_audit_packages() -> None:
    """Each unsigned archive, read by the reader its case names, and each unsigned statement."""
    for path, case in cases("unsigned_audit_package_archives"):
        data = (VECTORS / case["archive_folder"] / case["archive"]).read_bytes()
        try:
            opened = (
                read_unsigned_audit_package(io.BytesIO(data))
                if case["reader"] == "unsigned"
                else read_audit_package(
                    io.BytesIO(data), vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"], verify_es256
                )
            )
            files = [{"path": file.path, "size": sum(map(len, file.chunks))} for file in opened.files()]
        except AuditPackageError as error:
            require(case["refused"] == {"reason": error.reason, "message": str(error)}, path)
            continue
        require(case["signed"] == opened.package.signed, path)
        require((case["statement_digest"], case["files"]) == (opened.package.digest, files), path)
    for path, case in cases("unsigned_audit_package_statements"):
        try:
            payload = base64.b64decode(case["payload_base64"]) if "payload_base64" in case else case["payload"].encode()
            read = read_unsigned_audit_package_statement(payload)
        except AuditPackageError as error:
            require(case["refused"] == {"reason": error.reason, "message": str(error)}, path)
            continue
        require(case["statement_digest"] == read.digest, path)


def check_audit_packages() -> None:
    trust_sets = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)
    folder = VECTORS / "audit_packages" / "statements"
    for name, trust_set in (
        ("valid", "development"),
        ("reissued_rebuilt", "development"),
        ("reissued_signing_key_revoked", "audit_package_key_revoked"),
    ):
        data = (folder / f"{name}.json").read_bytes()
        verified = verify_audit_package_statement(data, trust_sets[trust_set], verify_es256)
        path = f"audit_packages/statements/{name}.json"
        require(verified.digest == digest(read_audit_package_envelope(data).payload), path)
        require(verified.statement == read_audit_package_statement(read_audit_package_envelope(data).payload), path)
    for path, case in cases("audit_packages_valid"):
        data = _encoded(case["envelope"])
        verified = verify_audit_package_statement(data, trust_sets[case["trust_set"]], verify_es256)
        require(verified.digest == digest(read_audit_package_envelope(data).payload), path)
    for path, case in cases("audit_packages_invalid", "signed_cases.json"):
        try:
            verify_audit_package_statement(_encoded(case["envelope"]), trust_sets[case["trust_set"]], verify_es256)
        except AuditPackageError as refused:
            require((refused.reason, str(refused)) == (case["reason"], case["message"]), path)
        else:
            require(False, path)
    for path, case in cases("audit_packages_invalid"):
        refused_with(path, case["message"], AuditPackageStatement.model_validate, case["statement"])


def check_audit_package_reissues() -> None:
    for path, case in cases("audit_package_reissues"):
        reissued = read_audit_package_statement(read_audit_package_envelope(_encoded(case["reissued"])).payload)
        found = audit_package_reissue_differences(_encoded(case["replaced"]), reissued)
        require([each.reason for each in found] == case["differences"], path)
        require([each.problem for each in found] == case["problems"], path)


def check_audit_package_runs() -> None:
    """The runs of a package and the files each cites, and the packaged sample that lists every cited file."""
    for path, case in cases("audit_package_runs", key="packaged_runs"):
        require({"runs": case["runs"], "server_files": case["server_files"]} == packaged_runs_of(case), path)
    for path, case in cases("audit_package_runs", key="run_problems"):
        require(case["problems"] == run_problems_of(case), path)
    for path, case in cases("audit_package_runs", key="cited_files"):
        require(
            {key: case[key] for key in ("problems", "not_held", "sources", "complete", "given_not_cited", "listing")}
            == cited_files_of(case),
            path,
        )
    path = "audit_package_with_cited_files/statement.json"
    statement = package_statement_with_cited_files()
    (packaged,) = packaged_runs(statement)
    record, run_statement = sample_record(), sample_run_statement()
    found = cited_files(record, packaged, statement, NO_GIVEN_FILES)
    require(found.problems == () and found.not_held == (), path)
    require(server_files(statement.verified) == [], path)
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    data = (VECTORS / "audit_package_with_cited_files" / "statement.json").read_bytes()
    require(verify_audit_package_statement(data, keys, verify_es256).digest == statement.digest, path)
    require(read_vector("audit_package_with_cited_files", "digests.json")["statement.json"] == statement.digest, path)
    comparison = compare_record(
        record, run_statement, run_statement_vector_keys(), case_kept_files({"record": RECORD_WITH_CITED_FILES})
    )
    require((comparison.differences, comparison.listed_as) == ([], "subject"), path)
    _, held_files = archive_files("a_package_with_every_file_its_record_cites.tar.gz", "development", verify_es256)
    problems = run_problems(
        packaged,
        run_statement,
        statement.statement.predicate,
        {"root": RecordRead.of(record, comparison)},
        files=held_files,
    )
    require(problems == [], path)
    for path, case in cases("audit_packages_with_given_files"):
        given_found = given_files_case_result(case, verify_es256)
        require({key: case[key] for key in given_found} == given_found, path)


def check_admission() -> None:
    trust_sets = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
    fields = (
        "admitted", "reason", "sentence", "image_digest", "expectations_digest", "run_id", "record_digest", "key_id",
        "run_ended_at", "matched",
    )  # fmt: skip
    for case in json.loads(ADMISSION_CASES.read_text(encoding="utf-8")):
        manifest, record, statement = case_inputs(case)
        decision = admit_image(
            case["image_digest"],
            manifest,
            record,
            statement,
            expectations_of(case["expectations"]),
            iltero=trust_sets[case["trust_set"]],
            operator=None,
            signature_check=verify_es256,
        )
        shown = {field: getattr(decision, field) for field in fields}
        require(shown == case["expected"], f"admission/image/cases.json ({case['name']})")
