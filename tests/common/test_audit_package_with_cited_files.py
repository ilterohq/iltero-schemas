"""The sample package that holds every file its record cites: its statement lists the run, its record and each cited
file, and a reader finds nothing left out and no problem."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    NO_GIVEN_FILES,
    RUN_STATEMENT_TIMESTAMP_FILE_NAME,
    PackagedRun,
    RecordRead,
    cited_files,
    packaged_runs,
    run_problems,
    server_files,
    verify_audit_package_statement,
)
from iltero_schemas.canonical import digest
from iltero_schemas.statement import compare_record
from iltero_schemas.vectors.audit_package_given_files import case_result
from iltero_schemas.vectors.audit_package_population_inputs import archive_files
from iltero_schemas.vectors.audit_package_run_inputs import (
    RUN_FOLDER,
    package_statement_with_cited_files,
    sample_package_statement,
    sample_record,
    sample_run_statement,
)
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

RECORD = "iac/tracked_run_post_verify.json"


def _packaged() -> PackagedRun:
    (run,) = packaged_runs(package_statement_with_cited_files())
    return run


def test_the_statement_verifies_with_the_audit_package_key() -> None:
    data = (VECTORS / "audit_package_with_cited_files" / "statement.json").read_bytes()
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    assert (
        verify_audit_package_statement(data, keys, verify_es256).digest == package_statement_with_cited_files().digest
    )


def test_the_statement_lists_the_run_its_record_and_each_file_the_record_cites_and_no_server_file() -> None:
    listed = {
        file.name: (file.prefixed_digest, file.size) for file in package_statement_with_cited_files().statement.subject
    }
    kept = kept_files_of(RECORD)
    expected = {f"{RUN_FOLDER}/{ref.path}": (ref.digest, ref.size_bytes) for ref in sample_record().evidence_refs}
    sample = {file.name: (file.prefixed_digest, file.size) for file in sample_package_statement().statement.subject}
    for path in (f"{RUN_FOLDER}/run-statement.json", f"{RUN_FOLDER}/units/root/car.json"):
        expected[path] = sample[path]
    expected |= {path: listing for path, listing in sample.items() if "/other-records/" in path}
    timestamp = f"{RUN_FOLDER}/{RUN_STATEMENT_TIMESTAMP_FILE_NAME}"
    assert timestamp in listed
    del listed[timestamp]
    assert listed == expected
    assert all(digest(kept[ref.path]) == ref.digest for ref in sample_record().evidence_refs)
    assert server_files(package_statement_with_cited_files().verified) == []


def test_every_file_the_record_cites_is_in_the_package_and_is_the_file_the_record_names() -> None:
    found = cited_files(sample_record(), _packaged(), package_statement_with_cited_files(), NO_GIVEN_FILES)
    assert found.problems == () and found.not_held == ()


def test_the_timestamp_beside_the_run_statement_is_no_file_cited_by_no_record() -> None:
    assert not any(path.endswith(RUN_STATEMENT_TIMESTAMP_FILE_NAME) for path in _packaged().other_file_paths)


def test_the_record_is_listed_as_accepted_and_the_run_has_no_problem() -> None:
    car, run_statement = sample_record(), sample_run_statement()
    comparison = compare_record(car, run_statement, run_statement_vector_keys(), case_kept_files({"record": RECORD}))
    assert (comparison.differences, comparison.listed_as) == ([], "subject")
    packaged = _packaged()
    verified = package_statement_with_cited_files()
    _, held = archive_files("a_package_with_every_file_its_record_cites.tar.gz", "development", verify_es256)
    problems = run_problems(
        packaged, run_statement, verified.statement.predicate, {"root": RecordRead.of(car, comparison)}, files=held
    )
    assert problems == []
    assert json.loads((VECTORS / "audit_package_with_cited_files" / "digests.json").read_text(encoding="utf-8"))[
        "statement.json"
    ] == (verified.digest)


GIVEN_CASES = json.loads((VECTORS / "audit_packages_with_given_files" / "cases.json").read_text(encoding="utf-8"))
GIVEN_BY_NAME = {case["name"]: case for case in GIVEN_CASES}
KEYS = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]


def _result(name: str) -> dict[str, Any]:
    case = GIVEN_BY_NAME[name]
    return case_result(
        {
            k: case[k]
            for k in (
                "archive",
                "given_from",
                "trust_set",
                "given",
                "given_changed",
                "earlier_stage_record",
                "other_records",
            )
        },
        verify_es256,
    )


def test_a_record_whose_cited_files_are_given_is_policy_enforced_when_the_package_holds_its_unit_records() -> None:
    package = GIVEN_BY_NAME["every_cited_file_given"]
    assert package["archive"] == "a_package_with_its_files.tar.gz"
    found = _result("every_cited_file_given")
    assert found["problems"] == [] and found["not_held"] == [] and found["complete"]
    assert set(found["sources"].values()) == {"given"}
    assert found["trust_level"] == {"level": "policy_enforced", "reason": "run_statement"}


def test_a_record_with_a_cited_file_neither_held_nor_given_is_not_checked_and_gets_no_trust_level() -> None:
    for name in ("no_cited_file_given", "one_cited_file_not_given"):
        found = _result(name)
        assert found["problems"] == [] and found["not_held"] and not found["complete"]
        assert found["trust_level"] is None


def test_a_record_with_a_cited_file_given_wrong_fails_its_integrity_check() -> None:
    found = _result("one_cited_file_given_with_a_changed_byte")
    assert [p["reason"] for p in found["problems"]] == ["given_file_differs"] and found["not_held"] == []
    assert found["trust_level"] == {"level": "self_attested", "reason": "integrity_failed"}


@pytest.mark.parametrize("mode", ["not_a_record", "too_large", "fails_integrity", "another_record"])
def test_a_file_given_for_an_accepted_record_the_package_holds_is_never_read(mode: str) -> None:
    found = _result(f"an_earlier_stage_record_given_as_{mode}_beside_a_package_that_holds_it")
    assert found["given_not_cited"] == [] and found["complete"] and found["unit_record_problems"] == []
    assert found["trust_level"] == {"level": "policy_enforced", "reason": "run_statement"}


@pytest.mark.parametrize("case", GIVEN_CASES, ids=lambda case: case["name"])
def test_the_vectors_give_the_result_of_each_given_files_case(case: dict[str, Any]) -> None:
    assert {
        k: case[k]
        for k in (
            "problems",
            "not_held",
            "sources",
            "complete",
            "given_not_cited",
            "run_problems",
            "unit_record_problems",
            "trust_level",
        )
    } == {k: v for k, v in _result(case["name"]).items()}
