"""The run statement vectors: each record of a tracked run has a statement that verifies and names the record as it is
now, and each case gives what it names: the refusal, or what comparing it with its record finds."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import digest, digest_of
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.statement import (
    NOT_A_RUN_STATEMENT,
    RECORD_DIFFERENCES,
    RECORD_NOTES,
    RUN_STATEMENT_DOES_NOT_HOLD,
    RunStatementError,
    compare_record,
    read_envelope,
    verify_run_statement,
)
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.run_statement_case_files import RUN_STATEMENT_CASE_FILES, run_statement_case_paths
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from iltero_schemas.vectors.vector_run_statements import (
    PACKAGED_RECORD,
    VERIFIED_CI_FIELDS,
    server_reply,
    tracked_records,
)
from iltero_schemas.vectors.vector_sample_runs import RUNS_CLOSED_BEFORE_EVERY_EXPECTED_STAGE_REPORTED
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
# The size the public-surface gate allows a tracked file; a case file stays well under it, so the next case fits.
MAX_FILE_BYTES = 1_000_000
CASES = [
    (folder, case)
    for folder, change_type, file in run_statement_case_paths()
    for case in json.loads((VECTORS / folder / change_type / file).read_text(encoding="utf-8"))
]
IDS = [f"{folder}:{case['record'].split('/')[0]}:{case['name']}" for folder, case in CASES]


def _read_cases(folder: str, change_type: str, file: str) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = json.loads((VECTORS / folder / change_type / file).read_bytes())
    return cases


def _envelope(case: dict[str, Any]) -> bytes:
    return json.dumps(case["envelope"]).encode("utf-8")


def test_every_record_of_a_tracked_run_but_the_packaged_one_has_a_statement() -> None:
    listed = json.loads((VECTORS / "run_statements" / "digests.json").read_text(encoding="utf-8"))
    assert sorted(listed) == tracked_records()
    assert PACKAGED_RECORD not in listed


@pytest.mark.parametrize("name", tracked_records())
def test_each_statement_verifies_and_names_its_record_as_the_record_is_now(name: str) -> None:
    """A statement names its record's digest, so a record vector that changed needs the statements signed again
    (``scripts/sign_run_statement_vectors.py``)."""
    verified = verify_run_statement(
        (VECTORS / "run_statements" / name).read_bytes(), TRUST_SETS["development"], verify_es256
    )
    found = compare_record(
        case_record({"record": name}), verified, TRUST_SETS["development"], case_kept_files({"record": name})
    )
    # A deploy of an image accepted by its digest has the note that no scan of it can be read, or what its scan shows.
    accepted = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))["change"].get(
        "accepted_external_image"
    )
    notes = (
        []
        if accepted is None
        else ["external_image_accepted_by_its_digest" if accepted["scan"] is None else "external_image_scanned"]
    )
    assert (found.listed_as, found.differences, [n.reason for n in found.notes], found.not_compared) == (
        "subject",
        [],
        notes,
        [],
    )
    assert [subject.record_digest for subject in verified.statement.subject] == [
        digest((VECTORS / "records" / name).read_bytes())
    ]


@pytest.mark.parametrize("name", tracked_records())
def test_each_statement_stage_names_the_reply_and_the_ci_job_the_server_served_it(name: str) -> None:
    # A stage names a server reply exactly when it took the server's time or its inputs carry parts only the server
    # served, and its CI job and commit are the ones the served verified source names, where one was served.
    car = case_record({"record": name})
    kept = kept_files_by_digest(name)
    verified = verify_run_statement(
        (VECTORS / "run_statements" / name).read_bytes(), TRUST_SETS["development"], verify_es256
    )
    for signed in verified.statement.predicate.units[0].stages:
        stage = next(record for key, record in car.stages.items() if key.value == signed.stage)
        served = server_reply(car, signed.stage, kept)
        assert (signed.reply is not None) == (stage.reference_time.source == "server" or bool(served))
        if "verified_source" in served:
            fields = (*VERIFIED_CI_FIELDS, "commit")
            job = signed.ci_job.model_dump(mode="json")
            assert {field: job[field] for field in fields} == {f: served["verified_source"][f] for f in fields}


def test_each_run_closed_before_every_expected_stage_reported_names_one_record_and_its_statement_lists_the_gaps() -> (
    None
):
    for run_id in RUNS_CLOSED_BEFORE_EVERY_EXPECTED_STAGE_REPORTED:
        names = [name for name in tracked_records() if case_record({"record": name}).run.id == run_id]
        assert len(names) == 1, run_id
        car = case_record({"record": names[0]})
        assert not car.all_expected_stages_reported
        statement = verify_run_statement(
            (VECTORS / "run_statements" / names[0]).read_bytes(), TRUST_SETS["development"], verify_es256
        ).statement.predicate
        reported = {key.value for key in car.stages}
        unreached = [stage.value for stage in car.expected_stages if stage.value not in reported]
        assert unreached
        assert (statement.run.ending, statement.run.ending_reason) == ("closed", "completed")
        assert [gap.stage for gap in statement.gaps.stages_never_accepted] == unreached
        assert {signed.stage for signed in statement.units[0].stages} == reported


# The samples whose statements sign the job their deployment review approved.
SAMPLES_WITH_APPROVED_JOBS = (
    "iac/tracked_run_met_and_closed.json",
    "image/tracked_run_deploy_approved_and_closed.json",
)


@pytest.mark.parametrize("name", SAMPLES_WITH_APPROVED_JOBS)
def test_a_stage_the_ci_provider_approved_deploying_ran_in_the_job_the_approval_names(name: str) -> None:
    car = case_record({"record": name})
    verified = verify_run_statement(
        (VECTORS / "run_statements" / name).read_bytes(), TRUST_SETS["development"], verify_es256
    )
    jobs = {signed.stage: signed.ci_job for signed in verified.statement.predicate.units[0].stages}
    for key, record in car.stages.items():
        approvals = (
            [each.model_dump(mode="json") for each in record.approvals] if isinstance(record.approvals, list) else []
        )
        for approval in approvals:
            bound = approval["bound_to"]
            if bound is not None:
                ci_job = jobs[key.value]
                assert ci_job is not None
                assert ci_job.ci_job_id == bound["ci_job_id"], (name, key.value)


@pytest.mark.parametrize("name", tracked_records())
def test_a_record_file_is_its_canonical_json_so_its_file_digest_is_its_digest(name: str) -> None:
    raw = (VECTORS / "records" / name).read_bytes()
    assert digest(raw) == digest_of(json.loads(raw))


def test_the_cases_name_known_trust_sets_and_codes() -> None:
    for _folder, case in CASES:
        assert case["trust_set"] in TRUST_SETS
        if "refused" in case:
            assert case["refused"] in NOT_A_RUN_STATEMENT | RUN_STATEMENT_DOES_NOT_HOLD
        else:
            assert set(case["differences"]) <= RECORD_DIFFERENCES and set(case["notes"]) <= RECORD_NOTES


def test_every_trust_set_the_vectors_define_for_run_statements_is_named_by_a_case() -> None:
    assert {case["trust_set"] for _, case in CASES} == set(TRUST_SETS)


def test_the_statement_signed_with_the_development_audit_package_key_is_refused_as_of_another_purpose() -> None:
    (case,) = [case for _, case in CASES if case["name"] == "statement_signed_with_an_audit_package_key"]
    trust = TRUST_SETS[case["trust_set"]]
    assert trust[case["envelope"]["signatures"][0]["keyid"]].purpose == "audit_package"
    with pytest.raises(RunStatementError) as refused:
        verify_run_statement(_envelope(case), trust, verify_es256)
    assert refused.value.reason == case["refused"] == "key_of_another_purpose"
    assert str(refused.value) == "the run statement's key is trusted for another purpose than run statements"


def test_the_reissued_statements_verify_only_with_the_key_they_replace_revoked() -> None:
    valid = {case["name"]: case for folder, case in CASES if folder == "run_statements_valid"}
    for name in (
        "statement_reissued_after_its_key_was_revoked",
        "statement_reissued_again_after_the_key_that_reissued_it_was_revoked",
    ):
        case = valid[name]
        trust = TRUST_SETS[case["trust_set"]]
        verified = verify_run_statement(_envelope(case), trust, verify_es256)
        replaces = verified.statement.predicate.replaces
        assert replaces is not None and trust[replaces.key_id].status == "revoked"
        assert verified.key.key_id != replaces.key_id


def test_the_valid_cases_list_no_difference_and_the_invalid_ones_a_refusal_or_a_difference() -> None:
    for folder, case in CASES:
        assert (folder == "run_statements_valid") == (case.get("differences") == []), case["name"]


@pytest.mark.parametrize(("folder", "case"), CASES, ids=IDS)
def test_each_case_gives_the_refusal_or_the_comparison_it_names(folder: str, case: dict[str, Any]) -> None:
    trust = TRUST_SETS[case["trust_set"]]
    if "refused" in case:
        with pytest.raises(RunStatementError) as refused:
            verify_run_statement(_envelope(case), trust, verify_es256)
        assert refused.value.reason == case["refused"]
        return
    verified = verify_run_statement(_envelope(case), trust, verify_es256)
    found = compare_record(case_record(case), verified, trust, case_kept_files(case), case.get("unpackaged_paths"))
    assert [difference.reason for difference in found.differences] == case["differences"]
    assert (found.listed_as, found.replaced_by) == (case["listed_as"], case["replaced_by"])
    assert [note.reason for note in found.notes] == case["notes"]
    assert [{"stage": n.stage, "part": n.part} for n in found.not_compared] == case["not_compared"]


@pytest.mark.parametrize(
    ("folder", "case"),
    [(folder, case) for folder, case in CASES if "payload_rule" in case],
    ids=[case["name"] for _folder, case in CASES if "payload_rule" in case],
)
def test_each_payload_that_is_not_a_run_statement_breaks_the_rule_its_case_names(
    folder: str, case: dict[str, Any]
) -> None:
    with pytest.raises(ValidationError) as broken:
        RunStatement.model_validate(strict_json(read_envelope(_envelope(case)).payload, "a payload"))
    assert str(broken.value.errors()[0]["msg"]).removeprefix("Value error, ") == case["payload_rule"]


def test_a_packaged_record_matches_the_statement_of_the_record_it_was_packaged_from_only_with_its_paths() -> None:
    (case,) = [case for _folder, case in CASES if case["record"] == PACKAGED_RECORD]
    verified = verify_run_statement(_envelope(case), TRUST_SETS["development"], verify_es256)
    car = case_record(case)
    trust = TRUST_SETS["development"]
    assert compare_record(car, verified, trust, case_kept_files(case), case["unpackaged_paths"]).listed_as == "subject"
    assert compare_record(car, verified, trust, case_kept_files(case)).listed_as == "not_listed"


BUILD = "image/tracked_run_build.json"


def test_the_served_parts_of_a_stage_need_every_input_its_evaluations_name() -> None:
    car = case_record({"record": BUILD})
    kept = kept_files_by_digest(BUILD)
    named = car.events_if_listed[0].provenance.input_digest
    with pytest.raises(ValueError, match="names an evaluation input .* its record did not keep"):
        server_reply(car, "plan", {key: data for key, data in kept.items() if key != named})


def test_the_served_parts_of_a_stage_are_refused_when_two_of_its_inputs_disagree() -> None:
    car = case_record({"record": BUILD})
    kept = dict(kept_files_by_digest(BUILD))
    named = car.events_if_listed[0].provenance.input_digest
    assert named is not None
    context = json.loads(kept[named])
    context["verified_source"] = {**context["verified_source"], "repository": "acme/other"}
    kept[named] = json.dumps(context).encode("utf-8")
    with pytest.raises(ValueError, match="carry different values for verified_source"):
        server_reply(car, "plan", kept)


def test_each_case_folder_names_each_case_once() -> None:
    for folder, by_change_type in RUN_STATEMENT_CASE_FILES.items():
        for change_type, files in by_change_type.items():
            names = [case["name"] for file in files for case in _read_cases(folder, change_type, file)]
            assert len(names) == len(set(names)), f"{folder}/{change_type}"


def test_every_json_file_of_a_case_folder_is_one_the_vectors_read_and_each_one_read_is_there() -> None:
    for folder, by_change_type in RUN_STATEMENT_CASE_FILES.items():
        for change_type, files in by_change_type.items():
            held = {path.name for path in (VECTORS / folder / change_type).glob("*.json")}
            assert held == set(files), f"{folder}/{change_type}"


def test_no_case_file_is_empty() -> None:
    assert [
        (folder, change_type, file)
        for folder, change_type, file in run_statement_case_paths()
        if not _read_cases(folder, change_type, file)
    ] == []


def test_a_case_file_of_the_vectors_stays_under_the_size_the_public_surface_gate_allows() -> None:
    sizes = {
        (folder, change_type, file): (VECTORS / folder / change_type / file).stat().st_size
        for folder, change_type, file in run_statement_case_paths()
    }
    assert [key for key, size in sizes.items() if size > MAX_FILE_BYTES] == []
