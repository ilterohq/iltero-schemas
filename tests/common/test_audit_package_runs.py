"""The runs of an audit package that was read whole: which files sit in which run's folder, and the ways a run's folder
does not hold."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    RUN_CHECK_DID_NOT_FINISH,
    RUN_PROBLEMS,
    RUN_STATEMENT_TIMESTAMP_FILE_NAME,
    PackagedRun,
    RecordNotRead,
    other_record_path,
    packaged_runs,
    run_list_files,
    run_problems,
    server_files,
)
from iltero_schemas.vectors.audit_package_run_inputs import (
    RUN_FOLDER,
    RUN_ID,
    package_listing,
    packaged_runs_of,
    run_problems_of,
    sample_package_statement,
    sample_record_digest,
    sample_run_statement,
)
from iltero_schemas.vectors.vector_run_statements import ANOTHER_ORGANIZATION_ID
from tests.conftest import VECTORS

CASES = json.loads((VECTORS / "audit_package_runs" / "cases.json").read_text(encoding="utf-8"))
ENDED_AT = sample_run_statement().statement.predicate.run.ended_at
EMPTY = ("sha256:" + "e" * 64, 0)


def _listing(*paths: str) -> Any:
    return package_listing({path: EMPTY for path in paths})


def _reasons(**changes: Any) -> list[str]:
    case = {
        "run_folder": RUN_ID,
        "has_run_statement": True,
        "package": {},
        "listed_records": {"root": sample_record_digest()},
        "records": {"root": {"unit": "root", "listed_as": "subject", "cited_paths": []}},
        "other_files": [],
        "other_records": {},
    } | changes
    return [problem["reason"] for problem in run_problems_of(case)]


def test_a_run_folder_is_sorted_into_its_statement_its_unit_records_and_its_other_files() -> None:
    listing = _listing(
        f"{RUN_FOLDER}/run-statement.json",
        f"{RUN_FOLDER}/units/a/car.json",
        f"{RUN_FOLDER}/units/a/x.json",
        f"{RUN_FOLDER}/y",
    )
    (run,) = packaged_runs(listing)
    assert (run.run_id, run.statement_path, run.record_paths) == (
        RUN_ID,
        f"{RUN_FOLDER}/run-statement.json",
        {"a": f"{RUN_FOLDER}/units/a/car.json"},
    )
    assert run.other_file_paths == (f"{RUN_FOLDER}/units/a/x.json", f"{RUN_FOLDER}/y")
    assert run.record_files["a"].prefixed_digest == EMPTY[0]


def test_the_other_accepted_records_of_a_unit_are_sorted_by_unit_and_path_and_named_by_a_digest() -> None:
    first, second = "a" * 64, "b" * 64
    listing = _listing(
        f"{RUN_FOLDER}/run-statement.json",
        f"{RUN_FOLDER}/other-records/x/{second}.json",
        f"{RUN_FOLDER}/other-records/x/{first}.json",
        f"{RUN_FOLDER}/other-records/y/{first}.json",
    )
    (run,) = packaged_runs(listing)
    assert {unit: [file.name for file in files] for unit, files in run.other_record_files.items()} == {
        "x": [f"{RUN_FOLDER}/other-records/x/{first}.json", f"{RUN_FOLDER}/other-records/x/{second}.json"],
        "y": [f"{RUN_FOLDER}/other-records/y/{first}.json"],
    }
    assert run.other_file_paths == ()


@pytest.mark.parametrize(
    "path",
    [
        "other-records/x/" + "A" * 64 + ".json",
        "other-records/x/" + "a" * 63 + ".json",
        "other-records/x/" + "a" * 64 + ".txt",
        "other-records/" + "a" * 64 + ".json",
        "other-records/x/y/" + "a" * 64 + ".json",
    ],
)
def test_a_file_in_the_other_records_folder_that_no_digest_names_is_a_file_a_record_should_cite(path: str) -> None:
    (run,) = packaged_runs(_listing(f"{RUN_FOLDER}/{path}"))
    assert run.other_record_files == {} and run.other_file_paths == (f"{RUN_FOLDER}/{path}",)


def test_a_run_folder_without_a_run_statement_has_none() -> None:
    assert packaged_runs(_listing(f"{RUN_FOLDER}/units/a/car.json"))[0].statement_path is None


def test_every_path_outside_the_runs_folder_is_a_file_of_the_server() -> None:
    listing = _listing("server-file-1.json", "x/y.json")
    assert [file.name for file in server_files(listing)] == ["server-file-1.json", "x/y.json"]
    assert packaged_runs(listing) == []


def test_a_file_of_a_run_folder_is_not_a_file_of_the_server() -> None:
    assert server_files(_listing(f"{RUN_FOLDER}/run-statement.json", "s.json")) == server_files(_listing("s.json"))


def test_runs_come_in_the_order_of_their_folder_names() -> None:
    listing = _listing("runs/a/run-statement.json", "runs/b/run-statement.json")
    assert [run.run_id for run in packaged_runs(listing)] == ["a", "b"]


def test_a_run_that_holds_has_no_problem() -> None:
    assert _reasons() == []


def test_a_run_folder_holds_no_run_statement() -> None:
    assert _reasons(has_run_statement=False) == ["run_statement_missing"]


def test_a_run_folder_is_named_by_the_run_id_its_statement_names() -> None:
    assert _reasons(run_folder="another-run") == ["run_folder_not_named_by_the_run"]


def test_a_run_that_ended_before_the_period_started_is_outside_it() -> None:
    assert _reasons(package={"period_start": "2026-10-29T02:35:00.001Z"}) == ["run_ended_outside_the_period"]


def test_a_run_that_ended_when_the_period_started_is_inside_it() -> None:
    assert _reasons(package={"period_start": ENDED_AT}) == []
    assert _reasons(package={"period_start": "2026-10-29T02:35:00Z"}) == []


def test_a_run_that_ended_one_nanosecond_before_the_period_ended_is_inside_it() -> None:
    assert _reasons(package={"period_end": "2026-10-29T02:35:00.000000001Z"}) == []


def test_a_run_that_ended_when_the_period_ended_is_outside_it() -> None:
    assert _reasons(package={"period_end": ENDED_AT}) == ["run_ended_outside_the_period"]


def test_the_sentence_of_a_run_outside_the_period_names_when_it_ended_and_the_period() -> None:
    (found,) = run_problems_of(
        {
            "run_folder": RUN_ID,
            "has_run_statement": True,
            "package": {"period_end": ENDED_AT},
            "listed_records": {"root": sample_record_digest()},
            "records": {"root": {"unit": "root", "listed_as": "subject", "cited_paths": []}},
            "other_files": [],
            "other_records": {},
        }
    )
    period = sample_package_statement().statement.predicate
    assert all(word in found["problem"] for word in (ENDED_AT, period.period_start))


def test_a_run_of_another_server_than_the_packages_is_refused() -> None:
    assert _reasons(package={"server": "another.server.example"}) == ["run_of_another_server"]


def test_a_run_of_another_organization_than_the_packages_is_refused() -> None:
    assert _reasons(package={"organization_id": ANOTHER_ORGANIZATION_ID}) == ["run_of_another_organization"]


def test_a_unit_folder_is_named_by_the_unit_of_the_record_it_holds() -> None:
    records = {"other": {"unit": "root", "listed_as": "subject", "cited_paths": []}}
    assert _reasons(listed_records={"other": sample_record_digest()}, records=records) == [
        "unit_folder_not_named_by_its_unit",
        "accepted_record_not_packaged",
    ]


def test_an_earlier_copy_of_a_unit_in_the_folder_of_another_unit_is_refused_for_its_folder() -> None:
    earlier = sample_run_statement().statement.predicate.units[0].stages[0].accepted_records[0].digest
    records = {"other": {"unit": "root", "listed_as": "earlier_copy", "cited_paths": []}}
    assert _reasons(listed_records={"other": earlier}, records=records) == [
        "unit_folder_not_named_by_its_unit",
        "accepted_record_not_packaged",
    ]


def test_a_unit_that_accepted_a_record_must_have_it_in_the_package() -> None:
    assert _reasons(listed_records={}, records={}) == ["accepted_record_not_packaged"]


def test_an_earlier_copy_is_not_the_record_the_package_must_hold() -> None:
    earlier = sample_run_statement().statement.predicate.units[0].stages[0].accepted_records[0].digest
    records = {"root": {"unit": "root", "listed_as": "earlier_copy", "cited_paths": []}}
    assert _reasons(listed_records={"root": earlier}, records=records) == ["accepted_record_not_packaged"]


def test_the_subject_is_checked_against_the_digest_the_package_lists_for_the_record_file() -> None:
    assert _reasons(listed_records={"root": "sha256:" + "0" * 64}) == ["accepted_record_not_packaged"]


def test_a_record_the_statement_does_not_list_as_accepted_for_its_unit_is_refused() -> None:
    records = {"root": {"unit": "root", "listed_as": "not_listed", "cited_paths": []}}
    assert _reasons(records=records) == ["record_not_listed_as_accepted"]


def test_a_unit_folder_of_a_unit_the_statement_does_not_list_holds_a_record_it_does_not_list() -> None:
    records = {"ghost": {"unit": "ghost", "listed_as": "not_listed", "cited_paths": []}}
    assert _reasons(listed_records={"ghost": sample_record_digest()}, records=records) == [
        "record_not_listed_as_accepted",
        "accepted_record_not_packaged",
    ]


def test_a_record_that_could_not_be_read_is_a_problem_of_its_own_and_hides_the_files_it_cites() -> None:
    assert _reasons(records={"root": {"not_read": True}}, other_files=["stray.json"]) == ["record_not_read"]


def test_a_file_in_the_run_folder_that_a_record_cites_is_no_problem() -> None:
    records = {"root": {"unit": "root", "listed_as": "subject", "cited_paths": ["a/b"]}}
    assert _reasons(records=records, other_files=["a/b"]) == []


def test_a_file_in_the_run_folder_that_no_record_cites_is_a_problem_naming_its_path() -> None:
    (found,) = run_problems_of(
        {
            "run_folder": RUN_ID,
            "has_run_statement": True,
            "package": {},
            "listed_records": {"root": sample_record_digest()},
            "records": {"root": {"unit": "root", "listed_as": "subject", "cited_paths": []}},
            "other_files": ["a/b"],
            "other_records": {},
        }
    )
    assert found["reason"] == "file_cited_by_no_record" and f"{RUN_FOLDER}/a/b" in found["problem"]


def test_a_run_is_checked_only_with_a_record_read_for_each_unit_folder_and_no_other() -> None:
    packaged = PackagedRun(RUN_ID, None, {}, {}, ())
    with pytest.raises(ValueError, match="exactly for the unit folders the run holds"):
        run_problems(
            packaged, None, sample_package_statement().statement.predicate, {"root": RecordNotRead()}, files={}
        )


def test_every_run_problem_code_but_the_one_a_reader_gives_itself_has_a_vector() -> None:
    reasons = {problem["reason"] for case in CASES["run_problems"] for problem in case["problems"]}
    assert reasons | {RUN_CHECK_DID_NOT_FINISH} == RUN_PROBLEMS


def test_run_problems_never_gives_the_problem_a_reader_gives_itself() -> None:
    for changes in ({}, {"run_folder": "another-run"}, {"package": {"period_start": ENDED_AT}}):
        assert RUN_CHECK_DID_NOT_FINISH not in _reasons(**changes)


@pytest.mark.parametrize("case", CASES["packaged_runs"], ids=lambda case: case["name"])
def test_the_vectors_give_the_runs_and_the_files_of_the_server_of_each_listing(case: dict[str, Any]) -> None:
    assert {"runs": case["runs"], "server_files": case["server_files"]} == packaged_runs_of(case)


@pytest.mark.parametrize("case", CASES["run_problems"], ids=lambda case: case["name"])
def test_the_vectors_give_the_problems_of_each_run_folder(case: dict[str, Any]) -> None:
    assert case["problems"] == run_problems_of(case)


def test_a_run_list_is_neither_a_file_of_the_server_nor_a_file_of_a_run() -> None:
    listing = _listing("run-lists/2026-10.json", "s.json", f"{RUN_FOLDER}/run-statement.json")
    assert [file.name for file in server_files(listing)] == ["s.json"]
    assert [file.name for file in run_list_files(listing)] == ["run-lists/2026-10.json"]
    assert [run.run_id for run in packaged_runs(_listing("run-lists/2026-10.json"))] == []


def test_a_run_folder_may_hold_a_timestamp_beside_its_statement() -> None:
    assert RUN_STATEMENT_TIMESTAMP_FILE_NAME == "run-statement.tsr"
    stamp = f"{RUN_FOLDER}/{RUN_STATEMENT_TIMESTAMP_FILE_NAME}"
    with_stamp = _listing(f"{RUN_FOLDER}/run-statement.json", f"{RUN_FOLDER}/units/a/car.json", stamp)
    without = _listing(f"{RUN_FOLDER}/run-statement.json", f"{RUN_FOLDER}/units/a/car.json")
    (run_with,) = packaged_runs(with_stamp)
    (run_without,) = packaged_runs(without)
    assert run_with.other_file_paths == run_without.other_file_paths == ()
    assert run_with.statement_path == run_without.statement_path
    # The file's bytes are never read: whatever they are, the folder holds exactly as it does without it.
    for other in (run_with.other_file_paths, run_without.other_file_paths):
        assert _reasons(other_files=list(other)) == []


def test_a_timestamp_file_elsewhere_is_still_cited_by_no_record() -> None:
    name = RUN_STATEMENT_TIMESTAMP_FILE_NAME
    for path in (
        f"{RUN_FOLDER}/units/a/{name}",
        f"{RUN_FOLDER}/sub/{name}",
        f"{RUN_FOLDER}/{name}.bak",
        f"{RUN_FOLDER}/other.tsr",
        f"{RUN_FOLDER}/{name.upper()}",
    ):
        (run,) = packaged_runs(_listing(f"{RUN_FOLDER}/run-statement.json", path))
        assert run.other_file_paths == (path,)
    assert _reasons(other_files=[f"sub/{name}"]) == ["file_cited_by_no_record"]
    assert [file.name for file in server_files(_listing(name, f"x/{name}"))] == [name, f"x/{name}"]


def _earlier() -> str:
    stage = sample_run_statement().statement.predicate.units[0].stages[0]
    return str(stage.accepted_records[0].digest)


def test_an_other_record_the_run_statement_accepts_for_its_unit_is_no_problem() -> None:
    assert _reasons(other_records={"root": [(_earlier(), _earlier(), "the_record")]}) == []


def test_an_other_record_listed_with_another_digest_than_its_name_is_refused() -> None:
    other = "sha256:" + "0" * 64
    assert _reasons(other_records={"root": [(_earlier(), other, "the_record")]}) == [
        "other_record_not_named_by_its_digest"
    ]


def test_an_other_record_the_run_statement_does_not_list_as_accepted_is_refused() -> None:
    other = "sha256:" + "0" * 64
    assert _reasons(other_records={"root": [(other, other, "not_a_record")]}) == ["other_record_not_listed_as_accepted"]


def test_an_other_record_of_a_unit_the_run_statement_does_not_list_is_refused() -> None:
    assert _reasons(other_records={"ghost": [(_earlier(), _earlier(), "the_record")]}) == [
        "other_record_not_listed_as_accepted"
    ]


def test_an_other_record_that_is_not_the_record_its_name_gives_is_refused_with_the_path_of_its_file() -> None:
    case = {
        "run_folder": RUN_ID,
        "has_run_statement": True,
        "package": {},
        "listed_records": {"root": sample_record_digest()},
        "records": {"root": {"unit": "root", "listed_as": "subject", "cited_paths": []}},
        "other_files": [],
        "other_records": {"root": [(_earlier(), _earlier(), "not_a_record")]},
    }
    (found,) = run_problems_of(case)
    assert found["reason"] == "other_record_wrong_file_in_the_package"
    assert found["problem"] == (
        f"the record file {other_record_path(RUN_ID, 'root', _earlier())} is not the record its name gives, because "
        "it cannot be read as a record"
    )


def test_a_copy_of_the_unit_subject_in_the_other_records_folder_is_refused() -> None:
    counting = sample_record_digest()
    assert _reasons(other_records={"root": [(counting, counting, "the_record")]}) == [
        "other_record_is_the_unit_subject"
    ]


def test_a_file_that_is_not_an_accepted_record_is_not_read_so_it_is_refused_once() -> None:
    other = "sha256:" + "0" * 64
    assert _reasons(other_records={"root": [(other, other, "not_a_record")]}) == ["other_record_not_listed_as_accepted"]


def test_a_file_the_package_lists_that_the_reader_does_not_hold_is_refused_not_skipped() -> None:
    path = f"{RUN_FOLDER}/other-records/root/{_earlier().removeprefix('sha256:')}.json"
    listing = package_listing({path: (_earlier(), 0)})
    (run,) = packaged_runs(listing)
    with pytest.raises(RuntimeError, match="the package lists the file .* but the reader does not hold it"):
        run_problems(
            run,
            sample_run_statement(),
            sample_package_statement().statement.predicate,
            {},
            files={},
        )


def test_the_sentence_of_an_other_record_listed_with_another_digest_names_the_file_and_both_digests() -> None:
    other = "sha256:" + "0" * 64
    case = {
        "run_folder": RUN_ID,
        "has_run_statement": True,
        "package": {},
        "listed_records": {"root": sample_record_digest()},
        "records": {"root": {"unit": "root", "listed_as": "subject", "cited_paths": []}},
        "other_files": [],
        "other_records": {"root": [(_earlier(), other, "the_record")]},
    }
    (found,) = run_problems_of(case)
    assert _earlier().removeprefix("sha256:") in found["problem"] and other in found["problem"]
