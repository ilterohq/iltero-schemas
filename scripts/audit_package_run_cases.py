"""The cases of ``vectors/audit_package_runs/cases.json``: what ``packaged_runs`` and ``server_files``, ``run_problems``
and ``cited_files`` give for the sample audit package and a change to it. Each case names its inputs
(``iltero_schemas.vectors.audit_package_run_inputs``) and the reason codes it is expected to give, written here by hand;
``cases`` refuses to give a case whose expected reasons are not the ones the functions give, and writes each case with
the full result."""

from __future__ import annotations

from typing import Any

from iltero_schemas.vectors.audit_package_run_inputs import (
    RUN_FOLDER,
    RUN_ID,
    cited_files_of,
    packaged_runs_of,
    run_problems_of,
    sample_record,
    sample_record_digest,
    sample_run_statement,
)
from iltero_schemas.vectors.vector_run_statements import ANOTHER_ORGANIZATION_ID

STATEMENT = f"{RUN_FOLDER}/run-statement.json"
RECORD = f"{RUN_FOLDER}/units/root/car.json"
SERVER_FILES = ["server-file-1.json", "server-file-2.bin"]
# The sample run ended at 2026-10-29T02:35:00.000Z, inside the sample package's period.
ENDED_AT = "2026-10-29T02:35:00.000Z"
NOT_A_RECORD_DIGEST = "sha256:" + "0" * 64
CITED = "units/root/artifacts/sha256-aa"


def _earlier_copy_digest() -> str:
    """The digest of a record the sample run statement lists as accepted for unit root at its first stage, one that
    counts there and is not the record that counts at the latest stage."""
    stage = sample_run_statement().statement.predicate.units[0].stages[0]
    return stage.accepted_records[0].digest


def _other_record(
    named: str, listed: str | None = None, holds: str = "the_record"
) -> dict[str, list[tuple[str, str, str]]]:
    """The one other record of unit root a package holds, named by ``named`` and listed by ``listed`` (``named`` unless
    given), whose file holds ``holds``: ``the_record``, ``not_a_record``, ``too_large``, ``fails_integrity`` or
    ``another_record``."""
    return {"root": [(named, named if listed is None else listed, holds)]}


def _read(listed_as: str, *, unit: str = "root", cited: tuple[str, ...] = ()) -> dict[str, Any]:
    return {"unit": unit, "listed_as": listed_as, "cited_paths": list(cited)}


def _run_case(
    name: str,
    reasons: list[str],
    *,
    run_folder: str = RUN_ID,
    has_run_statement: bool = True,
    package: dict[str, str] | None = None,
    listed_records: dict[str, str] | None = None,
    records: dict[str, dict[str, Any]] | None = None,
    other_files: tuple[str, ...] = (),
    other_records: dict[str, list[tuple[str, str, str]]] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "run_folder": run_folder,
        "has_run_statement": has_run_statement,
        "package": package or {},
        "listed_records": {"root": sample_record_digest()} if listed_records is None else listed_records,
        "records": {"root": _read("subject")} if records is None else records,
        "other_files": list(other_files),
        "other_records": other_records or {},
        "expected_reasons": reasons,
    }


def run_cases() -> list[dict[str, Any]]:
    """The cases of ``run_problems``."""
    earlier = _earlier_copy_digest()
    period_end_after = "2026-10-29T02:35:00.000000001Z"
    return [
        _run_case("a_run_that_holds", []),
        _run_case("a_run_ended_exactly_at_the_start_of_the_period", [], package={"period_start": ENDED_AT}),
        _run_case(
            "a_run_ended_when_the_start_of_the_period_has_no_fraction",
            [],
            package={"period_start": "2026-10-29T02:35:00Z"},
        ),
        _run_case(
            "a_run_ended_one_nanosecond_before_the_end_of_the_period", [], package={"period_end": period_end_after}
        ),
        _run_case("a_run_folder_with_no_run_statement", ["run_statement_missing"], has_run_statement=False),
        _run_case("a_run_folder_not_named_by_the_run", ["run_folder_not_named_by_the_run"], run_folder="another-run"),
        _run_case(
            "a_run_that_ended_before_the_period_started",
            ["run_ended_outside_the_period"],
            package={"period_start": "2026-10-29T02:35:00.001Z"},
        ),
        _run_case(
            "a_run_that_ended_exactly_at_the_end_of_the_period",
            ["run_ended_outside_the_period"],
            package={"period_end": ENDED_AT},
        ),
        _run_case("a_run_of_another_server", ["run_of_another_server"], package={"server": "another.server.example"}),
        _run_case(
            "a_run_of_another_organization",
            ["run_of_another_organization"],
            package={"organization_id": ANOTHER_ORGANIZATION_ID},
        ),
        _run_case(
            "the_record_of_a_unit_in_the_folder_of_another_unit",
            ["unit_folder_not_named_by_its_unit", "accepted_record_not_packaged"],
            listed_records={"other": sample_record_digest()},
            records={"other": _read("subject")},
        ),
        _run_case(
            "an_earlier_copy_of_a_unit_in_the_folder_of_another_unit",
            ["unit_folder_not_named_by_its_unit", "accepted_record_not_packaged"],
            listed_records={"other": earlier},
            records={"other": _read("earlier_copy")},
        ),
        _run_case(
            "an_accepted_record_the_package_does_not_hold",
            ["accepted_record_not_packaged"],
            listed_records={},
            records={},
        ),
        _run_case(
            "an_earlier_copy_of_the_record_that_counts",
            ["accepted_record_not_packaged"],
            listed_records={"root": earlier},
            records={"root": _read("earlier_copy")},
        ),
        _run_case(
            "a_record_whose_file_is_not_the_one_the_statement_names",
            ["accepted_record_not_packaged"],
            listed_records={"root": NOT_A_RECORD_DIGEST},
        ),
        _run_case(
            "a_record_the_run_statement_does_not_list_as_accepted",
            ["record_not_listed_as_accepted", "accepted_record_not_packaged"],
            listed_records={"root": NOT_A_RECORD_DIGEST},
            records={"root": _read("not_listed")},
        ),
        _run_case(
            "a_unit_folder_for_a_unit_the_statement_does_not_list",
            ["record_not_listed_as_accepted", "accepted_record_not_packaged"],
            listed_records={"ghost": NOT_A_RECORD_DIGEST},
            records={"ghost": _read("not_listed", unit="ghost")},
        ),
        _run_case(
            "a_record_that_could_not_be_read",
            ["record_not_read"],
            records={"root": {"not_read": True}},
            other_files=("stray.json",),
        ),
        _run_case(
            "a_file_a_record_cites", [], records={"root": _read("subject", cited=(CITED,))}, other_files=(CITED,)
        ),
        _run_case(
            "a_file_cited_by_no_record",
            ["file_cited_by_no_record"],
            records={"root": _read("subject", cited=(CITED,))},
            other_files=(CITED, "units/root/artifacts/sha256-bb"),
        ),
        _run_case("an_other_record_the_statement_accepts_for_its_unit", [], other_records=_other_record(earlier)),
        _run_case(
            "an_other_record_listed_with_another_digest_than_its_name",
            ["other_record_not_named_by_its_digest"],
            other_records=_other_record(earlier, NOT_A_RECORD_DIGEST),
        ),
        _run_case(
            "an_other_record_the_statement_does_not_list_as_accepted",
            ["other_record_not_listed_as_accepted"],
            other_records=_other_record(NOT_A_RECORD_DIGEST, holds="not_a_record"),
        ),
        _run_case(
            "an_other_record_in_the_folder_of_a_unit_the_statement_does_not_list",
            ["other_record_not_listed_as_accepted"],
            other_records={"ghost": [(earlier, earlier, "the_record")]},
        ),
        _run_case(
            "an_other_record_that_is_not_the_record_its_name_gives",
            ["other_record_wrong_file_in_the_package"],
            other_records=_other_record(earlier, holds="not_a_record"),
        ),
        _run_case(
            "an_other_record_that_is_not_the_record_its_name_gives_because_it_is_too_large",
            ["other_record_wrong_file_in_the_package"],
            other_records=_other_record(earlier, holds="too_large"),
        ),
        _run_case(
            "an_other_record_that_is_not_the_record_its_name_gives_because_it_fails_its_integrity_checks",
            ["other_record_wrong_file_in_the_package"],
            other_records=_other_record(earlier, holds="fails_integrity"),
        ),
        _run_case(
            "an_other_record_that_is_not_the_record_its_name_gives_because_it_is_another_record",
            ["other_record_wrong_file_in_the_package"],
            other_records=_other_record(earlier, holds="another_record"),
        ),
        _run_case(
            "an_other_record_the_unit_folder_lists_in_place_of_the_subject",
            ["accepted_record_not_packaged", "other_record_is_the_unit_subject"],
            listed_records={"root": earlier},
            other_records=_other_record(earlier),
        ),
        _run_case(
            "a_copy_of_the_unit_subject_in_the_other_records_folder",
            ["other_record_is_the_unit_subject"],
            other_records=_other_record(sample_record_digest()),
        ),
    ]


OTHER_RECORD = f"{RUN_FOLDER}/other-records/root/{'a' * 64}.json"
PACKAGED_RUN_CASES = [
    {"name": "the_sample_package", "listed_paths": [RECORD, STATEMENT, *SERVER_FILES]},
    {"name": "a_package_with_an_other_record_of_a_unit", "listed_paths": [RECORD, STATEMENT, OTHER_RECORD]},
    {
        "name": "files_in_the_other_records_folder_that_no_digest_names",
        "listed_paths": [
            f"{RUN_FOLDER}/other-records/root/{'A' * 64}.json",
            f"{RUN_FOLDER}/other-records/root/{'a' * 63}.json",
            f"{RUN_FOLDER}/other-records/root/{'a' * 64}.txt",
            f"{RUN_FOLDER}/other-records/{'a' * 64}.json",
            f"{RUN_FOLDER}/other-records/root/deeper/{'a' * 64}.json",
            STATEMENT,
        ],
    },
    {"name": "a_package_that_holds_no_run", "listed_paths": SERVER_FILES},
    {
        "name": "a_run_folder_with_no_run_statement_and_a_file_a_record_cites",
        "listed_paths": [f"{RUN_FOLDER}/{CITED}", RECORD],
    },
    {
        "name": "two_runs",
        "listed_paths": [
            "runs/a-run/run-statement.json",
            "runs/a-run/units/a/car.json",
            "runs/a-run/units/b/car.json",
            "runs/a-run/units/b/other.json",
            "runs/a-run/units/car.json",
            "runs/b-run/plan/report.json",
            "server-file-1.json",
        ],
    },
]


def _cited_case(
    name: str,
    problems: list[str],
    *,
    left_out: Any = (),
    changed: dict[str, dict[str, Any]] | None = None,
    given: Any = (),
    given_changed: tuple[str, ...] = (),
    given_a_file_nothing_cites: bool = False,
) -> dict[str, Any]:
    return {
        "name": name,
        "left_out": left_out if left_out == "all" else list(left_out),
        "changed": changed or {},
        "given": given if given == "all" else list(given),
        "given_changed": list(given_changed),
        "given_a_file_nothing_cites": given_a_file_nothing_cites,
        "expected_problem_paths": problems,
    }


def cited_cases() -> list[dict[str, Any]]:
    """The cases of the cited files, which name paths of the sample record."""
    paths = [ref.path for ref in sample_record().evidence_refs]
    first, second = paths[0], paths[1]
    return [
        _cited_case("every_cited_file_in_the_package", []),
        _cited_case("every_cited_file_left_out", [], left_out="all"),
        _cited_case("one_cited_file_in_the_package_and_the_others_left_out", [], left_out=paths[1:]),
        _cited_case("a_cited_file_with_another_digest", [first], changed={first: {"digest": "sha256:" + "1" * 64}}),
        _cited_case("a_cited_file_with_another_size", [second], changed={second: {"size": 1}}),
        _cited_case("every_cited_file_left_out_and_every_one_given", [], left_out="all", given="all"),
        _cited_case(
            "some_cited_files_in_the_package_and_the_others_given",
            [],
            left_out=paths[1:],
            given=paths[1:],
        ),
        _cited_case(
            "a_cited_file_given_with_other_bytes",
            [first],
            left_out="all",
            given=paths[1:],
            given_changed=(first,),
        ),
        _cited_case("a_cited_file_in_the_package_and_given_with_other_bytes", [], given=paths, given_changed=(first,)),
        _cited_case(
            "every_cited_file_left_out_and_a_file_nothing_cites_given",
            [],
            left_out="all",
            given_a_file_nothing_cites=True,
        ),
    ]


def cases() -> dict[str, Any]:
    """Every case with its inputs and what the functions give, after checking that the reason codes written for each
    are those the functions give."""
    runs = [{**case, **packaged_runs_of(case)} for case in PACKAGED_RUN_CASES]
    problems = []
    for run_case in run_cases():
        found = run_problems_of(run_case)
        if [problem["reason"] for problem in found] != run_case["expected_reasons"]:
            raise ValueError(f"the run case {run_case['name']} gives {found}, not {run_case['expected_reasons']}")
        problems.append({**{k: v for k, v in run_case.items() if k != "expected_reasons"}, "problems": found})
    cited = []
    for cited_case in cited_cases():
        result = cited_files_of(cited_case)
        if [problem["path"] for problem in result["problems"]] != cited_case["expected_problem_paths"]:
            raise ValueError(f"the cited files case {cited_case['name']} gives {result['problems']}")
        cited.append({**{k: v for k, v in cited_case.items() if k != "expected_problem_paths"}, **result})
    return {"packaged_runs": runs, "run_problems": problems, "cited_files": cited}
