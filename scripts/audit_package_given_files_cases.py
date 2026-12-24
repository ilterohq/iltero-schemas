"""The cases of ``vectors/audit_packages_with_given_files/cases.json``: the sample package read with the cited files its
record names given beside it, as a reader would be given them. Each case names its inputs and what it is expected to
give, written here by hand; ``cases`` refuses a case whose result is not the one written, and writes each with the full
result (``iltero_schemas.vectors.audit_package_given_files``)."""

from __future__ import annotations

from typing import Any

from es256 import verify_es256

from iltero_schemas.vectors.audit_package_given_files import (
    EARLIER_STAGE_RECORDS,
    PACKAGE_ARCHIVE,
    SOURCE_ARCHIVE,
    case_result,
)
from iltero_schemas.vectors.audit_package_run_inputs import sample_record


def _case(
    name: str,
    trust: tuple[str, str] | None,
    *,
    given: Any,
    given_changed: tuple[str, ...] = (),
    earlier_stage_record: str = "not_given",
    other_records: str = "held",
    reasons: tuple[str, ...] = (),
    not_held: int = 0,
    run_problems: tuple[str, ...] = (),
) -> dict[str, Any]:
    return {
        "name": name,
        "archive": PACKAGE_ARCHIVE,
        "given_from": SOURCE_ARCHIVE,
        "trust_set": "development",
        "given": given if given == "all" else list(given),
        "given_changed": list(given_changed),
        "earlier_stage_record": earlier_stage_record,
        "other_records": other_records,
        "expected": {
            "trust_level": None if trust is None else trust[0],
            "trust_reason": None if trust is None else trust[1],
            "reasons": list(reasons),
            "not_held": not_held,
            "run_problems": list(run_problems),
        },
    }


def cases() -> list[dict[str, Any]]:
    """Every case with what reading its package gives, after checking it is what the case expects."""
    paths = list(dict.fromkeys(ref.path for ref in sample_record().evidence_refs))
    written = [
        _case("every_cited_file_given", ("policy_enforced", "run_statement"), given="all"),
        _case("no_cited_file_given", None, given=(), not_held=len(paths)),
        _case(
            "one_cited_file_given_with_a_changed_byte",
            ("self_attested", "integrity_failed"),
            given="all",
            given_changed=(paths[0],),
            reasons=("given_file_differs",),
        ),
        _case("one_cited_file_not_given", None, given=paths[1:], not_held=1),
        *(
            _case(
                f"an_earlier_stage_record_given_as_{mode}_beside_a_package_that_holds_it",
                ("policy_enforced", "run_statement"),
                given="all",
                earlier_stage_record=mode,
            )
            for mode in EARLIER_STAGE_RECORDS
            if mode != "not_given"
        ),
        _case(
            "a_package_without_its_other_records_and_none_given",
            ("self_attested", "other_records_not_given"),
            given="all",
            other_records="left_out",
        ),
        *(
            _case(
                f"an_earlier_stage_record_given_as_{mode}_beside_a_package_without_it",
                ("self_attested", "other_record_wrong_file"),
                given="all",
                earlier_stage_record=mode,
                other_records="left_out",
            )
            for mode in EARLIER_STAGE_RECORDS
            if mode != "not_given"
        ),
    ]
    result = []
    for case in written:
        found = case_result(case, verify_es256)
        expected = case["expected"]
        actual = {
            "trust_level": None if found["trust_level"] is None else found["trust_level"]["level"],
            "trust_reason": None if found["trust_level"] is None else found["trust_level"]["reason"],
            "reasons": [p["reason"] for p in found["problems"]],
            "not_held": len(found["not_held"]),
            "run_problems": found["run_problems"],
        }
        if actual != expected:
            raise ValueError(f"the given files case {case['name']} gives {actual}, not {expected}")
        result.append({**{k: v for k, v in case.items() if k != "expected"}, **found})
    return result
