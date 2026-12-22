"""The records of one unit of one run agree on the stages they share and on the parts of the change a stage owns."""

from __future__ import annotations

import json
from typing import Any, cast

import pytest

from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.fields import MAX_PATH_LENGTH
from iltero_schemas.models.common.report_unit_records import MAX_UNIT_RECORDS, UnitRecordsFinding
from iltero_schemas.statement.packaged import package_record, unpackaged_record_digest
from iltero_schemas.vectors.unit_record_cases import case_problems, problems_of_case
from iltero_schemas.verifier.unit_records import (
    CHANGE_PARTS_BY_OWNER_STAGE,
    UnitRecordsDisagreement,
    record_digest_of,
    unit_records_finding,
)
from tests.conftest import VECTORS


def _later() -> CAR:
    document = json.loads((VECTORS / "records" / "image" / "tracked_run_deploy_rolled_out.json").read_bytes())
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})


def _earlier(later: CAR) -> CAR:
    """The record written at the pre-deploy stage: only that stage, and none of the parts the later stages own."""
    change = later.change.model_copy(update={"deployment": None, "drift_check": None})
    return later.model_copy(update={"stages": {Stage.PRE_DEPLOY: later.stages[Stage.PRE_DEPLOY]}, "change": change})


def _listed(found: list[UnitRecordsDisagreement]) -> list[tuple[str, str, bool]]:
    return [(each.where, each.problem.value, each.reference_counts) for each in found]


def test_records_that_agree_on_what_they_share_are_listed_no_problem() -> None:
    later = _later()
    assert case_problems([_earlier(later), later]) == []
    assert case_problems([later]) == []
    assert case_problems([]) == []


def test_a_later_record_that_keeps_a_carried_stage_differently_is_listed() -> None:
    later = _later()
    changed = later.stages[Stage.PRE_DEPLOY].model_copy(update={"observed_at": "2027-01-01T00:00:00.000Z"})
    other = later.model_copy(update={"stages": {**later.stages, Stage.PRE_DEPLOY: changed}})
    assert _listed(case_problems([_earlier(later), other])) == [
        ("records.1.stages.pre_deploy", "carried_stage_differs", False)
    ]


def test_a_later_record_that_states_a_part_its_stage_owns_differently_is_listed() -> None:
    later = _later()
    assert isinstance(later.change, ImageDeploy)
    image = later.change.image.model_copy(update={"repository": "docker.io/another/image"})
    other = later.model_copy(update={"change": later.change.model_copy(update={"image": image})})
    assert _listed(case_problems([_earlier(later), other])) == [
        ("records.1.change.image", "change_part_differs", False)
    ]


def test_a_part_of_a_stage_the_earlier_record_does_not_hold_is_not_compared() -> None:
    later = _later()
    other = later.model_copy(
        update={"change": later.change.model_copy(update={"deployment": None, "drift_check": None})}
    )
    assert case_problems([_earlier(later), other]) == []


def test_the_record_the_run_statement_lists_as_counting_is_the_reference_of_its_stage() -> None:
    later = _later()
    changed = later.stages[Stage.PRE_DEPLOY].model_copy(update={"observed_at": "2027-01-01T00:00:00.000Z"})
    other = later.model_copy(update={"stages": {**later.stages, Stage.PRE_DEPLOY: changed}})
    counting = {Stage.PRE_DEPLOY: record_digest_of(other)}
    found = case_problems([_earlier(later), other], counting)
    assert _listed(found) == [("records.0.stages.pre_deploy", "carried_stage_differs", True)]
    assert found[0].reference_number == 1


SAMPLES = {"iac_change": "iac/tracked_run_deployed", "image_deploy": "image/tracked_run_deploy_rolled_out"}


@pytest.mark.parametrize("activity", sorted(CHANGE_PARTS_BY_OWNER_STAGE))
def test_the_parts_the_stages_own_are_exactly_the_parts_of_the_change(activity: str) -> None:
    change = json.loads((VECTORS / "records" / f"{SAMPLES[activity]}.json").read_bytes())["change"]
    owned = [part for parts in CHANGE_PARTS_BY_OWNER_STAGE[activity].values() for part in parts]
    assert sorted(owned) == sorted(change)


# The activity is the same in every record of a unit, and the iac sample is written no later than its post-deploy stage.
OWNED = [
    (activity, stage, part)
    for activity, owners in CHANGE_PARTS_BY_OWNER_STAGE.items()
    for stage, parts in owners.items()
    for part in parts
    if part != "activity" and (activity, stage) != ("iac_change", Stage.POST_VERIFY)
]


@pytest.mark.filterwarnings("ignore::UserWarning")
@pytest.mark.parametrize(("activity", "stage", "part"), OWNED, ids=[f"{a}/{s.value}/{p}" for a, s, p in OWNED])
def test_every_part_a_stage_owns_is_compared_between_the_records_that_hold_the_stage(
    activity: str, stage: Stage, part: str
) -> None:
    name = SAMPLES[activity]
    document = json.loads((VECTORS / "records" / f"{name}.json").read_bytes())
    first = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    other = first.model_copy(update={"change": first.change.model_copy(update={part: "another"})})
    assert stage in first.stages
    assert _listed(case_problems([first, other])) == [("records.1.change." + part, "change_part_differs", False)]


_AGREEING = "image/verification_report_tracked_run_deploy_with_the_records_written_after_its_earlier_stages.json"
_DISAGREEING = "image/verification_report_tracked_run_deploy_with_an_earlier_record_that_holds_a_stage_differently.json"
_REVERSED = "image/verification_report_tracked_run_deploy_with_its_earlier_records_given_the_other_way_round.json"


def _report_vector(name: str) -> dict[str, Any]:
    return dict(json.loads((VECTORS / "reports" / name).read_text(encoding="utf-8")))


def test_a_report_of_records_that_agree_lists_no_disagreement() -> None:
    finding = _report_vector(_AGREEING)["unit_records"]
    assert finding["disagreements"] == []
    assert [each["under_verification"] for each in finding["compared"]].count(True) == 1
    assert len(finding["compared"]) == 3


def test_a_report_names_the_compared_records_and_the_reference_by_digest_in_a_neutral_sentence() -> None:
    finding = _report_vector(_DISAGREEING)["unit_records"]
    [disagreement] = finding["disagreements"]
    digests = {each["digest"] for each in finding["compared"]}
    assert {disagreement["record"], disagreement["reference"]} == digests
    assert (disagreement["reason"], disagreement["stage"], disagreement["part"]) == (
        "carried_stage_differs",
        "pre_deploy",
        None,
    )
    assert disagreement["reference_counts"] is False
    assert [each["under_verification"] for each in finding["compared"]] == [False, True]
    assert disagreement["record"] == finding["compared"][1]["digest"]
    assert disagreement["sentence"] == (
        f"Records {disagreement['record']} and {disagreement['reference']} hold the pre_deploy stage differently."
    )


def test_a_report_says_when_the_reference_record_is_the_one_the_run_statement_lists_as_counting() -> None:
    name = "image/verification_report_tracked_run_deploy_with_another_record_of_its_last_stage_that_differs.json"
    [disagreement] = _report_vector(name)["unit_records"]["disagreements"]
    assert (disagreement["stage"], disagreement["reference_counts"]) == ("post_verify", True)
    assert disagreement["reference"] == _report_vector(name)["record"]["digest"]


def test_the_same_records_given_in_another_order_give_the_same_finding() -> None:
    assert _report_vector(_AGREEING)["unit_records"] == _report_vector(_REVERSED)["unit_records"]


def test_a_report_given_no_other_record_has_no_unit_records() -> None:
    assert (
        _report_vector("image/verification_report_tracked_run_build_with_its_run_statement.json")["unit_records"]
        is None
    )


def test_the_records_of_another_unit_or_run_leave_no_record_to_compare() -> None:
    later = _later()
    other = later.model_copy(update={"unit": "elsewhere"})
    assert unit_records_finding(later, [other], None, None) is None


def test_the_same_record_given_again_or_the_record_itself_is_not_compared_with_itself() -> None:
    later = _later()
    earlier = _earlier(later)
    assert unit_records_finding(later, [later], None, None) is None
    found = unit_records_finding(later, [earlier, earlier], None, None)
    assert found is not None and len(found.compared) == 2


def test_other_records_of_other_units_do_not_count_toward_the_limit() -> None:
    later = _later()
    elsewhere = later.model_copy(update={"unit": "elsewhere"})
    found = unit_records_finding(later, [_earlier(later), *[elsewhere] * (MAX_UNIT_RECORDS + 4)], None, None)
    assert found is not None and len(found.compared) == 2


def test_more_other_records_of_the_unit_than_it_can_have_is_a_programmer_error_that_names_the_number() -> None:
    later = _later()
    many = [
        _earlier(later).model_copy(update={"metadata": later.metadata.model_copy(update={"uuid": str(number)})})
        for number in range(MAX_UNIT_RECORDS + 1)
    ]
    with pytest.raises(RuntimeError, match=f"at most {MAX_UNIT_RECORDS} other records.*given {MAX_UNIT_RECORDS + 1}"):
        unit_records_finding(later, many, None, None)


def _with_register(car: CAR, entries: list[Any]) -> CAR:
    return car.model_copy(update={"evidence_refs": entries})


def test_a_later_record_dropping_hundreds_of_entries_gives_one_disagreement_that_fits_the_report() -> None:
    later = _later()
    template = later.evidence_refs[0]
    many = [template.model_copy(update={"path": f"units/root/extra/{number:04d}.json"}) for number in range(400)]
    earlier = _with_register(_earlier(later), [*later.evidence_refs, *many])
    found = unit_records_finding(later, [earlier], None, None)
    assert found is not None
    [dropped] = [each for each in found.disagreements if each.reason == "evidence_entry_missing"]
    assert dropped.affected == len(many)
    UnitRecordsFinding.model_validate(found.model_dump(mode="json"), strict=False)


def test_a_path_of_the_longest_length_still_gives_a_finding_that_validates() -> None:
    later = _later()
    path = "units/root/" + "a" * (MAX_PATH_LENGTH - len("units/root/.json")) + ".json"
    assert len(path) == MAX_PATH_LENGTH
    entry = later.evidence_refs[0].model_copy(update={"path": path})
    earlier = _with_register(_earlier(later), [*later.evidence_refs, entry])
    found = unit_records_finding(later, [earlier], None, None)
    assert found is not None
    [dropped] = [each for each in found.disagreements if each.reason == "evidence_entry_missing"]
    assert dropped.part == path
    UnitRecordsFinding.model_validate(found.model_dump(mode="json"), strict=False)


class _Listed:
    """The part of a run statement's predicate that names, for one unit, the record counting at one stage."""

    def __init__(self, unit: str, stage: str, digest: str) -> None:
        self.units = [
            type(
                "Unit",
                (),
                {
                    "unit": unit,
                    "stages": [type("Stage", (), {"stage": stage, "counting_record": digest, "accepted_records": []})],
                },
            )
        ]


def test_a_packaged_record_is_matched_with_the_statement_by_the_digest_of_the_record_it_was_packaged_from() -> None:
    later = _later()
    paths = {entry.path: f"package/{entry.path}" for entry in later.evidence_refs}
    packaged = package_record(later, paths)
    changed = later.stages[Stage.PRE_DEPLOY].model_copy(update={"observed_at": "2027-01-01T00:00:00.000Z"})
    earlier = _earlier(later).model_copy(update={"stages": {Stage.PRE_DEPLOY: changed}})
    statement = cast(
        Any,
        _Listed(
            later.unit, Stage.PRE_DEPLOY.value, unpackaged_record_digest(packaged.record, packaged.unpackaged_paths)
        ),
    )
    found = unit_records_finding(packaged.record, [earlier], statement, packaged.unpackaged_paths)
    assert found is not None
    assert found.disagreements
    assert all(each.reference_counts for each in found.disagreements)
    unmatched = unit_records_finding(packaged.record, [earlier], statement, None)
    assert unmatched is not None
    assert unmatched.disagreements
    assert not any(each.reference_counts for each in unmatched.disagreements)


def test_an_honest_packaged_record_agrees_with_the_records_it_was_written_beside() -> None:
    later = _later()
    packaged = package_record(later, {entry.path: f"package/{entry.path}" for entry in later.evidence_refs})
    found = unit_records_finding(packaged.record, [_earlier(later)], None, packaged.unpackaged_paths)
    assert found is not None
    assert found.disagreements == []


def test_the_counted_record_that_lacks_an_entry_of_an_earlier_record_names_the_earlier_one_as_not_counted() -> None:
    later = _later()
    extra = later.evidence_refs[0].model_copy(update={"path": "units/root/extra/0001.json"})
    earlier = _with_register(_earlier(later), [*later.evidence_refs, extra])
    statement = cast(Any, _Listed(later.unit, Stage.PRE_DEPLOY.value, record_digest_of(later)))
    found = unit_records_finding(later, [earlier], statement, None)
    assert found is not None
    [lacking] = [each for each in found.disagreements if each.reason == "evidence_entry_missing"]
    assert lacking.record == record_digest_of(later)
    assert lacking.reference == record_digest_of(earlier)
    assert lacking.reference_counts is False
    assert "lacks 1 evidence entry that record" in lacking.sentence


def test_the_sentence_of_several_evidence_entries_says_so_in_the_plural() -> None:
    later = _later()
    template = later.evidence_refs[0]
    many = [template.model_copy(update={"path": f"units/root/extra/{number:04d}.json"}) for number in range(3)]
    found = unit_records_finding(later, [_with_register(_earlier(later), [*later.evidence_refs, *many])], None, None)
    assert found is not None
    [lacking] = [each for each in found.disagreements if each.reason == "evidence_entry_missing"]
    assert "lacks 3 evidence entries that record" in lacking.sentence
    assert "the first path is in part" in lacking.sentence


def test_the_vector_where_the_counted_record_lacks_an_earlier_entry_names_the_earlier_record_as_not_counted() -> None:
    name = "image_record_that_the_run_statement_counts_lacks_an_evidence_entry_of_an_earlier_record"
    cases = json.loads((VECTORS / "unit_records" / "image" / "cases.json").read_bytes())
    [case] = [each for each in cases if each["name"] == name]
    assert [each.reference_counts for each in problems_of_case(case)] == [False]
