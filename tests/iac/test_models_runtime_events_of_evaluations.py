"""Putting a runtime check's short evaluations back together as events without checking each one again."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterator, Mapping
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.fields import IDENTIFIER_MAX_LENGTH, MAX_SCOPE_KEYS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH
from iltero_schemas.models.iac.runtime_evaluation_files import (
    RuntimeEvaluation,
    check_evaluation_subject,
    short_evaluation_of,
)
from iltero_schemas.models.iac.runtime_evaluation_reading import IgnoreEvaluations, check_evaluations
from iltero_schemas.models.iac.runtime_events import EventsOfEvaluations, RowsOfEvaluations, event_of
from iltero_schemas.models.iac.runtime_resolution_reading import read_resolutions
from iltero_schemas.vectors.kept_files import kept_files_of, kept_files_of_case
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import ACCOUNT, VECTORS, arn
from tests.iac.runtime_records import events_of, local_record_of_many_evaluations
from tests.records import case_record

TRACKED = "iac/tracked_run_runtime_check"


class _Recording:
    """An observer that keeps every event it is given."""

    def __init__(self) -> None:
        self.events: list[tuple[int, AssuranceEvent]] = []

    def see(self, index: int, event: AssuranceEvent) -> None:
        self.events.append((index, event))


def test_an_event_put_together_without_checking_is_the_event_checked_in_full() -> None:
    car, change, files = local_record_of_many_evaluations(30)
    events = EventsOfEvaluations(car, change)
    rows = {row.assertion.id: row for row in change.evaluations.checks}
    recording = _Recording()
    check_evaluations(car, change, files, recording, read_resolutions(car, change, files))
    assert len(recording.events) == 30
    for index, event in recording.events:
        short = short_evaluation_of(event)
        row = rows[short.assertion_id]
        assert isinstance(event, AssuranceEvent)
        assert events.is_an_event(short, row)
        assert event.model_dump(mode="json") == event_of(short, row, car, change).model_dump(mode="json"), index


def test_an_observer_is_given_every_evaluation_as_an_event_and_one_that_ignores_them_is_given_none() -> None:
    car, change, files = local_record_of_many_evaluations(30)
    resolutions = read_resolutions(car, change, files)
    recording = _Recording()
    seen = check_evaluations(car, change, files, recording, resolutions)
    ignored = check_evaluations(car, change, files, IgnoreEvaluations(), resolutions)
    assert [index for index, _ in recording.events] == list(range(30))
    assert (seen.problems, seen.files_read) == (ignored.problems, ignored.files_read)


def test_a_shape_of_evaluation_that_is_no_event_is_refused_every_time_it_is_met() -> None:
    car, change, files = local_record_of_many_evaluations(2)
    recording = _Recording()
    check_evaluations(car, change, files, recording, read_resolutions(car, change, files))
    short = short_evaluation_of(recording.events[0][1])
    row = change.evaluations.checks[0]
    events = EventsOfEvaluations(car, change)
    broken = short.model_copy(update={"status_reason": "no_such_reason"})
    assert [events.is_an_event(broken, row) for _ in range(3)] == [False, False, False]


def test_no_shape_is_remembered_when_the_most_remembered_is_none() -> None:
    car, change, files = local_record_of_many_evaluations(2)
    recording = _Recording()
    check_evaluations(car, change, files, recording, read_resolutions(car, change, files))
    short = short_evaluation_of(recording.events[0][1])
    events = EventsOfEvaluations(car, change, most_shapes_remembered=0)
    assert [events.is_an_event(short, change.evaluations.checks[0]) for _ in range(2)] == [True, True]
    assert not events._shapes


def test_rows_of_evaluations_refuse_a_short_evaluation_that_is_not_the_one_of_the_event() -> None:
    car, change, files = local_record_of_many_evaluations(2)
    recording = _Recording()
    check_evaluations(car, change, files, recording, read_resolutions(car, change, files))
    event = recording.events[0][1]
    short = short_evaluation_of(event)
    RowsOfEvaluations().see(event, short)
    other = short.model_copy(update={"assertion_id": "ACME.IAC.RESOURCE.AWS.RDS.OTHER_CHECK"})
    with pytest.raises(ValueError, match="the short evaluation given is not that of the event"):
        RowsOfEvaluations().see(event, other)


# What a short evaluation may say of its outcome, beyond the ones a sample record holds: a pass, a fail, one not
# evaluated, one whose result a scanner left undecided, and the rule ids each names.
OUTCOMES = [
    ("pass", None, [], []),
    ("fail", None, ["rds_instance_storage_encrypted"], []),
    ("fail", None, [], ["rds_instance_storage_encrypted"]),
    ("fail", None, [], []),
    ("unknown", "scanner_result_unresolved", [], []),
    ("unknown", "not_reported_by_tool", [], ["rds_instance_storage_encrypted"]),
    ("not_evaluated", "subject_unresolved", [], []),
    ("pass", "subject_unresolved", ["rds_instance_storage_encrypted"], ["rds_instance_storage_encrypted"]),
]


def _answers(events: EventsOfEvaluations, car: CAR, change: IacRuntimeCheck, short: RuntimeEvaluation) -> None:
    """Whether ``events`` and a bare ``event_of`` give the same answer for ``short``, and the same event when valid."""
    row = next(each for each in change.evaluations.checks if each.assertion.id == short.assertion_id)
    try:
        plain: AssuranceEvent | None = event_of(short, row, car, change)
    except ValidationError:
        plain = None
    assert events.is_an_event(short, row) is (plain is not None)
    if plain is not None:
        cached = events.event_of(short, row)
        assert cached == plain
        assert cached.model_dump(mode="json") == plain.model_dump(mode="json")


def test_an_event_of_a_pass_a_fail_and_an_undecided_evaluation_is_the_one_checked_in_full() -> None:
    document = json.loads((VECTORS / "records" / f"{TRACKED}.json").read_bytes())
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    change = car.change
    sample = [short_evaluation_of(event) for event in events_of(TRACKED)]
    events = EventsOfEvaluations(car, change)
    for short in sample:
        # The same shape twice, so the second answer comes from what the first left.
        for _ in range(2):
            _answers(events, car, change, short)
        for status, reason, failed, undecided in OUTCOMES:
            changed = short.model_copy(
                update={
                    "status": status,
                    "status_reason": reason,
                    "failed_rule_ids": failed,
                    "undecided_rule_ids": undecided,
                }
            )
            for _ in range(2):
                _answers(events, car, change, changed)


def _runtime_records() -> Iterator[tuple[str, dict[str, Any], Mapping[str, bytes]]]:
    """Every record of the vectors that is a runtime check's, as a document and the files it kept: the records, and the
    cases of the valid, invalid and integrity failed records."""
    for path in sorted((VECTORS / "records" / "iac").glob("*runtime_check*.json")):
        yield path.stem, json.loads(path.read_bytes()), kept_files_of(f"iac/{path.stem}")
    for folder in ("records_valid", "records_invalid", "records_integrity_failed"):
        for case in json.loads((VECTORS / folder / "iac" / "cases.json").read_bytes()):
            if "runtime_check" in case["vector"]:
                yield f"{folder}/{case['name']}", case_record(case), kept_files_of_case(case)


def _evaluations_of(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> Iterator[RuntimeEvaluation]:
    for listed in change.evaluations.files:
        data = files.evaluation_files.get(listed.digest)
        if data is None:
            continue
        try:
            yield from (RuntimeEvaluation.model_validate(each) for each in json.loads(data)["evaluations"])
        except (ValidationError, ValueError, KeyError, TypeError):
            continue


def test_every_runtime_record_of_the_vectors_gives_the_same_answers_cached_and_in_full() -> None:
    seen, records = 0, 0
    for _, document, kept in _runtime_records():
        try:
            car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
        except ValidationError:
            continue
        if not isinstance(car.change, IacRuntimeCheck):
            continue
        records += 1
        files = reader_kept_files(document, kept)
        events = EventsOfEvaluations(car, car.change)
        rows = {row.assertion.id for row in car.change.evaluations.checks}
        for short in _evaluations_of(car, car.change, files):
            if short.assertion_id in rows:
                _answers(events, car, car.change, short)
                seen += 1
    assert records > 20 and seen > 20


# What the short form of an evaluation leaves out of the shape that decides whether it makes an event (the key, the
# identities and the result addresses themselves) must be refused when the evaluation is read, because an event put
# together without checking never looks at it again. Each case breaks one rule of a value the shape leaves out in the
# evaluation of a passing resource, and keeps the key, the number of identities and of result addresses that evaluation
# has, so it shares the shape of the valid one.
UNIT = "database"
OTHER_ARN = arn("rds", "us-east-1", ACCOUNT, "db:another")


def _passing_evaluation() -> dict[str, Any]:
    for event in events_of(TRACKED):
        short = short_evaluation_of(event)
        if short.status == "pass":
            return short.model_dump(mode="json")
    raise AssertionError("the sample record holds no passing evaluation")


def _fails_key() -> str:
    for event in events_of(TRACKED):
        short = short_evaluation_of(event)
        if short.status == "fail" and short.subject.key is not None:
            return short.subject.key
    raise AssertionError("the sample record holds no failing evaluation")


def _set(path: tuple[Any, ...], value: Any) -> Callable[[dict[str, Any]], None]:
    def change(document: dict[str, Any]) -> None:
        target: Any = document
        for step in path[:-1]:
            target = target[step]
        target[path[-1]] = value

    return change


def _reverse_identities(document: dict[str, Any]) -> None:
    document["subject"]["identities"].reverse()


def _two_local_identities(document: dict[str, Any]) -> None:
    identities = document["subject"]["identities"]
    identities[1] = copy.deepcopy(identities[0])


def _unit_scope_of_cloud_identity(document: dict[str, Any]) -> None:
    document["subject"]["identities"][1]["scope"] = {"unit": UNIT}


LOCAL = ("subject", "identities", 0)
CLOUD = ("subject", "identities", 1)
SCOPE_TOO_LONG = {f"key{number}": "value" for number in range(MAX_SCOPE_KEYS + 1)}
RULES_OF_VALUES_THE_SHAPE_LEAVES_OUT: list[Any] = [
    pytest.param(_set(("subject", "key"), _fails_key()), id="key_is_the_digest_of_the_local_identity"),
    pytest.param(_set(("subject", "key"), "not-a-digest"), id="key_is_a_digest"),
    pytest.param(_set((*LOCAL, "value"), "aws_db_instance.other"), id="key_follows_the_address"),
    pytest.param(_set((*LOCAL, "scope"), {"unit": "other"}), id="address_is_scoped_by_the_unit_of_the_file"),
    pytest.param(_set((*LOCAL, "scope"), {"unit": UNIT, "stack": "x"}), id="address_scope_is_the_unit_alone"),
    pytest.param(_set((*LOCAL, "scope"), None), id="address_has_a_scope"),
    pytest.param(_unit_scope_of_cloud_identity, id="cloud_identity_has_no_scope"),
    pytest.param(_reverse_identities, id="local_identity_comes_before_cloud_identity"),
    pytest.param(_two_local_identities, id="one_local_identity_and_one_cloud_identity"),
    pytest.param(_set((*LOCAL, "scheme"), "unknown_scheme"), id="local_identity_scheme_is_an_address_scheme"),
    pytest.param(_set((*LOCAL, "scheme"), ""), id="identity_scheme_is_not_empty"),
    pytest.param(_set((*LOCAL, "scheme"), "a" * (IDENTIFIER_MAX_LENGTH + 1)), id="identity_scheme_is_bounded"),
    pytest.param(_set((*LOCAL, "scheme"), "terraform_address\n"), id="identity_scheme_has_no_control_character"),
    pytest.param(_set((*LOCAL, "value"), ""), id="identity_value_is_not_empty"),
    pytest.param(_set((*LOCAL, "value"), "a" * (ADDRESS_MAX_LENGTH + 1)), id="identity_value_is_bounded"),
    pytest.param(_set((*LOCAL, "value"), "aws_db_instance.\x00passes"), id="identity_value_has_no_control_character"),
    pytest.param(_set((*LOCAL, "scope"), {"": UNIT}), id="identity_scope_name_is_not_empty"),
    pytest.param(_set((*LOCAL, "scope"), {"unit": ""}), id="identity_scope_value_is_not_empty"),
    pytest.param(_set((*LOCAL, "scope"), {"unit": "a" * (IDENTIFIER_MAX_LENGTH + 1)}), id="identity_scope_is_bounded"),
    pytest.param(_set((*LOCAL, "scope"), SCOPE_TOO_LONG), id="identity_scope_has_at_most_the_most_names"),
    pytest.param(_set((*LOCAL, "extra"), "x"), id="identity_has_no_other_field"),
    pytest.param(_set(("subject", "extra"), "x"), id="subject_has_no_other_field"),
    pytest.param(_set(("result_addresses",), [OTHER_ARN]), id="result_address_is_the_cloud_identity_of_the_resource"),
    pytest.param(_set(("result_addresses",), [""]), id="result_address_is_not_empty"),
    pytest.param(_set(("result_addresses",), ["a" * (ADDRESS_MAX_LENGTH + 1)]), id="result_address_is_bounded"),
    pytest.param(_set(("result_addresses",), ["arn:\x00"]), id="result_address_has_no_control_character"),
]


def _is_refused_when_read(document: dict[str, Any]) -> bool:
    try:
        check_evaluation_subject(RuntimeEvaluation.model_validate(document), UNIT)
    except ValueError:
        return True
    return False


@pytest.mark.parametrize("break_the_rule", RULES_OF_VALUES_THE_SHAPE_LEAVES_OUT)
def test_a_value_the_shape_leaves_out_is_refused_when_read_so_one_answer_serves_every_evaluation_of_a_shape(
    break_the_rule: Callable[[dict[str, Any]], None],
) -> None:
    valid = _passing_evaluation()
    assert not _is_refused_when_read(valid)
    crafted = copy.deepcopy(valid)
    break_the_rule(crafted)
    assert crafted != valid
    # The same key presence, number of identities and number of result addresses as the valid evaluation.
    assert (crafted["subject"].get("key") is not None, len(crafted["subject"]["identities"])) == (True, 2)
    assert len(crafted["result_addresses"]) == len(valid["result_addresses"])
    assert _is_refused_when_read(crafted)


def test_a_resource_of_another_unit_is_refused_when_read() -> None:
    valid = RuntimeEvaluation.model_validate(_passing_evaluation())
    check_evaluation_subject(valid, UNIT)
    with pytest.raises(ValueError, match="unit"):
        check_evaluation_subject(valid, "other")
