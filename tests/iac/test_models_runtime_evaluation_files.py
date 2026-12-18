"""The short evaluation of a runtime check, its files, and what the records' events say once."""

from __future__ import annotations

import json
import types
from collections import defaultdict
from collections.abc import Iterator
from typing import Any, Union, get_args, get_origin

import pytest
from pydantic import BaseModel, ValidationError

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.assertion import ID_MAX_LENGTH
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent, OpaEvaluator
from iltero_schemas.models.common.event_reasons import (
    EVALUATOR_UNAVAILABLE_REASON,
    NO_SUBJECT_IN_SCOPE_REASON,
    SUBJECT_UNRESOLVED_REASON,
)
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.numbered_files import (
    FileProblem,
    file_document,
    read_numbered_file,
    split_into_files,
)
from iltero_schemas.models.common.sent_documents import within_json_shape
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.iac.runtime_evaluation_files import (
    BYTES_PER_FILE,
    EVALUATION_FILES,
    EVALUATIONS_PER_FILE,
    FIELD_PLACES,
    MAX_BYTES_PER_RUN,
    MAX_BYTES_PER_UNIT_AND_STAGE,
    MAX_CITED_FILES_BYTES,
    MAX_EVALUATION_FILES,
    MAX_EVALUATION_FILES_BYTES,
    MAX_FILES_PER_UNIT_AND_STAGE,
    RUNTIME_OUTCOMES,
    VALUES_PER_FILE,
    FieldPlace,
    RuntimeEvaluation,
    RuntimeEvaluationFile,
    RuntimeSubject,
    check_evaluation_subject,
    cited_files_size_problem,
    evaluation_files_identity,
    input_digest_of,
    short_evaluation_of,
)
from iltero_schemas.models.iac.scanner_check_mapping import MAX_RULE_IDS, RULE_ID_MAX_LENGTH
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS
from tests.iac.runtime_records import read_evaluations

CHECKS_DIGEST = "sha256:" + "c" * 64
RECORDS = sorted((VECTORS / "records" / "iac").iterdir(), key=lambda path: path.name)
RUNTIME_RECORDS = [path for path in RECORDS if "runtime_check" in path.name]
UNIT = "app"
ARN_START = "arn:" + "aws:"
ACCOUNT = "1111" + "2222" + "3333"
CLOUD = f"{ARN_START}rds:us-east-1:{ACCOUNT}:db:one"


def _events(path: Any) -> list[AssuranceEvent]:
    """The evaluations of the record at ``path``: those its files give for a runtime check, else its events."""
    car = CAR.model_validate_json(path.read_bytes(), context={SKIP_INTEGRITY_CHECKS: True})
    if not isinstance(car.change, IacRuntimeCheck):
        return car.events_if_listed
    files = reader_kept_files(json.loads(path.read_bytes()), kept_files_of(f"iac/{path.stem}"))
    return read_evaluations(car, car.change, files).events


def _identities() -> list[Identity]:
    return [
        Identity(scheme="terraform_address", value="aws_db_instance.one", scope={"unit": UNIT}),
        Identity(scheme="aws_arn", value=CLOUD, scope=None),
    ]


def _evaluation(**changes: Any) -> RuntimeEvaluation:
    identities = _identities()
    fields: dict[str, Any] = {
        "assertion_id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
        "subject": RuntimeSubject(key=subject_key("resource", identities), identities=identities),
        "status": "pass",
        "status_reason": None,
        "result_addresses": [CLOUD],
        "failed_rule_ids": [],
        "undecided_rule_ids": [],
    }
    return RuntimeEvaluation(**{**fields, **changes})


def _without_subject(**changes: Any) -> RuntimeEvaluation:
    fields: dict[str, Any] = {
        "subject": RuntimeSubject(key=None, identities=[]),
        "status": "not_applicable",
        "status_reason": "no_subject_in_scope",
        "result_addresses": [],
    }
    return _evaluation(**{**fields, **changes})


def _document(identity: dict[str, str], number: int, evaluations: list[RuntimeEvaluation]) -> dict[str, Any]:
    return file_document(EVALUATION_FILES, identity, number, [EVALUATION_FILES.dump(each) for each in evaluations])


def _fields_without_a_place(model: type[BaseModel], prefix: str = "") -> Iterator[str]:
    """The paths of the fields of ``model`` that ``FIELD_PLACES`` does not place, looking inside a field only when its
    path is not placed."""
    for name, field in model.model_fields.items():
        path = f"{prefix}{name}"
        if path in FIELD_PLACES:
            continue
        inner = [each for each in _models_in(field.annotation) if each is not OpaEvaluator]
        if not inner:
            yield path
        for each in inner:
            yield from _fields_without_a_place(each, f"{path}.")


def _models_in(annotation: Any) -> list[type[BaseModel]]:
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return [annotation]
    origin = get_origin(annotation)
    if origin in (Union, types.UnionType) or origin is list or str(origin) == "typing.Annotated":
        return [each for argument in get_args(annotation) for each in _models_in(argument)]
    if origin is not None and get_args(annotation):
        return [each for argument in get_args(annotation) for each in _models_in(argument)]
    return []


def test_every_field_of_an_event_has_a_place() -> None:
    assert list(_fields_without_a_place(AssuranceEvent)) == []


def test_a_place_names_a_field_an_event_has() -> None:
    def names(model: type[BaseModel], prefix: str = "") -> Iterator[str]:
        for name, field in model.model_fields.items():
            yield f"{prefix}{name}"
            for each in _models_in(field.annotation):
                yield from names(each, f"{prefix}{name}.")

    assert set(FIELD_PLACES) <= set(names(AssuranceEvent))


@pytest.mark.parametrize("path", RUNTIME_RECORDS, ids=lambda path: path.name)
def test_every_event_of_a_runtime_check_record_has_a_short_form_the_file_holds(path: Any) -> None:
    events = _events(path)
    shorts = [short_evaluation_of(event) for event in events]
    first = events[0].provenance
    reading = first.checked_content.reading_digest  # type: ignore[union-attr]
    identity = evaluation_files_identity(first.run.id, first.run.unit, reading, CHECKS_DIGEST)
    document = _document(identity, 1, shorts)
    file = RuntimeEvaluationFile.model_validate(document)
    assert file.evaluations == shorts


@pytest.mark.parametrize("path", RUNTIME_RECORDS, ids=lambda path: path.name)
def test_what_the_events_of_a_record_say_once_they_say_once(path: Any) -> None:
    events = _events(path)
    by_record = {
        (
            event.observed_at,
            event.provenance.run.model_dump_json(),
            event.provenance.source_commit,
            event.provenance.checked_content.model_dump_json(),
            event.provenance.executor.model_dump_json(),
        )
        for event in events
    }
    assert len(by_record) == 1
    record = json.loads(path.read_text(encoding="utf-8"))
    for event in events:
        assert event.observed_at == record["stages"]["runtime"]["observed_at"]
        assert event.provenance.run.id == record["run"]["id"]
        assert event.provenance.run.unit == record["unit"]
    by_check: dict[tuple[str, bool], set[str]] = defaultdict(set)
    for event in events:
        provenance = event.provenance
        said = provenance.model_dump(mode="json", include={"assertion_source", "assertion_source_digest"})
        said["version"], said["digest"] = event.assertion.version, event.assertion.digest
        if provenance.evaluator is not None:
            said["evaluator"] = provenance.evaluator.model_dump(
                mode="json", include={"engine", "version", "rule_ids", "subject_match"}
            )
            said["scanner_checks"] = provenance.scanner_checks.model_dump(mode="json")  # type: ignore[union-attr]
        else:
            said["compiled_digest"] = provenance.compiled_digest
            said["compiler"] = provenance.compiler.model_dump(mode="json") if provenance.compiler else None
        by_check[(event.assertion.id, provenance.evaluator is not None)].add(json.dumps(said, sort_keys=True))
    assert all(len(said) == 1 for said in by_check.values())


@pytest.mark.parametrize("path", RUNTIME_RECORDS, ids=lambda path: path.name)
def test_the_compiled_digest_and_compiler_of_a_check_are_null_when_a_scanner_decided_and_one_value_otherwise(
    path: Any,
) -> None:
    values: dict[str, set[str]] = defaultdict(set)
    for event in _events(path):
        provenance = event.provenance
        if provenance.evaluator is not None:
            assert provenance.compiled_digest is None
            assert provenance.compiler is None
        else:
            compiler = provenance.compiler.model_dump_json() if provenance.compiler else "null"
            values[event.assertion.id].add(f"{provenance.compiled_digest}|{compiler}")
    assert all(len(each) == 1 for each in values.values())
    assert FIELD_PLACES["provenance.compiled_digest"] is FieldPlace.WORKED_OUT
    assert FIELD_PLACES["provenance.compiler"] is FieldPlace.WORKED_OUT


@pytest.mark.parametrize("path", RUNTIME_RECORDS, ids=lambda path: path.name)
def test_a_record_lists_its_events_in_the_order_the_short_form_is_ordered_in(path: Any) -> None:
    keys = [short_evaluation_of(event).order_key for event in _events(path)]
    assert keys == sorted(keys)
    assert len(set(keys)) == len(keys)


def _event_changed(path: Any, changes: dict[str, Any]) -> AssuranceEvent:
    document = _events(path)[0].model_dump(mode="json", by_alias=True)
    for pointer, value in changes.items():
        *parents, last = pointer.split("/")
        holder = document
        for part in parents:
            holder = holder[part]
        holder[last] = value
    return AssuranceEvent.model_validate(document)


SCANNER_EVENT = next(path for path in RUNTIME_RECORDS if path.name == "tracked_run_runtime_check.json")


@pytest.mark.parametrize(
    "changes",
    [
        {"evaluation/status_detail": "words"},
        {"provenance/evaluator/unknown_paths": ["a"]},
    ],
)
def test_a_field_a_runtime_check_never_gives_is_refused_by_the_short_form(changes: dict[str, Any]) -> None:
    event = _event_changed(SCANNER_EVENT, changes)
    with pytest.raises(ValueError, match="runtime check"):
        short_evaluation_of(event)


def test_an_event_that_gives_a_policy_reason_or_observations_is_refused_by_the_short_form() -> None:
    for changes in ({"evaluation/policy_reason": "words"}, {"evaluation/observations": {"a": 1}}):
        event = _event_changed(SCANNER_EVENT, changes)
        with pytest.raises(ValueError, match="no detail"):
            short_evaluation_of(event)


def test_an_event_about_another_activity_is_refused_by_the_short_form() -> None:
    for path in RECORDS:
        if "runtime_check" in path.name:
            continue
        with pytest.raises(ValueError, match="runtime stage of a runtime check"):
            short_evaluation_of(_events(path)[0])
        return


def test_an_event_whose_input_is_not_the_reading_is_refused_by_the_short_form() -> None:
    event = _event_changed(SCANNER_EVENT, {"provenance/input_digest": "sha256:" + "a" * 64})
    with pytest.raises(ValueError, match="names the reading"):
        short_evaluation_of(event)


def test_the_outcomes_a_runtime_check_gives_are_those_a_scanner_gives_about_a_deployed_resource_and_three_more() -> (
    None
):
    cases = json.loads((VECTORS / "scanner_verdicts" / "iac" / "runtime_cases.json").read_text(encoding="utf-8"))
    from_the_scanner = {(case["status"], case["status_reason"]) for case in cases}
    no_resource = {
        ("not_evaluated", EVALUATOR_UNAVAILABLE_REASON),
        ("not_evaluated", SUBJECT_UNRESOLVED_REASON),
        ("not_applicable", NO_SUBJECT_IN_SCOPE_REASON),
    }
    # A scanner's report with nothing in it is the one outcome of a scanner that the cases do not show.
    empty_report = {("not_evaluated", "no_result_in_the_report")}
    assert RUNTIME_OUTCOMES == from_the_scanner | empty_report | no_resource
    for event in (event for path in RUNTIME_RECORDS for event in _events(path)):
        assert (event.evaluation.status, event.evaluation.status_reason) in RUNTIME_OUTCOMES


def test_an_outcome_a_runtime_check_does_not_give_is_refused() -> None:
    with pytest.raises(ValidationError, match="outcomes a runtime check gives"):
        _evaluation(status="unknown", status_reason="known_after_deploy")
    with pytest.raises(ValidationError, match="outcomes a runtime check gives"):
        _evaluation(status="error", status_reason="evaluator_crash")


def test_a_subject_has_a_key_exactly_when_it_has_identities() -> None:
    with pytest.raises(ValidationError, match="key exactly when"):
        _evaluation(subject=RuntimeSubject(key=None, identities=_identities()))
    with pytest.raises(ValidationError, match="key exactly when"):
        _evaluation(subject=RuntimeSubject(key="sha256:" + "a" * 64, identities=[]))


def test_an_evaluation_names_no_resource_only_when_none_was_in_scope_or_it_could_not_be_resolved() -> None:
    no_subject = RuntimeSubject(key=None, identities=[])
    with pytest.raises(ValidationError, match="names no resource only when"):
        _evaluation(subject=no_subject, result_addresses=[])
    assert _without_subject(status="not_evaluated", status_reason="subject_unresolved")


def test_an_evaluation_for_which_no_subject_was_in_scope_names_none() -> None:
    with pytest.raises(ValidationError, match="names none"):
        _evaluation(status="not_applicable", status_reason="no_subject_in_scope", result_addresses=[])


def test_failed_and_undecided_checks_are_sorted_each_once_and_in_one_list_only() -> None:
    for failed, undecided in ((["b", "a"], []), (["a", "a"], []), ([], ["b", "a"])):
        with pytest.raises(ValidationError, match="sorted, each once"):
            _evaluation(
                status="fail" if failed else "unknown",
                status_reason=None if failed else "scanner_report_incomplete",
                failed_rule_ids=failed,
                undecided_rule_ids=undecided,
            )
    with pytest.raises(ValidationError, match="not both"):
        _evaluation(status="fail", failed_rule_ids=["a"], undecided_rule_ids=["a"])


def test_an_evaluation_fails_exactly_when_a_check_failed() -> None:
    with pytest.raises(ValidationError, match="fails exactly when"):
        _evaluation(status="fail", failed_rule_ids=[])
    with pytest.raises(ValidationError, match="fails exactly when"):
        _evaluation(status="pass", failed_rule_ids=["a"])


def test_an_evaluation_passes_only_when_no_check_decided_nothing() -> None:
    with pytest.raises(ValidationError, match="passes only when"):
        _evaluation(status="pass", undecided_rule_ids=["a"])


def test_an_evaluation_that_names_no_result_about_the_resource_names_none_and_no_failed_check() -> None:
    with pytest.raises(ValidationError, match="names no result about the resource"):
        _evaluation(status="not_evaluated", status_reason="no_result_in_the_report", result_addresses=[CLOUD])
    with pytest.raises(ValidationError, match="names no result about the resource"):
        _evaluation(status="not_evaluated", status_reason="evaluator_unavailable", result_addresses=[CLOUD])
    assert _evaluation(status="not_evaluated", status_reason="evaluator_unavailable", result_addresses=[])


def test_an_evaluation_no_evaluator_ran_for_names_no_check() -> None:
    with pytest.raises(ValidationError, match="names no check"):
        _evaluation(
            status="not_evaluated", status_reason="evaluator_unavailable", result_addresses=[], undecided_rule_ids=["a"]
        )


def test_a_result_names_the_resources_own_cloud_identifier_and_no_other() -> None:
    with pytest.raises(ValidationError, match="own cloud identifier"):
        _evaluation(result_addresses=[f"{ARN_START}rds:us-east-1:{ACCOUNT}:db:two"])
    check_evaluation_subject(_evaluation(), UNIT)


def test_a_subject_whose_key_is_not_its_identity_or_that_is_of_another_unit_is_refused() -> None:
    with pytest.raises(ValueError, match="key is the digest"):
        check_evaluation_subject(
            _evaluation(subject=RuntimeSubject(key="sha256:" + "a" * 64, identities=_identities())), UNIT
        )
    with pytest.raises(ValueError, match="scoped by its own unit"):
        check_evaluation_subject(_evaluation(), "other")


def test_a_subject_lists_its_local_identity_before_its_cloud_identity() -> None:
    reversed_identities = list(reversed(_identities()))
    key = subject_key("resource", reversed_identities)
    with pytest.raises(ValueError, match="before its cloud identity"):
        check_evaluation_subject(_evaluation(subject=RuntimeSubject(key=key, identities=reversed_identities)), UNIT)


def test_the_model_of_a_file_refuses_a_number_out_of_range_and_no_evaluation() -> None:
    document = _document(
        evaluation_files_identity("run", UNIT, "sha256:" + "a" * 64, CHECKS_DIGEST), 1, [_evaluation()]
    )
    assert RuntimeEvaluationFile.model_validate(document)
    for number in (0, MAX_EVALUATION_FILES + 1):
        with pytest.raises(ValidationError):
            RuntimeEvaluationFile.model_validate({**document, "number": number})
    with pytest.raises(ValidationError):
        RuntimeEvaluationFile.model_validate({**document, "evaluations": []})


def test_the_evaluations_of_a_file_are_in_strictly_increasing_order() -> None:
    first = _evaluation()
    second = _without_subject(assertion_id="ILT.IAC.A.B.C")
    identity = evaluation_files_identity("run", UNIT, "sha256:" + "a" * 64, CHECKS_DIGEST)
    for evaluations in ([first, second], [first, first]):
        with pytest.raises(ValidationError, match="strictly increasing"):
            RuntimeEvaluationFile.model_validate(_document(identity, 1, evaluations))


def test_a_file_names_no_key_it_does_not_have() -> None:
    document = _document(
        evaluation_files_identity("run", UNIT, "sha256:" + "a" * 64, CHECKS_DIGEST), 1, [_evaluation()]
    )
    with pytest.raises(ValidationError):
        RuntimeEvaluationFile.model_validate({**document, "spare": 1})


def _longest_evaluation() -> RuntimeEvaluation:
    """An evaluation with the most of every list and the longest of every text, so the worst case of a file both by the
    JSON values it counts and by its bytes: every evaluation is at most this."""
    cloud = f"{ARN_START}rds:us-east-1:{ACCOUNT}:db:" + "a" * 2000
    local = "a" * 2048
    identities = [
        Identity(scheme="terraform_address", value=local, scope={"unit": UNIT}),
        Identity(scheme="aws_arn", value=cloud, scope=None),
    ]
    rules = sorted(f"{index:02d}" + "r" * (RULE_ID_MAX_LENGTH - 2) for index in range(MAX_RULE_IDS))
    return RuntimeEvaluation(
        assertion_id="ILT." + "A" * (ID_MAX_LENGTH - 4),
        subject=RuntimeSubject(key=subject_key("resource", identities), identities=identities),
        status="fail",
        status_reason=None,
        result_addresses=[cloud],
        failed_rule_ids=rules[:MAX_RULE_IDS],
        undecided_rule_ids=[],
    )


def _most_values_evaluation(index: int) -> RuntimeEvaluation:
    """An evaluation with the most JSON values there can be (the most checks, two identities, a result) and the
    shortest texts, so that 5,000 of them fit the bytes of a file and the values are the limit that is met first."""
    identities = [
        Identity(scheme="terraform_address", value=f"a.r{index:04d}", scope={"unit": UNIT}),
        Identity(scheme="aws_arn", value=f"{ARN_START}r{index:04d}", scope=None),
    ]
    return RuntimeEvaluation(
        assertion_id="ILT.A.B.C.D",
        subject=RuntimeSubject(key=subject_key("resource", identities), identities=identities),
        status="fail",
        status_reason=None,
        result_addresses=[identities[1].value],
        failed_rule_ids=[f"r{each:02d}" for each in range(MAX_RULE_IDS)],
        undecided_rule_ids=[],
    )


def test_a_file_of_the_evaluations_with_the_most_values_is_within_the_limit_of_values_and_is_read() -> None:
    evaluations = sorted(
        (_most_values_evaluation(index) for index in range(EVALUATIONS_PER_FILE)), key=lambda e: e.order_key
    )
    identity = evaluation_files_identity("run", UNIT, "sha256:" + "a" * 64, CHECKS_DIGEST)
    files = list(split_into_files(EVALUATION_FILES, identity, evaluations))
    assert [each.summary.count for each in files] == [EVALUATIONS_PER_FILE]
    assert within_json_shape(files[0].data, VALUES_PER_FILE)
    read = read_numbered_file(EVALUATION_FILES, identity, files[0].data, files[0].summary.digest, 1)
    assert not isinstance(read, FileProblem)


def test_the_most_checks_an_evaluation_names_are_the_most_a_scanner_names_together() -> None:
    longest = _longest_evaluation()
    assert len(longest.failed_rule_ids) + len(longest.undecided_rule_ids) == MAX_RULE_IDS
    check_evaluation_subject(longest, UNIT)


def _letters(index: int) -> str:
    return "".join(chr(65 + index // 26**place % 26) for place in range(3, -1, -1))


def test_a_file_of_the_longest_evaluations_is_cut_by_its_bytes_and_is_read_within_every_limit() -> None:
    longest = _longest_evaluation()
    one = len(canonical_bytes(EVALUATION_FILES.dump(longest)))
    identity = evaluation_files_identity("run", UNIT, "sha256:" + "a" * 64, CHECKS_DIGEST)
    fits = BYTES_PER_FILE // (one + 1)
    assert fits < EVALUATIONS_PER_FILE
    evaluations = [
        longest.model_copy(update={"assertion_id": "ILT." + _letters(index) + "A" * (ID_MAX_LENGTH - 8)})
        for index in range(fits + 1)
    ]
    first = next(split_into_files(EVALUATION_FILES, identity, evaluations))
    assert first.summary.count < len(evaluations)
    assert first.summary.size_bytes <= BYTES_PER_FILE
    read = read_numbered_file(EVALUATION_FILES, identity, first.data, first.summary.digest, 1)
    assert not isinstance(read, FileProblem)
    assert within_json_shape(first.data, VALUES_PER_FILE)


def test_a_scope_on_a_cloud_identity_is_refused() -> None:
    identities = [
        Identity(scheme="terraform_address", value="aws_db_instance.one", scope={"unit": UNIT}),
        Identity(scheme="aws_arn", value=CLOUD, scope={"unit": UNIT}),
    ]
    with pytest.raises(ValidationError, match="no scope"):
        RuntimeSubject(key=subject_key("resource", identities), identities=identities)


def test_failed_and_undecided_checks_together_are_at_most_the_most_a_scanner_names() -> None:
    names = [f"check_{index:02d}" for index in range(MAX_RULE_IDS + 1)]
    with pytest.raises(ValidationError, match="failed and undecided together"):
        _evaluation(status="fail", failed_rule_ids=names[:9], undecided_rule_ids=names[9:])
    assert _evaluation(status="fail", failed_rule_ids=names[:8], undecided_rule_ids=names[8:MAX_RULE_IDS])


def test_a_pass_or_a_fail_names_the_resources_own_cloud_identifier() -> None:
    for status, failed in (("pass", []), ("fail", ["a"])):
        with pytest.raises(ValidationError, match="rests on a result"):
            _evaluation(status=status, failed_rule_ids=failed, result_addresses=[])
        assert _evaluation(status=status, failed_rule_ids=failed)
    assert _evaluation(status="unknown", status_reason="scanner_report_incomplete", result_addresses=[])


def test_a_pass_or_a_fail_on_a_resource_without_a_cloud_identifier_is_refused() -> None:
    local_only = [Identity(scheme="terraform_address", value="aws_db_instance.one", scope={"unit": UNIT})]
    subject = RuntimeSubject(key=subject_key("resource", local_only), identities=local_only)
    for status, failed in (("pass", []), ("fail", ["a"])):
        with pytest.raises(ValidationError, match="rests on a result"):
            _evaluation(subject=subject, status=status, failed_rule_ids=failed, result_addresses=[])


def test_the_input_digest_is_the_reading_unless_no_evaluator_ran() -> None:
    reading = "sha256:" + "a" * 64
    assert input_digest_of(_evaluation(), reading) == reading
    no_evaluator = _evaluation(status="not_evaluated", status_reason="evaluator_unavailable", result_addresses=[])
    assert input_digest_of(no_evaluator, reading) is None


def test_every_event_field_has_a_destination_and_the_ones_not_kept_in_each_evaluation_say_where() -> None:
    assert all(isinstance(place, FieldPlace) for place in FIELD_PLACES.values())
    assert {place for place in FIELD_PLACES.values()} == set(FieldPlace)
    assert FIELD_PLACES["provenance.executor"] is FieldPlace.IN_THE_RECORD_BODY
    assert FIELD_PLACES["provenance.input_digest"] is FieldPlace.WORKED_OUT


def test_the_files_a_record_cites_may_hold_up_to_the_limit_and_no_more() -> None:
    assert cited_files_size_problem([MAX_CITED_FILES_BYTES]) is None
    assert cited_files_size_problem([MAX_CITED_FILES_BYTES, 1]) is not None
    assert cited_files_size_problem([]) is None


def test_the_limits_of_a_unit_fit_together() -> None:
    # A record and one corrected record of the most evaluation files fit, with room left for the resource files.
    assert MAX_EVALUATION_FILES * 2 <= MAX_FILES_PER_UNIT_AND_STAGE


def test_the_evaluation_files_and_the_resource_files_of_a_record_stay_within_the_files_a_record_may_cite() -> None:
    assert EVALUATION_FILES.limits.bytes_in_all == MAX_EVALUATION_FILES_BYTES
    assert MAX_EVALUATION_FILES_BYTES < MAX_CITED_FILES_BYTES
    # What is left for the unit's resource files is at least a third of what a record may cite.
    assert MAX_CITED_FILES_BYTES - MAX_EVALUATION_FILES_BYTES >= MAX_CITED_FILES_BYTES // 3
    # Files cut by their bytes alone would pass the limit before the files limit.
    assert MAX_EVALUATION_FILES * BYTES_PER_FILE > MAX_EVALUATION_FILES_BYTES


def test_a_unit_may_send_two_records_of_the_largest_size_and_less_than_three() -> None:
    assert 2 * MAX_CITED_FILES_BYTES < MAX_BYTES_PER_UNIT_AND_STAGE < 3 * MAX_CITED_FILES_BYTES
    assert MAX_BYTES_PER_UNIT_AND_STAGE < MAX_BYTES_PER_RUN
