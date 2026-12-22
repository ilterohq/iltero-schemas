"""The evaluation inputs of an image stage, worked out from its record, its kept files and the parts the server served:
every sample record's inputs are rebuilt to the exact digest each evaluation names, and each way an input cannot be
worked out gives its reason."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
from typing import Any, cast

import pytest

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.change_types.image import evaluation_input as evaluation_input_module
from iltero_schemas.change_types.image.evaluation_input import (
    EVALUATION_INPUT_DOES_NOT_HOLD,
    EVALUATION_INPUT_PROBLEMS,
    MAX_STAGE_EVALUATIONS,
    RECORD_CAUSED_PROBLEMS,
    SERVER_CAUSED_PROBLEMS,
    SERVER_COULD_NOT_EVALUATE,
    EvaluationInputProblem,
    NotBuilt,
    ServedStageParts,
    StageInputs,
    first_input_not_rebuilt,
    most_telling,
    recorded_settings_of,
    stage_evaluation_inputs,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.vectors.evaluation_input_cases import served_of
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import VECTORS

SAMPLES = sorted(path.stem for path in (VECTORS / "records" / "image").glob("*.json"))


def _record(name: str) -> tuple[dict[str, Any], CAR, KeptFiles]:
    document = json.loads((VECTORS / "records" / "image" / f"{name}.json").read_bytes())
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    return document, car, reader_kept_files(document, kept_files_of(f"image/{name}"))


def _served(car: CAR, files: KeptFiles, stage: Stage) -> ServedStageParts | None:
    """What the server served ``stage``, as the input the record kept carries it; none for a run the tool opened."""
    return served_of(car, files, stage, {})


def _call(car: CAR, stage: Stage, files: KeptFiles, served: ServedStageParts | None, **more: Any) -> Any:
    """The inputs of ``stage`` with the settings the record states and the assertions of the record's own events."""
    assertions = (
        None if car.run.opened_by != "server" else {(e.assertion.id, e.assertion.version) for e in car.listed_events}
    )
    arguments: dict[str, Any] = {"scan_settings": recorded_settings_of(car, stage), "served_assertions": assertions}
    return stage_evaluation_inputs(car, stage, files, served, **(arguments | more))


def _built(name: str, stage: Stage) -> tuple[CAR, KeptFiles, StageInputs]:
    _, car, files = _record(name)
    built = _call(car, stage, files, _served(car, files, stage))
    assert isinstance(built, StageInputs)
    return car, files, built


def _stages(name: str) -> list[Stage]:
    _, car, _ = _record(name)
    return sorted({event.evaluation.stage for event in car.listed_events}, key=lambda stage: stage.value)


CASES = [(name, stage) for name in SAMPLES for stage in _stages(name)]


@pytest.mark.parametrize(("name", "stage"), CASES, ids=[f"{name}/{stage.value}" for name, stage in CASES])
def test_every_input_of_a_sample_record_is_rebuilt_to_the_digest_its_evaluation_names(name: str, stage: Stage) -> None:
    car, files, built = _built(name, stage)
    named = [event for event in car.listed_events if event.evaluation.stage == stage and event.provenance.input_digest]
    assert named
    for event in named:
        assert built.digest_of(event.assertion.id, event.assertion.version) == event.provenance.input_digest
        kept = json.loads(files.inputs[event.provenance.input_digest or ""])
        assert built.input_of(event.assertion.id, event.assertion.version) == kept


def test_the_parts_only_the_pipeline_vouches_for_are_named_apart() -> None:
    _, _, built = _built("tracked_run_build", Stage.PLAN)
    assert set(built.parts_by_the_pipelines_word) == {
        "artifact.build_commit",
        "artifact.digest",
        "artifact.repository",
        "evaluation.timestamp",
        "source.pull_request",
        "source.ref",
        "subject",
        "tests",
        "vulnerability_findings",
    }
    _, _, deploy = _built("tracked_run_deploy_rolled_out", Stage.POST_VERIFY)
    assert set(deploy.parts_by_the_pipelines_word) == {
        "change.image",
        "deployment",
        "drift_check",
        "evaluation.timestamp",
        "reference_time",
        "source.pull_request",
        "source.ref",
        "subject",
    }


def test_every_reason_is_one_the_record_or_the_server_causes_and_gives_its_outcome() -> None:
    assert len(set(EVALUATION_INPUT_PROBLEMS)) == len(EVALUATION_INPUT_PROBLEMS) == 15
    assert NotBuilt(RECORD_CAUSED_PROBLEMS[0], "x").outcome == EVALUATION_INPUT_DOES_NOT_HOLD
    assert NotBuilt(SERVER_CAUSED_PROBLEMS[0], "x").outcome == SERVER_COULD_NOT_EVALUATE
    assert not set(RECORD_CAUSED_PROBLEMS) & set(SERVER_CAUSED_PROBLEMS)


def _without(files: KeptFiles, field: str) -> KeptFiles:
    return dataclasses.replace(files, **{field: {}})


def _result(name: str, stage: Stage, *, files: str | None = None, edit: Any = None, serve: Any = None) -> Any:
    document, car, kept = _record(name)
    served = _served(car, kept, stage)
    if edit is not None:
        edit(document)
        car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    if serve is not None and served is not None:
        served = serve(served)
    if files is not None:
        kept = _without(kept, files)
    return _call(car, stage, kept, served)


def _time_of_a_stage(document: dict[str, Any]) -> None:
    document["events"][0]["observed_at"] = "2026-11-10T08:31:00.000Z"


def _scanned(stage: Stage = Stage.PLAN) -> tuple[str, Stage]:
    return "local_run_build_scanned", stage


REASON_CASES: list[tuple[str, tuple[str, Stage], dict[str, Any], str]] = [
    (
        "image_index_not_given",
        _scanned(),
        {"files": "image_indexes"},
        "image_index_not_given",
    ),
    (
        "scan_file_not_given",
        _scanned(),
        {"files": "reports"},
        "scan_file_not_given",
    ),
    (
        "evaluation_time_differs_from_its_stage",
        _scanned(),
        {"edit": _time_of_a_stage},
        "evaluation_time_differs_from_its_stage",
    ),
    (
        "no_reply_was_served",
        ("tracked_run_build", Stage.PLAN),
        {"serve": lambda served: None},
        "no_reply_was_served",
    ),
    (
        "reference_time_of_no_reply",
        ("tracked_run_deploy_rolled_out", Stage.PRE_DEPLOY),
        {"serve": lambda served: None},
        "reference_time_of_no_reply",
    ),
    (
        "served_reply_not_held",
        ("tracked_run_deploy_rolled_out", Stage.PRE_DEPLOY),
        {"serve": lambda served: dataclasses.replace(served, evaluations=None)},
        "served_reply_not_held",
    ),
    (
        "served_part_differs_from_the_record",
        ("tracked_run_deploy_rolled_out", Stage.PRE_DEPLOY),
        {"serve": lambda served: dataclasses.replace(served, approvals=[])},
        "served_part_differs_from_the_record",
    ),
    (
        "cited_scan_file_no_longer_held",
        ("tracked_run_deploy_accepted_by_its_digest_with_a_scan", Stage.PRE_DEPLOY),
        {"files": "reports"},
        "cited_scan_file_no_longer_held",
    ),
]


@pytest.mark.parametrize(
    ("name", "case", "how", "reason"), REASON_CASES, ids=[reason for reason, _, _, _ in REASON_CASES]
)
def test_an_input_that_cannot_be_worked_out_says_why(
    name: str, case: tuple[str, Stage], how: dict[str, Any], reason: str
) -> None:
    result = _result(case[0], case[1], **copy.copy(how))
    assert isinstance(result, NotBuilt)
    assert result.reason == reason
    assert result.reason in EVALUATION_INPUT_PROBLEMS


def test_the_server_cannot_serve_a_reply_of_another_run_unit_or_stage() -> None:
    _, car, files = _record("tracked_run_deploy_rolled_out")
    served = _served(car, files, Stage.PRE_DEPLOY)
    assert served is not None
    for wrong in (
        dataclasses.replace(served, run_id="another"),
        dataclasses.replace(served, unit="another"),
        dataclasses.replace(served, stage=Stage.POST_DEPLOY),
    ):
        with pytest.raises(RuntimeError, match="belong to another run, unit or stage"):
            _call(car, Stage.PRE_DEPLOY, files, wrong)


def test_the_samples_are_all_listed() -> None:
    assert len(SAMPLES) >= 14


class _CountingFiles(dict[str, bytes]):
    """A mapping of kept files that counts how many times each is read."""

    def __init__(self, held: dict[str, bytes]) -> None:
        super().__init__(held)
        self.reads: dict[str, int] = {}

    def get(self, key: str, default: Any = None) -> Any:
        self.reads[key] = self.reads.get(key, 0) + 1
        return super().get(key, default)

    def __getitem__(self, key: str) -> bytes:
        self.reads[key] = self.reads.get(key, 0) + 1
        return super().__getitem__(key)


def test_a_stage_is_worked_out_reading_each_kept_file_once() -> None:
    _, car, files = _record("local_run_build_scanned")
    counted = {
        field: _CountingFiles(dict(getattr(files, field)))
        for field in ("reports", "image_indexes", "platform_manifests", "package_counts")
    }
    result = _call(car, Stage.PLAN, dataclasses.replace(files, **counted), None)
    assert isinstance(result, StageInputs)
    assert all(count == 1 for held in counted.values() for count in held.reads.values())
    assert sum(len(held.reads) for held in counted.values()) >= 4


def test_a_stage_whose_input_is_exactly_as_large_as_the_limit_is_worked_out() -> None:
    _, car, files = _record("tracked_run_build")
    served = _served(car, files, Stage.PLAN)
    built = _call(car, Stage.PLAN, files, served)
    assert isinstance(built, StageInputs)
    size = max(len(canonical_bytes(built.input_of(e.assertion.id, e.assertion.version))) for e in car.listed_events)
    assert isinstance(_call(car, Stage.PLAN, files, served, max_input_bytes=size), StageInputs)
    refused = _call(car, Stage.PLAN, files, served, max_input_bytes=size - 1)
    assert isinstance(refused, NotBuilt)
    assert refused.reason == "input_too_large"


def test_the_work_ends_at_the_first_input_that_is_not_the_one_an_evaluation_names() -> None:
    car, _, built = _built("tracked_run_build", Stage.PLAN)
    assert first_input_not_rebuilt(car, Stage.PLAN, built) is None
    zero = "sha256:" + "0" * 64
    events = [
        event.model_copy(update={"provenance": event.provenance.model_copy(update={"input_digest": zero})})
        if position < 2
        else event
        for position, event in enumerate(car.listed_events)
    ]
    other = car.model_copy(update={"events": events})
    assert first_input_not_rebuilt(other, Stage.PLAN, built) == 0


def test_a_problem_the_record_caused_is_told_before_one_the_server_caused() -> None:
    server = NotBuilt(EvaluationInputProblem.cited_scan_file_no_longer_held, "a")
    record = NotBuilt(EvaluationInputProblem.served_part_differs_from_the_record, "b")
    assert most_telling([server, record]) is record
    assert most_telling([server, server]) is server
    assert most_telling([record, server]) is record


def test_a_file_the_server_no_longer_holds_is_told_only_when_nothing_else_is_wrong() -> None:
    name = "tracked_run_deploy_accepted_by_its_digest_with_a_scan"
    _, car, files = _record(name)
    served = _served(car, files, Stage.PRE_DEPLOY)
    assert served is not None
    only_the_files = _call(car, Stage.PRE_DEPLOY, _without(files, "reports"), served)
    assert isinstance(only_the_files, NotBuilt) and only_the_files.outcome == SERVER_COULD_NOT_EVALUATE
    differing = dataclasses.replace(served, approvals=[])
    both = _call(car, Stage.PRE_DEPLOY, _without(files, "reports"), differing)
    assert isinstance(both, NotBuilt) and both.outcome == EVALUATION_INPUT_DOES_NOT_HOLD
    assert both.reason == EvaluationInputProblem.served_part_differs_from_the_record


def test_the_pre_deploy_parts_the_server_and_the_pipeline_gave_are_held_to_the_digest_the_redaction_names() -> None:
    document, car, files = _record("tracked_run_deploy_rolled_out")
    served = _served(car, files, Stage.PRE_DEPLOY)
    document["stages"]["pre_deploy"]["redaction"]["input"]["digest"] = "sha256:" + "c" * 64
    other = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    result = _call(other, Stage.PRE_DEPLOY, files, served)
    assert isinstance(result, NotBuilt)
    assert (result.reason, result.where) == (
        EvaluationInputProblem.served_part_differs_from_the_record,
        "stages.pre_deploy.redaction.input.digest",
    )


def test_the_shared_parts_of_a_stage_are_serialised_once_for_many_evaluations(monkeypatch: pytest.MonkeyPatch) -> None:
    _, car, files = _record("tracked_run_build")
    served = _served(car, files, Stage.PLAN)
    plan = [event for event in car.listed_events if event.evaluation.stage == Stage.PLAN]
    many = [
        plan[number % len(plan)].model_copy(
            update={
                "assertion": plan[number % len(plan)].assertion.model_copy(
                    update={"id": f"ILT.IMAGE.ARTIFACT.CHECKS.CHECK_{number}"}
                )
            }
        )
        for number in range(1024)
    ]
    big = car.model_copy(update={"events": many})
    serialised: list[int] = []
    real = canonical_bytes

    def counting(value: Any) -> bytes:
        data = real(value)
        serialised.append(len(data))
        return data

    monkeypatch.setattr(cast(Any, evaluation_input_module), "canonical_bytes", counting)
    allowed = {(event.assertion.id, event.assertion.version) for event in many}
    built = stage_evaluation_inputs(
        big, Stage.PLAN, files, served, scan_settings=recorded_settings_of(big, Stage.PLAN), served_assertions=allowed
    )
    assert isinstance(built, StageInputs)
    # Once to check the size of the document and once to split it around the assertion, however many evaluations.
    whole = [size for size in serialised if size > 1000]
    assert len(whole) == 2
    for event in many[::128]:
        spliced = built.digest_of(event.assertion.id, event.assertion.version)
        assert spliced == digest(real(built.input_of(event.assertion.id, event.assertion.version)))


def test_events_naming_no_assertion_of_the_served_bundle_are_refused_before_any_file_is_read() -> None:
    _, car, files = _record("tracked_run_build")
    served = _served(car, files, Stage.PLAN)
    result = stage_evaluation_inputs(
        car,
        Stage.PLAN,
        cast(KeptFiles, _Unreadable()),
        served,
        scan_settings=recorded_settings_of(car, Stage.PLAN),
        served_assertions=[],
    )
    assert isinstance(result, NotBuilt)
    assert result.reason == EvaluationInputProblem.assertion_not_in_the_served_bundle


class _Unreadable:
    """Kept files that fail the test when anything reads one."""

    def __getattr__(self, name: str) -> Any:
        raise AssertionError(f"a kept file was read: {name}")


def test_a_run_the_server_opened_given_no_scan_settings_for_a_stage_with_scans_is_a_caller_mistake() -> None:
    _, car, files = _record("tracked_run_deploy_accepted_by_its_digest_with_a_scan")
    served = _served(car, files, Stage.PRE_DEPLOY)
    assertions = {(e.assertion.id, e.assertion.version) for e in car.listed_events}
    with pytest.raises(RuntimeError, match="scan settings the server holds"):
        stage_evaluation_inputs(car, Stage.PRE_DEPLOY, files, served, scan_settings=None, served_assertions=assertions)


def test_a_run_the_server_opened_given_no_served_assertions_is_a_caller_mistake() -> None:
    _, car, files = _record("tracked_run_build")
    with pytest.raises(RuntimeError, match="assertions of the bundle it served"):
        stage_evaluation_inputs(car, Stage.PLAN, files, None, scan_settings=None, served_assertions=None)


def test_a_stage_with_no_evaluations_is_not_worked_out() -> None:
    _, car, files = _record("tracked_run_build")
    refused = stage_evaluation_inputs(car, Stage.POST_VERIFY, files, None, scan_settings=None, served_assertions=None)
    assert isinstance(refused, NotBuilt)
    assert (refused.reason, refused.where) == (EvaluationInputProblem.input_not_valid, "stages.post_verify.events")


def _stage_of(count: int) -> tuple[Any, Any, Any]:
    _, car, files = _record("tracked_run_build")
    plan = [event for event in car.listed_events if event.evaluation.stage == Stage.PLAN]
    return car.model_copy(update={"events": [plan[0]] * count}), files, _served(car, files, Stage.PLAN)


def test_a_stage_at_the_evaluation_limit_is_worked_out() -> None:
    big, files, served = _stage_of(MAX_STAGE_EVALUATIONS)
    allowed = {(big.events[0].assertion.id, big.events[0].assertion.version)}
    built = stage_evaluation_inputs(big, Stage.PLAN, files, served, scan_settings=None, served_assertions=allowed)
    assert isinstance(built, StageInputs)


def test_a_stage_with_one_evaluation_more_than_the_limit_is_not_valid() -> None:
    big, files, served = _stage_of(MAX_STAGE_EVALUATIONS + 1)
    refused = stage_evaluation_inputs(big, Stage.PLAN, files, served, scan_settings=None, served_assertions=set())
    assert isinstance(refused, NotBuilt)
    assert (refused.reason, refused.where) == (EvaluationInputProblem.input_not_valid, "stages.plan.events")


def test_the_digest_of_an_input_of_sixteen_mebibytes_is_the_digest_of_its_serialised_form() -> None:
    after = b'"zzz":"' + b"a" * (16 * 1024 * 1024 - 100) + b'"}'
    before = b'{"evaluation":{"assertion":'
    inputs = StageInputs({}, {}, hashlib.sha256(before), after)
    named = canonical_bytes({"id": "ILT.X", "version": "1.0.0"})
    assert inputs.digest_of("ILT.X", "1.0.0") == digest(before + named + after)


def test_many_evaluations_naming_one_assertion_are_hashed_once_for_that_assertion(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, car, _files = _record("tracked_run_build")
    built = _built("tracked_run_build", Stage.PLAN)[2]
    event = next(each for each in car.listed_events if each.evaluation.stage == Stage.PLAN)
    named: list[bytes] = []
    real = canonical_bytes

    def counting(value: Any) -> bytes:
        data = real(value)
        named.append(data)
        return data

    monkeypatch.setattr(cast(Any, evaluation_input_module), "canonical_bytes", counting)
    big = car.model_copy(update={"events": [event] * 5000})
    first_input_not_rebuilt(big, Stage.PLAN, built)
    assert len(named) == 1
