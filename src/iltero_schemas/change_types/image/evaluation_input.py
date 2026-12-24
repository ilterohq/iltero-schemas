"""The evaluation inputs of an image stage, worked out from the record and the parts the server served it.

An evaluation input is the document the policy evaluator reads for one assertion about one subject
(``models.common.context``). Every input of a stage is the same document but for the assertion it names, so
``stage_evaluation_inputs`` works out the stage's document once, serialises it once, and gives the input and its digest
for each assertion by putting only the assertion in. Nothing is copied from a kept input: the record gives the change,
the source, the times and the stage's own copies; its kept files give the test reports (``reports_of_the_build``) and
the findings of the vulnerability scans (``vulnerability_scan_problems.image_scan_findings`` and
``cited_scan_problems.cited_scan_findings``); the unit gives the subject; and ``ServedStageParts`` gives what only the
server serves (see ``evaluation_input_served``). A run the tool opened was served nothing, so those parts hold the
marker that says so.

The server and a verifier work the input out alike. When the input cannot be worked out, the result says why with one
of ``EVALUATION_INPUT_PROBLEMS`` (``evaluation_input_problems``), and where. Where several problems are found, any the
record caused is the one told, and a problem only the server can have caused is told only when nothing the record
caused is wrong, the stage's files included. A reply of another run, unit or stage, a run the server opened given no
assertions of its bundle, and a stage that cites scans given no scan settings are mistakes of the caller, not of the
record: they raise ``RuntimeError``.

What the function holds the record to: the pre-deploy parts the server and the pipeline gave must give the digest the
stage's redaction report names; every evaluation names an assertion of the bundle (``served_assertions``), the stage's
time, and the subject the unit gives; the scan settings the caller passes agree with the record's on the groups of
scanners and, where they name databases, on every database the scans matched against. What the caller must still check:
that ``served`` and ``scan_settings`` are what the server holds for the run (the age limit is not compared with the
record's: a different one changes the findings and so the digests), and everything about the evaluations' results.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final

from iltero_schemas.canonical.common.encoding import DIGEST_PREFIX, canonical_bytes, digest_of
from iltero_schemas.change_types.common.pre_deploy_given_parts import (
    pre_deploy_given_parts_digest,
    pre_deploy_given_parts_of,
)
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.build import ImageBuild, reports_of_the_build
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.evaluation_input_problems import (
    EVALUATION_INPUT_DOES_NOT_HOLD,
    EVALUATION_INPUT_PROBLEMS,
    RECORD_CAUSED_PROBLEMS,
    SERVER_CAUSED_PROBLEMS,
    SERVER_COULD_NOT_EVALUATE,
    EvaluationInputProblem,
    NotBuilt,
    most_telling,
)
from iltero_schemas.change_types.image.evaluation_input_scans import (
    ScannedBody,
    not_supplied,
    recorded_settings_of,
    scan_settings_problems,
    stage_findings,
)
from iltero_schemas.change_types.image.evaluation_input_served import ServedStageParts, served_problems
from iltero_schemas.change_types.image.pipelines_word import PIPELINES_WORD, pipelines_word
from iltero_schemas.change_types.image.vulnerability_scan_problems import (
    ScanSettings,
)
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.car import MAX_EVENTS
from iltero_schemas.models.common.context import MAX_INPUT_BYTES, AssuranceContext
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.json_of import json_of
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.common.unknown_markers import NotReported, NotSuppliedByTheServer
from iltero_schemas.models.common.vocabulary import SCHEME_UNIT
from iltero_schemas.models.image.vulnerability_findings_input import (
    part_dump,
)
from iltero_schemas.profiles.stage import PROFILES, pre_deploy_given_parts

if TYPE_CHECKING:
    from collections.abc import Collection

    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = [
    "EVALUATION_INPUT_DOES_NOT_HOLD",
    "EVALUATION_INPUT_PROBLEMS",
    "EvaluationInputProblem",
    "MAX_STAGE_EVALUATIONS",
    "NotBuilt",
    "PIPELINES_WORD",
    "RECORD_CAUSED_PROBLEMS",
    "SERVER_CAUSED_PROBLEMS",
    "SERVER_COULD_NOT_EVALUATE",
    "ScannedBody",
    "ServedStageParts",
    "StageInputs",
    "first_input_not_rebuilt",
    "most_telling",
    "recorded_settings_of",
    "stage_evaluation_inputs",
]

# What an input names for the assertion in the splice point of its serialised form (see ``StageInputs``).
_SENTINEL_ID: Final = "ILT.SENTINEL."
_SENTINEL_VERSION: Final = "0.0.0"
# The most evaluations of one stage worked out. No rule keeps a stage from listing an assertion more than once (a
# check may be evaluated again, or by more than one evaluator), so the only bound that never refuses an honest record is
# the one on the record's events as a whole. Each evaluation's digest hashes the bytes after the splice point once
# more, which the writer did too; those bytes are not bounded by construction (the parts the evaluation key sorts
# before come first, and the test counts, subject and findings follow it).
MAX_STAGE_EVALUATIONS: Final = MAX_EVENTS
# The kind of the subject of an image stage: the image of a build or a scan, the change at pre-deploy, then the
# deployment.
_SUBJECT_KIND: Final = {Stage.PLAN: "artifact", Stage.PRE_DEPLOY: "change"}


@dataclass(frozen=True)
class StageInputs:
    """The inputs of one stage: the document every assertion's input is made from (with the assertion of its first
    evaluation), the serialised document split around the assertion, and what the pipeline alone vouches for."""

    document: dict[str, Any]
    parts_by_the_pipelines_word: dict[str, Any]
    _prefix: hashlib._Hash
    _after: bytes
    # The digests worked out so far, by assertion: the input of an evaluation depends on its assertion alone (the
    # document is the stage's, whatever the event's own subject or time), so an assertion that many events name is
    # hashed once.
    _digests: dict[tuple[str, str], str] = field(default_factory=dict)

    def input_of(self, assertion_id: str, version: str) -> dict[str, Any]:
        """The input of the assertion ``assertion_id`` of ``version``: the document that names it."""
        named = dict(self.document["evaluation"], assertion={"id": assertion_id, "version": version})
        return {**self.document, "evaluation": named}

    def digest_of(self, assertion_id: str, version: str) -> str:
        """The digest of the input of the assertion ``assertion_id`` of ``version`` (``provenance.input_digest``): the
        digest of the document serialised once, with this assertion put where the others go."""
        key = (assertion_id, version)
        if key not in self._digests:
            state = self._prefix.copy()
            state.update(canonical_bytes({"id": assertion_id, "version": version}))
            state.update(self._after)
            self._digests[key] = str(DIGEST_PREFIX + state.hexdigest())
        return self._digests[key]


def _split_around_the_assertion(document: dict[str, Any]) -> tuple[bytes, bytes]:
    """The serialised ``document`` before and after the assertion its evaluation names, found by a sentinel taken from
    the document's own digest, which appears nowhere else in it. Raises ``RuntimeError`` if it does."""
    sentinel = {"id": _SENTINEL_ID + digest_of(document).removeprefix("sha256:"), "version": _SENTINEL_VERSION}
    marked = dict(document["evaluation"], assertion=sentinel)
    whole = canonical_bytes({**document, "evaluation": marked})
    needle = canonical_bytes(sentinel)
    if whole.count(needle) != 1:
        raise RuntimeError("the splice point of an evaluation input is not found exactly once in its serialised form")
    before, _, after = whole.partition(needle)
    return before, after


def _carried(car: CAR, stage: Stage) -> frozenset[str]:
    """The parts the input of ``stage`` of ``car``'s activity carries."""
    activity = car.change.activity
    return frozenset().union(*(p.carried for (of, at, _), p in PROFILES.items() if (of, at) == (activity, stage)))


def _attestation_problem(car: CAR, stage: Stage, served: ServedStageParts | None) -> NotBuilt | None:
    """The reason the server's answer about the build's attestation is about another attestation, or None."""
    body = car.change
    named = getattr(served.attestation_outcome, "attestation_digest", None) if served is not None else None
    if not isinstance(body, ImageBuild) or named is None:
        return None
    ref = next((r for r in car.evidence_refs if body.attestation and r.ref_id == body.attestation.evidence_ref), None)
    if ref is None or (ref.source.digest if ref.source is not None else ref.digest) != named:
        return NotBuilt(EvaluationInputProblem.attestation_outcome_of_another_attestation, "change.attestation")
    return None


def _served_value(served: ServedStageParts | None, part: str, *, tracked: bool) -> Any:
    """What ``served`` gives for ``part``; the marker when nothing was served (a run the tool opened)."""
    value = getattr(served, part) if served is not None and tracked else None
    return not_supplied() if value is None or isinstance(value, NotSuppliedByTheServer) else json_of(value)


def _not_reported() -> dict[str, Any]:
    """The marker for a commit the build tool's provenance did not name."""
    return NotReported.model_validate({"__unknown": True, "reason": "not_reported_by_tool"}).model_dump(
        mode="json", by_alias=True
    )


def _image_parts(car: CAR, findings: Any, carried: frozenset[str]) -> dict[str, Any]:
    """The parts of a build's or a scan's input that the record states: the image, the test reports, the findings."""
    body = car.change.model_dump(mode="json", by_alias=True)
    commit = body.get("build_commit")
    parts: dict[str, Any] = {
        "artifact": {
            "repository": body["image"]["repository"],
            "digest": body["image"]["digest"],
            "platform_digests": body["platform_digests"],
            "build_commit": commit["commit"] if commit is not None else _not_reported(),
        },
        "vulnerability_findings": part_dump(findings),
    }
    if "tests" in carried and isinstance(car.change, ImageBuild):
        parts["tests"] = [
            report.model_dump(mode="json", by_alias=True) for report in reports_of_the_build(car, car.change)
        ]
    return parts


def _deploy_parts(
    car: CAR, stage: Stage, findings: Any, served: ServedStageParts | None, *, tracked: bool
) -> dict[str, Any]:
    """The parts of an image deploy's input: the image and the deployment from the record, the rest from the server."""
    body = car.change.model_dump(mode="json", by_alias=True)
    if tracked and served is not None:
        build, external = json_of(served.accepted_build), json_of(served.accepted_external_image)
        accepted = build or external
        platform_digests = None if accepted is None else accepted["platform_digests"]
    else:
        build = external = platform_digests = not_supplied()
    parts: dict[str, Any] = {
        "change": {
            "digest": body["digest"],
            "image": {"digest": body["image"]["digest"], "repository": body["image"]["repository"]},
            "build": build,
            "accepted_external_image": external,
            "platform_digests": platform_digests,
        }
    }
    record = car.stages[stage]
    if stage is Stage.PRE_DEPLOY:
        parts |= {
            "approvals": _served_or_copy(served, "approvals", record.approvals, tracked=tracked),
            "commit_review": _served_or_copy(served, "commit_review", record.commit_review, tracked=tracked),
            "run": {"id": car.run.id},
            "vulnerability_findings": part_dump(findings),
            "evaluations": _served_value(served, "evaluations", tracked=tracked),
            "verified_source": _served_value(served, "verified_source", tracked=tracked),
        }
    else:
        parts["deployment"] = body["deployment"]
    if stage is Stage.POST_VERIFY:
        parts["drift_check"] = body["drift_check"]
    return parts


def _served_or_copy(served: ServedStageParts | None, part: str, copy: Any, *, tracked: bool) -> Any:
    """The part a tracked stage was served, or the record's copy in a run the tool opened."""
    return _served_value(served, part, tracked=True) if tracked and served is not None else json_of(copy)


def _subject(car: CAR, stage: Stage) -> dict[str, Any]:
    """The one subject of an image stage, worked out from the unit: the image, the change, or the deployment."""
    kind = _SUBJECT_KIND.get(stage, "deployment")
    identity = Identity.model_validate({"scheme": SCHEME_UNIT, "value": car.unit, "scope": None})
    return {"kind": kind, "key": subject_key(kind, [identity]), "identities": [identity.model_dump(mode="json")]}


def _environment(car: CAR, served: ServedStageParts | None, *, tracked: bool) -> Any:
    """The environment as an input names it: the server's in a tracked run, the record's otherwise; None for none."""
    if tracked and served is not None and isinstance(car.change, ImageDeploy):
        return json_of(served.environment)
    return json_of(car.subject.environment)


def _reference_time(car: CAR, stage: Stage, served: ServedStageParts | None, *, tracked: bool) -> dict[str, Any]:
    """The stage's reference time: the server's where the activity binds one, the record's otherwise."""
    bound = ACTIVITIES[car.change.activity].server_reference_times.get(stage)
    if tracked and served is not None and bound is not None and served.reference_time is not None:
        return {"value": served.reference_time, "source": "server"}
    return car.stages[stage].reference_time.model_dump(mode="json")


def _document(
    car: CAR,
    stage: Stage,
    first: Any,
    served: ServedStageParts | None,
    findings: Any,
    carried: frozenset[str],
    reference_time: dict[str, Any],
) -> dict[str, Any]:
    """The document every input of the stage is made from, before it is validated."""
    tracked = car.run.opened_by == "server"
    document: dict[str, Any] = {
        "apiVersion": API_VERSION,
        "kind": "AssuranceContext",
        "evaluation": {
            "id": car.run.id,
            "activity": car.change.activity,
            "stage": stage.value,
            "timestamp": car.stages[stage].observed_at,
            "assertion": {"id": first.assertion.id, "version": first.assertion.version},
        },
        "organization_scope": {
            "organization": None,
            "workspace": None,
            "environment": _environment(car, served, tracked=tracked),
        },
        "reference_time": reference_time,
        "source": car.subject.source.model_dump(mode="json", by_alias=True),
        "subject": _subject(car, stage),
    }
    if isinstance(car.change, ImageDeploy):
        return document | _deploy_parts(car, stage, findings, served, tracked=tracked)
    document |= _image_parts(car, findings, carried)
    document["verified_source"] = _served_value(served, "verified_source", tracked=tracked)
    if "attestation_outcome" in carried:
        document["attestation_outcome"] = _served_value(served, "attestation_outcome", tracked=tracked)
    return document


def _stage_problems(
    car: CAR,
    stage: Stage,
    events: list[Any],
    served: ServedStageParts | None,
    served_assertions: frozenset[tuple[str, str]] | None,
    scan_settings: ScanSettings | None,
    carried: frozenset[str],
) -> list[NotBuilt]:
    """Every reason the stage's inputs cannot be worked out that follows from the record and the reply alone, before any
    kept file is read."""
    where = f"stages.{stage.value}"
    found = [
        NotBuilt(EvaluationInputProblem.assertion_not_in_the_served_bundle, f"{where}.events.{number}.assertion")
        for number, event in enumerate(events)
        if served_assertions is not None and (event.assertion.id, event.assertion.version) not in served_assertions
    ]
    if any(event.observed_at != car.stages[stage].observed_at for event in events):
        found.append(NotBuilt(EvaluationInputProblem.evaluation_time_differs_from_its_stage, f"{where}.observed_at"))
    found += scan_settings_problems(car, stage, scan_settings)
    found += served_problems(car, stage, served, carried)
    attestation = _attestation_problem(car, stage, served)
    return found if attestation is None else [*found, attestation]


def stage_evaluation_inputs(
    car: CAR,
    stage: Stage,
    files: KeptFiles,
    served: ServedStageParts | None,
    *,
    scan_settings: ScanSettings | None,
    served_assertions: Collection[tuple[str, str]] | None,
    max_input_bytes: int = MAX_INPUT_BYTES,
) -> StageInputs | NotBuilt:
    """The inputs of ``stage`` of ``car``, a record of an image activity whose structure holds, or why they cannot be
    worked out.

    ``served`` is what the server served the stage (None for a run the tool opened, and for a stage with no reply).
    ``scan_settings`` are the settings the findings are held to: the run's own stored settings when the server rebuilds
    the input, ``recorded_settings_of`` when a verifier has no reply; None for a stage with no scan and no required
    group; its reference time is replaced by the stage's. ``served_assertions`` are the id and version of each assertion
    of the bundle the server served the run, or None for a run the tool opened. ``max_input_bytes`` is the most bytes
    one input takes. Raises ``RuntimeError`` when ``served`` is of another run, unit or stage."""
    if served is not None and (served.run_id, served.unit, served.stage) != (car.run.id, car.unit, stage):
        raise RuntimeError("the parts the server served belong to another run, unit or stage than the record's")
    where = f"stages.{stage.value}"
    events = [event for event in car.listed_events if event.evaluation.stage == stage]
    if not events or len(events) > MAX_STAGE_EVALUATIONS:
        return NotBuilt(EvaluationInputProblem.input_not_valid, f"{where}.events")
    tracked = car.run.opened_by == "server"
    if tracked and served_assertions is None:
        raise RuntimeError("a run the server opened is worked out only with the assertions of the bundle it served")
    carried = _carried(car, stage)
    named = frozenset((event.assertion.id, event.assertion.version) for event in events)
    served_set = None if served_assertions is None else frozenset(served_assertions)
    problems = _stage_problems(car, stage, events, served, served_set, scan_settings, carried)
    if any(problem.reason in RECORD_CAUSED_PROBLEMS for problem in problems):
        return most_telling(problems)
    reference_time = _reference_time(car, stage, served, tracked=tracked)
    findings: Any = None
    if "vulnerability_findings" in carried:
        findings, scan_problems = stage_findings(car, stage, files, scan_settings, reference_time)
        problems += scan_problems
    if problems:
        return most_telling(problems)
    document = _document(car, stage, events[0], served, findings, carried, reference_time)
    if len(canonical_bytes(document)) > max_input_bytes:
        return NotBuilt(EvaluationInputProblem.input_too_large, where)
    try:
        validated = AssuranceContext.model_validate(document)
    except ValueError:
        return NotBuilt(EvaluationInputProblem.input_not_valid, where)
    document = validated.model_dump(mode="json", by_alias=True)
    before, after = _split_around_the_assertion(document)
    longest = max(len(canonical_bytes({"id": assertion_id, "version": version})) for assertion_id, version in named)
    if len(before) + len(after) + longest > max_input_bytes:
        return NotBuilt(EvaluationInputProblem.input_too_large, where)
    if stage is Stage.PRE_DEPLOY:
        given = pre_deploy_given_parts_of(document, pre_deploy_given_parts(car.change.activity))
        if car.stages[stage].redaction.input.digest != pre_deploy_given_parts_digest(given):
            return NotBuilt(
                EvaluationInputProblem.served_part_differs_from_the_record, f"{where}.redaction.input.digest"
            )
    prefix = hashlib.sha256(before)
    return StageInputs(document, pipelines_word(car.change.activity, stage, document), prefix, after)


def first_input_not_rebuilt(car: CAR, stage: Stage, built: StageInputs) -> int | None:
    """The position, among ``car``'s evaluations, of the first one of ``stage`` whose input digest is not that of the
    input ``built`` gives for its assertion, or None when every one is. The work ends at the first difference."""
    for position, event in enumerate(car.listed_events):
        named = event.provenance.input_digest
        if event.evaluation.stage == stage and named is not None:
            if built.digest_of(event.assertion.id, event.assertion.version) != named:
                return position
    return None
