"""``AssuranceEvent`` v1, as a runner submits it: one verdict with its provenance.

The evaluator's answer is not the event. The runner wraps it: which
assertion, about which subject, with what status and why, and everything
needed to reproduce the verdict — the input's digest, the evaluator and its
limits, the bundle, the compiler. Nothing here is set by the policy; the
policy's own ``reason`` and ``observations`` are carried as what it said,
within the same bounds the evaluator's output contract puts on them.

This is the claim as submitted. Fields assigned on receipt are not part of
it and are refused if present.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.assertions.built_in import BUILT_INS, SHIPPED_ASSERTIONS
from iltero_schemas.assertions.paths import (
    NOT_DECIDED_BY_SCANNERS,
)
from iltero_schemas.compiler.limits import REASON_MAX_BYTES
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.assertion_id import ILTERO_NAMESPACE, check_project_id
from iltero_schemas.models.common.base import StageValue, StrictModel, TargetKindValue
from iltero_schemas.models.common.change_type import CHECKED_CONTENT_KIND_OF, IAC_RUNTIME_CHECK_ACTIVITY, ActivityName
from iltero_schemas.models.common.checked_content import CheckedContent
from iltero_schemas.models.common.ci import CiSystem
from iltero_schemas.models.common.event_reasons import (
    DETAIL_MAX_LENGTH,
    MAX_TIMEOUT_SECONDS,
    NO_ENGINE,
    NO_EVALUATOR_REASONS,
    NO_SUBJECT_RULE,
    POLICY_STATUSES,
    REASONS_OF_ONE_CHECK,
    STATUS_REASONS,
)
from iltero_schemas.models.common.fields import (
    MAX_SUBJECT_IDENTITIES,
    AssertionRef,
    BoundedObject,
    Commit,
    Digest,
    Identifier,
    Identity,
    Status,
    Timestamp,
    UnitName,
    check_server_bundle,
    plain_text,
)
from iltero_schemas.models.common.subjects import check_identities_order, check_subject
from iltero_schemas.models.iac.scanner_evaluator import (
    NO_RESULT_IN_THE_REPORT,
    NO_RESULT_OF_THE_MAPPED_CHECKS,
    SCANNER_NOT_RUN,
    SCANNER_ONLY_REASONS,
    SCANNER_OUTCOMES,
    SUPPRESSED_IN_SOURCE,
    ScannerChecksRef,
    ScannerEvaluator,
)
from iltero_schemas.profiles import profile_for, reads_server_held_parts

__all__ = [
    "AssuranceEvent",
    "BUILT_IN_SOURCES",
    "Bundle",
    "Compiler",
    "Detail",
    "Evaluation",
    "EvaluationLimits",
    "Evaluator",
    "EventSubject",
    "Executor",
    "ExecutorProvider",
    "MemoryLimit",
    "OpaEvaluator",
    "PROJECT_ASSERTION_SOURCES",
    "Provenance",
    "Reason",
    "Run",
    "STARTER_SOURCE",
    "ServedBy",
]


Detail = Annotated[str, Field(max_length=DETAIL_MAX_LENGTH), AfterValidator(plain_text)]


def _reason(value: str) -> str:
    if len(value.encode("utf-8")) > REASON_MAX_BYTES:
        raise ValueError(f"must be at most {REASON_MAX_BYTES} bytes")
    return plain_text(value)


Reason = Annotated[str, AfterValidator(_reason)]


class EventSubject(StrictModel):
    """What the verdict is about; no key and no identity only when the assertion had no subject in scope."""

    kind: TargetKindValue
    """The kind of thing the verdict is about, such as ``resource``, ``change``, ``deployment`` or ``artifact``."""
    key: Digest | None
    """The subject's key: the digest of its kind and its local identity, such as a resource's address in its unit, so
    one subject has one key in every record. Null when the assertion had no subject in scope, or a runtime check could
    not resolve the subject."""
    identities: Annotated[list[Identity], Field(max_length=MAX_SUBJECT_IDENTITIES)]
    """Every identity known for the subject: its local identity and, at runtime, its cloud identity. Empty exactly
    when the subject has no key."""


class Evaluation(StrictModel):
    """The verdict: the activity and stage it belongs to, the status, the runner's reason for it, and what the policy
    itself said."""

    activity: ActivityName
    """The activity the evaluation belongs to: the kind of work, such as ``iac_change`` for a change made with an
    infrastructure as code (IaC) tool."""
    stage: StageValue
    """The stage of the activity the evaluation belongs to, such as ``plan``."""
    status: Status
    """The result of the evaluation: ``pass``, ``fail``, ``unknown``, ``not_applicable``, ``not_evaluated`` or
    ``error``."""
    status_reason: Identifier | None
    """Why the evaluation has its status, as a reason code the runner sets, never the policy, such as
    ``known_after_deploy``; null exactly for ``pass`` and ``fail``."""
    status_detail: Detail | None
    """A sentence from the runner that adds detail to the status reason; null when there is none."""
    policy_reason: Reason | None
    """The reason the policy gave for its result, as it wrote it; null when it gave none."""
    observations: BoundedObject | None
    """What the policy reported it observed, as it wrote it, held to a depth and a size; null when it reported
    none."""

    @model_validator(mode="after")
    def _reason_fits_status(self) -> Evaluation:
        allowed = STATUS_REASONS[self.status]
        if self.status_reason is None:
            if self.status not in ("pass", "fail"):
                raise ValueError("a status other than pass or fail needs a status_reason")
        elif not allowed:
            raise ValueError(f"a status of {self.status} has no status_reason")
        elif self.status_reason not in allowed:
            raise ValueError(f"status_reason must be a reason for status {self.status}: {', '.join(sorted(allowed))}")
        return self


class Run(StrictModel):
    """The run this event belongs to, and the unit of the stack it was evaluated in."""

    id: Identifier
    """The id of the run the event belongs to."""
    unit: UnitName
    """The name of the unit of the stack the event was evaluated in."""


class MemoryLimit(StrictModel):
    """The memory cap as applied: not every platform can enforce one, and the record says which."""

    bytes: Annotated[int, Field(ge=0)] | None
    """The memory cap in bytes; null when no cap is named."""
    enforced: bool
    """Whether the platform enforced the memory cap."""
    kind: Identifier
    """How the memory cap was applied, such as ``rlimit_data``, the operating system's limit on a process's data
    memory; ``none`` when the platform enforced no cap."""


class EvaluationLimits(StrictModel):
    """The limits an evaluation ran under, as applied, so the same limits can be applied again."""

    timeout_seconds: Annotated[float, Field(gt=0, le=MAX_TIMEOUT_SECONDS)]
    """The longest time, in seconds, the evaluation was allowed to run."""
    memory_limit: MemoryLimit
    """The memory cap the evaluation ran under, as applied."""
    max_output_bytes: Annotated[int, Field(ge=0)]
    """The most bytes one answer of the evaluator may take; a process given several inputs may print that much for
    each, plus a fixed allowance."""
    evaluations_per_process: Annotated[int, Field(ge=1)]
    """The most inputs one evaluator process is given: the inputs of one assertion are split into groups of at most this
    many, one process for each group. When one input can have made a whole group fail, each of its inputs is run again
    in a process of its own. At least 1."""
    input_bytes_per_process: Annotated[int, Field(ge=1)]
    """The most bytes the inputs of one evaluator process may take together, counting each input as its canonical JSON.
    Inputs are added to a group in order; an input that would take the group past this size, or past
    ``evaluations_per_process`` inputs, starts the next group. At least 1."""
    capabilities_digest: Digest
    """The digest of the capabilities file: the list of built-in functions the evaluator lets policies use."""
    platform: Identifier
    """The operating system and processor of the runner the evaluation ran on, as the pinned Open Policy Agent (OPA)
    release names them, such as ``linux-x86_64``."""


class OpaEvaluator(StrictModel):
    """The Open Policy Agent (OPA) program the Iltero CLI ran to produce the verdict, and the limits it ran under, as
    applied."""

    engine: Literal["opa"]
    """Always ``opa``, which tells the Open Policy Agent (OPA) evaluator apart from a scanner."""
    version: Identifier
    """The version of the Open Policy Agent (OPA) program that ran."""
    digest: Digest
    """The digest of the Open Policy Agent (OPA) program file that ran."""
    limits: EvaluationLimits
    """The limits the evaluation ran under, as applied, so the same limits can be applied again."""


Evaluator = Annotated[OpaEvaluator | ScannerEvaluator, Field(discriminator="engine")]


class Bundle(StrictModel):
    """The bundle the evaluator loaded: who built it, the SHA-256 of its tarball's bytes, and for a served bundle
    the descriptor's content digest and signing key."""

    kind: Literal["server", "local_bundle"]
    """Who built the bundle: ``server`` for one the server built and signed, ``local_bundle`` for one built from the
    project's own assertions."""
    tarball_digest: Digest
    """The SHA-256 digest of the bytes of the bundle's tarball (archive)."""
    content_digest: Digest | None
    """The content digest the served bundle's signed descriptor names; null for a local bundle."""
    key_id: Identifier | None
    """The id of the key that signed the served bundle; null for a local bundle."""

    @model_validator(mode="after")
    def _a_server_bundle_names_its_content_and_key(self) -> Bundle:
        check_server_bundle(self.kind, self.content_digest, self.key_id)
        return self


class Compiler(StrictModel):
    """The compiler that produced the module: the contract package's version and installed digest."""

    version: Identifier
    """The version of the assertion compiler that produced the policy module."""
    contract_version: Identifier
    """The version of the contract package the compiler came from."""
    contract_digest: Digest | None
    """The digest of the installed contract package; null for a source checkout of it, which has none."""
    install: Literal["wheel", "editable"]
    """How the contract package was installed: ``wheel``, an installed wheel, which always has a digest;
    ``editable``, a source checkout."""

    @model_validator(mode="after")
    def _a_wheel_has_a_digest(self) -> Compiler:
        if self.install == "wheel" and self.contract_digest is None:
            raise ValueError("an installed contract package has a digest")
        return self


# Where an evaluation ran: on a person's machine (``local``), in a job of a CI system the tool could not
# name (``ci``), or in a job of a named CI system.
ExecutorProvider = Literal["local", "ci"] | CiSystem


class Executor(StrictModel):
    """Who ran the evaluation: a person on a machine, or a pipeline workload."""

    type: Literal["human", "workload"]
    """Who ran the evaluation: ``human``, a person on a machine; ``workload``, a pipeline workload."""
    provider: ExecutorProvider
    """Where the evaluation ran: ``local``, on a person's machine; ``ci``, in a job of a CI system the tool could not
    name; or the CI system's name, such as ``github_actions``."""
    ci_run_id: Identifier | None
    """The id of the CI run the evaluation ran in; null when it did not run in one."""


# Where a built-in assertion may come from: this package, or the server's bundle that ships it.
BUILT_IN_SOURCES = frozenset({"contract_starter", "server_bundle"})
# Where an assertion this package ships is named from, and where a project's own come from.
STARTER_SOURCE = "contract_starter"
PROJECT_ASSERTION_SOURCES = frozenset({"local", "custom_rego"})
# Who served the parts only the server holds that an evaluation read: the server, or none when the tool opened the run.
# It names the document's origin, not whether its parts held values or unknown markers. A value the server supplies
# inside a part not in ``profiles.SERVER_HELD_PARTS`` follows who opened the run instead.
ServedBy = Literal["server", "none"]


class Provenance(StrictModel):
    """Everything needed to reproduce the verdict and to say who produced it."""

    run: Run
    """The run the event belongs to, and the unit it was evaluated in."""
    source_commit: Commit
    """The git commit of the project's source the run checked."""
    checked_content: CheckedContent
    """The content the evaluation checked: the plan of an infrastructure as code (IaC) change, the image a build
    pushed, or the deployed resources a runtime check read."""
    input_digest: Digest | None
    """The digest of the input the evaluator was given; null when no input was built, such as when the assertion had
    no subject in scope."""
    evaluator: Evaluator | None
    """The evaluator that produced the verdict: the Open Policy Agent (OPA) evaluator or a scanner. Null only for an
    evaluation no evaluator ran, such as one with no subject in scope or no evaluator available."""
    bundle: Bundle | None
    """The bundle of assertions the Open Policy Agent (OPA) evaluator loaded; null exactly when that evaluator did not
    run, as for an evaluation a scanner decided or one no evaluator ran."""
    scanner_checks: ScannerChecksRef | None
    """The scanner checks whose results were read for the evaluation; set exactly when a scanner's results decided
    it, null otherwise."""
    assertion_source: Literal["server_bundle", "local", "custom_rego", "contract_starter"]
    """Where the assertion came from, as the writer of the event says: ``server_bundle``, the server's bundle;
    ``local``, the project's own assertion files; ``custom_rego``, a rule the project wrote by hand in Rego;
    ``contract_starter``, a starter assertion the contract package ships."""
    assertion_source_digest: Digest
    """The digest of the assertion's logic: the canonical JSON of its parsed conditions, which stays the same however
    the YAML is laid out."""
    compiled_digest: Digest | None
    """The digest of the policy module compiled from the assertion; null when no policy ran."""
    compiler: Compiler | None
    """The assertion compiler that produced the policy module; null when no module was compiled."""
    executor: Executor
    """The person or pipeline workload that ran the evaluation, and where it ran."""
    served_by: ServedBy | None
    """Who served the parts of the input only the server holds: ``server`` in a tracked run, ``none`` in a local
    run. Set exactly for an evaluation whose input may carry such parts; null otherwise."""

    def ran_module_of(self, shipped: str) -> bool:
        """Whether the module run is the shipped one; none counts only where no policy ran."""
        none = self.compiled_digest is None and not isinstance(self.evaluator, OpaEvaluator)
        return none or self.compiled_digest == shipped


def _decided_nothing(scanner: ScannerEvaluator) -> bool:
    """Whether a scanner's evaluation names no resource, no unknown path and no failure, and leaves every mapped check
    undecided."""
    return not (scanner.result_addresses or scanner.unknown_paths or scanner.failed_rule_ids) and (
        scanner.undecided_rule_ids == scanner.rule_ids
    )


class AssuranceEvent(StrictModel):
    """One verdict as submitted."""

    assertion: AssertionRef
    """The assertion the verdict is about: its id, its version and the digest of its document."""
    subject: EventSubject
    """What the verdict is about."""
    evaluation: Evaluation
    """The verdict, with its status and the reason for it."""
    provenance: Provenance
    """Where the verdict came from: the run, the content checked, the evaluator, the bundle, the assertion's
    source and who ran the evaluation, so the verdict can be reproduced."""
    observed_at: Timestamp
    """The time the verdict was observed, by the clock of the machine the stage ran on."""

    @property
    def engine(self) -> str:
        """The engine of the evaluator that ran (``opa``, or a scanner), or ``none`` when no evaluator ran."""
        return self.provenance.evaluator.engine if self.provenance.evaluator is not None else NO_ENGINE

    def _check_from_scanner(self) -> None:
        """An evaluation from a scanner's results is about a resource, gives one of ``SCANNER_OUTCOMES``, and reads
        no values from the server. No other evaluation gives a reason only scanners give."""
        evaluation = self.evaluation
        if not isinstance(self.provenance.evaluator, ScannerEvaluator):
            if evaluation.status_reason in SCANNER_ONLY_REASONS:
                raise ValueError(f"only an evaluation from a scanner's results is {evaluation.status_reason}")
            return
        if TargetKind(self.subject.kind) is not TargetKind.RESOURCE:
            raise ValueError("an evaluation from a scanner's result is about a resource")
        if (evaluation.status, evaluation.status_reason) not in SCANNER_OUTCOMES:
            outcomes = ", ".join(
                f"{status}/{reason}" if reason else status for status, reason in sorted(SCANNER_OUTCOMES)
            )
            raise ValueError(f"an evaluation from a scanner's results is one of: {outcomes}")
        if self.provenance.served_by == "server":
            raise ValueError("an evaluation from a scanner's result reads no values from the server")
        scanner = self.provenance.evaluator
        if scanner.local_exception is not None and evaluation.status_reason != SUPPRESSED_IN_SOURCE:
            raise ValueError("a scanner's evaluation names a project's exception only for a suppressed check")
        not_run = evaluation.status_reason == SCANNER_NOT_RUN
        if (scanner.version is None) != not_run or (self.provenance.input_digest is None) != not_run:
            raise ValueError(
                "a scanner's evaluation names no version and no input exactly when the scanner gave no report"
            )
        if not_run and not _decided_nothing(scanner):
            raise ValueError("a scanner that gave no report decided none of its mapped checks and read no resource")
        if evaluation.status_reason == NO_RESULT_OF_THE_MAPPED_CHECKS and not _decided_nothing(scanner):
            raise ValueError(
                "a scanner whose report holds no result of its mapped checks decided none of them and read no resource"
            )
        if evaluation.status_reason == NO_RESULT_IN_THE_REPORT and not _decided_nothing(scanner):
            raise ValueError(
                "a scanner whose report holds no result at all decided none of its checks and read no resource"
            )

    def _check_namespace(self) -> None:
        """No namespace reads like Iltero's, a project's own files never use it, and a starter is the shipped module."""
        namespace = self.assertion.id.split(".")[0]
        if namespace != ILTERO_NAMESPACE and namespace.startswith(ILTERO_NAMESPACE):
            raise ValueError(f"an assertion's namespace is {ILTERO_NAMESPACE} or one not starting {ILTERO_NAMESPACE}")
        if self.provenance.assertion_source in PROJECT_ASSERTION_SOURCES:
            check_project_id(self.assertion.id)
        shipped = SHIPPED_ASSERTIONS.get(self.assertion.id)
        if self.provenance.assertion_source != STARTER_SOURCE:
            return
        if shipped is None or (self.assertion.version, self.assertion.digest) != (shipped.version, shipped.digest):
            raise ValueError("an assertion named as this package's starter is the document this package ships")
        if not self.provenance.ran_module_of(shipped.compiled_digest):
            raise ValueError(
                "an assertion named as this package's starter runs the module compiled from the document "
                "this package ships"
            )

    def _check_built_in(self) -> None:
        """A built-in assertion is evaluated as shipped: its document and version, and the module compiled from it."""
        shipped = BUILT_INS.get(self.assertion.id)
        if shipped is None:
            return
        provenance = self.provenance
        if (self.assertion.version, self.assertion.digest) != (shipped.version, shipped.digest):
            raise ValueError(f"{self.assertion.id} is a built-in assertion: it names the document this package ships")
        if provenance.assertion_source not in BUILT_IN_SOURCES:
            raise ValueError(f"{self.assertion.id} is evaluated from this package or the server's bundle")
        if not provenance.ran_module_of(shipped.compiled_digest):
            raise ValueError(f"{self.assertion.id} runs the module compiled from the document this package ships")

    @model_validator(mode="after")
    def _consistent(self) -> AssuranceEvent:
        no_subject = self.evaluation.status_reason == "no_subject_in_scope"
        subject = self.subject
        unresolved = self.evaluation.status_reason == "subject_unresolved" and (
            self.evaluation.activity,
            self.evaluation.stage,
        ) == (IAC_RUNTIME_CHECK_ACTIVITY, Stage.RUNTIME)
        absent = subject.key is None
        if (
            (not subject.identities) != absent
            or (no_subject and not absent)
            or (absent and not (no_subject or unresolved))
        ):
            raise ValueError(NO_SUBJECT_RULE)
        if subject.key is None and unresolved and (self.provenance.input_digest or self.provenance.evaluator):
            raise ValueError("a subject that could not be resolved names no input and no evaluator")
        if subject.key is not None:
            stage, unit = self.evaluation.stage.value, self.provenance.run.unit
            check_subject(subject.kind, subject.key, subject.identities, stage, unit)
            check_identities_order(subject.identities)
        if no_subject and self.provenance.input_digest is not None:
            raise ValueError("no input was built when no subject was in scope")
        if self.evaluation.status in POLICY_STATUSES and not no_subject and self.provenance.input_digest is None:
            raise ValueError("a policy verdict names the input it was computed over")
        if self.provenance.scanner_checks is not None and self.assertion.id in NOT_DECIDED_BY_SCANNERS:
            raise ValueError(f"{self.assertion.id} is never decided by a scanner's result")
        only = REASONS_OF_ONE_CHECK.get(self.evaluation.status_reason or "")
        if only is not None and self.assertion.id != only:
            raise ValueError(f"only an evaluation of {only} gives the reason {self.evaluation.status_reason}")
        self._check_from_scanner()
        self._check_built_in()
        self._check_namespace()
        activity, stage = self.evaluation.activity, self.evaluation.stage
        profile_for(activity, stage, TargetKind(subject.kind))
        if self.provenance.checked_content.kind != CHECKED_CONTENT_KIND_OF[activity]:
            raise ValueError(f"an {activity} evaluation names the {CHECKED_CONTENT_KIND_OF[activity]} it checked")
        if (self.provenance.served_by is not None) != reads_server_held_parts(
            self.evaluation.activity, self.evaluation.stage
        ):
            raise ValueError("served_by is present exactly when the evaluation's input reads server-held parts")
        if self.provenance.evaluator is None and self.evaluation.status_reason not in NO_EVALUATOR_REASONS:
            raise ValueError(
                f"an evaluation with status_reason {self.evaluation.status_reason!r} names the evaluator that ran it"
            )
        # A scanner's results decided this evaluation.
        from_scanner = isinstance(self.provenance.evaluator, ScannerEvaluator)
        if (self.provenance.bundle is not None) != isinstance(self.provenance.evaluator, OpaEvaluator):
            raise ValueError("a bundle is named exactly when this CLI ran the evaluator over one")
        bundle = self.provenance.bundle
        if self.provenance.assertion_source == "server_bundle" and bundle is not None and bundle.kind != "server":
            raise ValueError("an assertion from the server's bundle is evaluated over the server's bundle")
        if (self.provenance.scanner_checks is not None) != from_scanner:
            raise ValueError(
                "a scanner checks entry is named exactly when a scanner's result was read for this evaluation"
            )
        if from_scanner and (self.provenance.compiled_digest is not None or self.provenance.compiler is not None):
            raise ValueError("a scanner's result was not compiled here, so it names no module and no compiler")
        return self
