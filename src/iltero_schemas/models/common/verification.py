"""``VerificationReport`` v1: what a verifier found about one record, one property at a time.

A verifier, such as ``iltero record verify``, reads a Change Assurance Record, the files it cites and, when it is
given one, the run statement the server that opened the run signed when the run ended. It assigns the record a trust
level (``report_trust``) and reports on twenty-one properties, one at a time. Each property gets a state and, where it
helps, the reason for it and a detail. There is no overall "verified". A reader looks at each property it needs.

A property is ``verified`` only when a signature the verifier checked covers the values it rests on, and those values
show it holds. Every ``verified`` result but the bundle signature's rests on the run statement, and its reason is
``run_statement`` or names what the statement signs (``served_and_named_by_every_accepted_result``,
``pinned_and_named_by_accepted_record``). The bundle signature's, ``bundle_signature_checked``, rests on the signature
of the served bundle each stage kept.

The report is a document of its own, not a part of the record. The tool that
wrote a record cannot vouch for that record, so a record carries no
verification results. The report names the record it is about by its id and the
digest of its canonical JSON.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StageValue, StrictModel
from iltero_schemas.models.common.fields import Digest, Identifier, Timestamp, Uuid, plain_text
from iltero_schemas.models.common.report_trust import (
    AssignedTrustLevel,
    ReportedSigningKeysFile,
    RunStatementFindings,
    StatementTrustRoot,
)
from iltero_schemas.models.common.report_trust_agreement import trust_level_problem
from iltero_schemas.models.common.report_trust_unit_records import unit_records_trust_problem
from iltero_schemas.models.common.report_unit_records import UnitRecordsFinding
from iltero_schemas.models.common.verification_results import PROPERTY_RESULTS
from iltero_schemas.models.common.verification_states import BUNDLE_SIGNATURE_CHECKED as BUNDLE_SIGNATURE_CHECKED
from iltero_schemas.models.common.verification_states import COULD_NOT_DECIDE as COULD_NOT_DECIDE
from iltero_schemas.models.common.verification_states import INTEGRITY_FAILED as INTEGRITY_FAILED
from iltero_schemas.models.common.verification_states import (
    LATER_RECORD_HOLDS_THE_LATER_STAGES as LATER_RECORD_HOLDS_THE_LATER_STAGES,
)
from iltero_schemas.models.common.verification_states import NOT_GIVEN_RESULTS
from iltero_schemas.models.common.verification_states import REFUSED_BY_SERVER as REFUSED_BY_SERVER
from iltero_schemas.models.common.verification_states import RUN_STATEMENT as RUN_STATEMENT
from iltero_schemas.models.common.verification_states import SERVED_PART_DIFFERS as SERVED_PART_DIFFERS
from iltero_schemas.models.common.verification_states import VerificationState as VerificationState

__all__ = [
    "KIND",
    "Properties",
    "PropertyResult",
    "RESULT_DETAIL_MAX_LENGTH",
    "ReportMetadata",
    "ReportedRecord",
    "VerificationReport",
    "Verifier",
]

KIND = "VerificationReport"
# Long enough for a sentence about what the verifier found, and for the longest ``bundle_signature`` detail: four
# stages, each with a key of its own whose id has 128 characters, and each naming another signing keys file.
RESULT_DETAIL_MAX_LENGTH = 3072


class PropertyResult(StrictModel):
    """One property's state, a short name for why it is that state (null when there is nothing to name), and a plain
    sentence about what the verifier found (null when there is nothing to add)."""

    state: VerificationState
    """What the verifier found for the property, such as ``verified`` or ``could_not_decide``."""
    reason: Identifier | None
    """A short name for why the property is in its state, such as ``run_statement``; null when there is nothing to
    name."""
    detail: Annotated[str, Field(min_length=1, max_length=RESULT_DETAIL_MAX_LENGTH), AfterValidator(plain_text)] | None
    """A plain sentence about what the verifier found; null when there is nothing to add."""


class Properties(StrictModel):
    """The twenty-one properties a verifier reports on. Each says what ``verified`` would mean; for the properties about
    the job that applies an infrastructure change that no verifier can verify, what its best result claims."""

    integrity: PropertyResult
    """Whether the record's structure is valid, the evidence it cites has not changed, and it is a record the server
    accepted."""
    source_identity: PropertyResult
    """Whether the repository and the commit are those of the CI jobs the server verified held the stages' tokens."""
    approval_identity: PropertyResult
    """Whether every approval is one the server served the stage."""
    bundle_signature: PropertyResult
    """Whether the served assertion bundle each stage names, as the stage kept it, is signed by an authorized key that
    was not revoked; that the stage ran it stays the record's word."""
    bundle_used: PropertyResult
    """Whether the server held the run to the assertion bundle every stage names."""
    stage_completeness: PropertyResult
    """Whether every required stage is present, and every required assertion has a result or is listed as not
    evaluated."""
    plan_apply_match: PropertyResult
    """Whether the plan the record says was evaluated is the plan it says was applied."""
    check_after_deployment: PropertyResult
    """Whether a check after the deployment ran."""
    deployment_coverage: PropertyResult
    """Whether no deployment of the project and environment is missing a record."""
    exceptions: PropertyResult
    """Whether every exception relied on was served by the server and in force at the reference time of the stage that
    relied on it."""
    commit_review: PropertyResult
    """Whether every commit the change ships was reviewed."""
    reference_time: PropertyResult
    """Whether every stage took its reference time, which every expiry and ordering comparison uses, from the server,
    at the time the server issued the stage its reply or its token."""
    evaluator_binary: PropertyResult
    """Whether every evaluation ran on the binary of the Open Policy Agent (OPA) release the contract package pins, for
    its platform."""
    scanner_reports: PropertyResult
    """Whether every scanner result comes from a report of the pinned scanner the server required, run on the plan the
    record evaluated."""
    policy_results: PropertyResult
    """Whether the server decided again every evaluation the Open Policy Agent (OPA) evaluator ran over an input, and
    found no difference. It uses the inputs it held for them; an image stage's are worked out from the record and the
    parts the server served. Where the record states that the evaluator's process failed, a pass or not-applicable
    answer counts as no difference."""
    plan_age: PropertyResult
    """Whether no more than the server's limit passed between the server receiving the plan-stage record that counts
    and issuing the apply job's details; the times and the limit are all the server's own."""
    apply_job_approval_order: PropertyResult
    """Whether the server received every approval of the apply job at or after it received the plan-stage record that
    counts (``plan_stage_record_accepted_at``), and none before. An approval's time is when the server received it, not
    when the reviewer gave it."""
    received_plan_file: PropertyResult
    """Whether the apply job reported, by its digest, the saved plan file the plan stage evaluated."""
    rendered_plan: PropertyResult
    """Whether the plan the apply job reports it rendered from its saved plan file is the evaluated plan."""
    pinned_plan: PropertyResult
    """Whether the plan the record names as evaluated is the plan the server pinned."""
    replan_resource_actions: PropertyResult
    """Whether the re-plan the pipeline reports from the apply job acts on the same resources, with the same actions,
    as the evaluated plan."""


class Verifier(StrictModel):
    """The program that wrote the report, and its version as the program reports it."""

    name: Literal["iltero"]
    """Always ``iltero``, the name of the program that wrote the report."""
    version: Identifier
    """The version of the program that wrote the report, as the program reports it."""


class ReportedRecord(StrictModel):
    """The record the report is about: its id, and the digest of its canonical JSON as the verifier read it."""

    uuid: Uuid
    """The identifier of the record the report is about."""
    digest: Digest
    """The digest of the record's canonical JSON as the verifier read it."""


class ReportMetadata(StrictModel):
    """The report's fixed values: the program that wrote it, and when, by its own clock. A result such as a stage
    still pending holds at that time."""

    verifier: Verifier
    """The program that wrote the report."""
    verified_at: Timestamp
    """The time at which the verifier made the report, by its own clock."""


class VerificationReport(StrictModel):
    """What one verifier found about one record: the trust level it assigns the record, the key that signed the run
    statement that level rests on (null when no statement verified), the signing keys file the verifier was given (null
    when it was given none), what reading the statement found (null when none was given), the digest of the signing
    keys file each stage names (null for a stage that loaded no bundle from the server), and the properties."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """Always ``iltero.com/v1``, the version of the document format."""
    kind: Literal["VerificationReport"]
    """Always ``VerificationReport``, which tells this document apart from the other kinds."""
    metadata: ReportMetadata
    """The program that wrote the report and when."""
    record: ReportedRecord
    """The record the report is about."""
    trust_level: AssignedTrustLevel
    """The trust level the verifier assigns the record, and the reason for it."""
    trust_root: StatementTrustRoot | None
    """The key that signed the run statement the trust level rests on; null when no run statement was verified."""
    signing_keys_file: ReportedSigningKeysFile | None
    """The signing keys file the verifier was given to check signatures with; null when it was given none, so no
    signature could be verified. A file named here does not mean that a signature verified."""
    run_statement: RunStatementFindings | None
    """What the verifier found reading the run statement it was given; null when none was given."""
    stage_signing_keys_file_digests: Annotated[dict[StageValue, Digest | None], Field(max_length=len(Stage))]
    """For each stage of the record, the digest of the signing keys file the stage says it checked its assertion bundle
    against, which may be another file than ``signing_keys_file``; null for a stage that loaded its project's own
    assertions, or no assertions at all."""
    properties: Properties
    """The verifier's result for each property it reports on."""
    unit_records: UnitRecordsFinding | None
    """What comparing the record with the other records of its unit and run gave; null when no other record was given
    and the verifier was not required to compare every record the run statement accepted for the unit."""

    @model_validator(mode="after")
    def _results(self) -> VerificationReport:
        results = {name: (result.state, result.reason) for name, result in self.properties}
        if self.signing_keys_file is None and (
            self.trust_root is not None or results["bundle_signature"] == BUNDLE_SIGNATURE_CHECKED
        ):
            raise ValueError("a report with a verified signature names the signing keys file it was checked with")
        if results["integrity"] == INTEGRITY_FAILED:
            if any(result != COULD_NOT_DECIDE for name, result in results.items() if name != "integrity"):
                raise ValueError(
                    "when a record's integrity is not established, every other property is could_not_decide with the "
                    "reason integrity_failed"
                )
        elif results["integrity"] in NOT_GIVEN_RESULTS.values():
            if any(result != results["integrity"] for result in results.values()):
                raise ValueError(
                    "when a file the record lists or the key that signed its bundle is not given, every property is "
                    f"could_not_decide with the reason {results['integrity'][1]}"
                )
        else:
            for name, result in results.items():
                if result not in PROPERTY_RESULTS[name]:
                    raise ValueError(f"{name} is one of the results a verifier gives that property")
        problem = unit_records_trust_problem(
            self.trust_level, self.run_statement, self.unit_records
        ) or trust_level_problem(self.trust_level, self.trust_root, self.run_statement, results)
        if problem is not None:
            raise ValueError(problem)
        return self
