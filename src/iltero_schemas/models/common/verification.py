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
    RunStatementFindings,
    StatementTrustRoot,
    trust_level_problem,
)
from iltero_schemas.models.common.verification_results import PROPERTY_RESULTS
from iltero_schemas.models.common.verification_states import BUNDLE_SIGNATURE_CHECKED as BUNDLE_SIGNATURE_CHECKED
from iltero_schemas.models.common.verification_states import COULD_NOT_DECIDE as COULD_NOT_DECIDE
from iltero_schemas.models.common.verification_states import INTEGRITY_FAILED as INTEGRITY_FAILED
from iltero_schemas.models.common.verification_states import (
    LATER_RECORD_HOLDS_THE_LATER_STAGES as LATER_RECORD_HOLDS_THE_LATER_STAGES,
)
from iltero_schemas.models.common.verification_states import REFUSED_BY_SERVER as REFUSED_BY_SERVER
from iltero_schemas.models.common.verification_states import RUN_STATEMENT as RUN_STATEMENT
from iltero_schemas.models.common.verification_states import RUNTIME_FILES_NOT_GIVEN as RUNTIME_FILES_NOT_GIVEN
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
# operator-listed keys, one stage each, a key id of 128 characters, a server name and an operator name of 253
# characters each: 2,954 characters.
RESULT_DETAIL_MAX_LENGTH = 3072


class PropertyResult(StrictModel):
    """One property's state, a short name for why it is that state (null when there is nothing to name), and a plain
    sentence about what the verifier found (null when there is nothing to add)."""

    state: VerificationState
    reason: Identifier | None
    detail: Annotated[str, Field(min_length=1, max_length=RESULT_DETAIL_MAX_LENGTH), AfterValidator(plain_text)] | None


class Properties(StrictModel):
    """The twenty-one properties a verifier reports on. Each says what ``verified`` would mean; for the properties about
    the job that applies an infrastructure change that no verifier can verify, what its best result claims."""

    # The record's structure is valid, the evidence it cites has not changed, and it is a record the server accepted.
    integrity: PropertyResult
    # The repository and the commit are those of the CI jobs the server verified held the stages' tokens.
    source_identity: PropertyResult
    # Every approval is one the server served the stage.
    approval_identity: PropertyResult
    # The served bundle each stage names, as it kept it, is signed by an authorized key that was not revoked; that the
    # stage ran it stays the record's word.
    bundle_signature: PropertyResult
    # The server held the run to the bundle every stage names.
    bundle_used: PropertyResult
    # Every required stage is present, and every required assertion has a result or is listed as not evaluated.
    stage_completeness: PropertyResult
    # The plan the record says was evaluated is the plan it says was applied.
    plan_apply_match: PropertyResult
    # A check after deployment ran.
    check_after_deployment: PropertyResult
    # No deployment of the project and environment is missing a record.
    deployment_coverage: PropertyResult
    # Every exception relied on was served by the server and in force at the reference time of the stage that relied
    # on it.
    exceptions: PropertyResult
    # Every commit the change ships was reviewed.
    commit_review: PropertyResult
    # Every stage took its reference time, which every expiry and ordering comparison uses, from the server, at the time
    # it issued the stage its reply or its token.
    reference_time: PropertyResult
    # Every evaluation ran on the binary of the Open Policy Agent (OPA) release this contract pins, for its platform.
    evaluator_binary: PropertyResult
    # Every scanner verdict comes from a report of the pinned scanner the server that opened the run required, run on
    # the plan the record evaluated.
    scanner_reports: PropertyResult
    # Every evaluation the Open Policy Agent (OPA) ran over an input was decided again by the server from the inputs the
    # record keeps, with the same results.
    policy_results: PropertyResult
    # No more than the limit passed between the server receiving the plan-stage record that counts and issuing the apply
    # job's details: all the server's own times and its limit.
    plan_age: PropertyResult
    # The server received every approval of the apply job at or after plan_stage_record_accepted_at, when it received
    # the plan-stage record that counts, and none before. An approval's time is when the server received it, not when
    # the reviewer gave it.
    apply_job_approval_order: PropertyResult
    # The apply job reported, by its digest, the saved plan file the plan stage evaluated.
    received_plan_file: PropertyResult
    # The plan the apply job reports it rendered from its saved plan file is the evaluated plan.
    rendered_plan: PropertyResult
    # The plan the record names as evaluated is the plan the server pinned.
    pinned_plan: PropertyResult
    # The re-plan the pipeline reports from the apply job acts on the same resources, with the same actions, as the
    # evaluated plan.
    replan_resource_actions: PropertyResult


class Verifier(StrictModel):
    """The program that wrote the report, and its version as the program reports it."""

    name: Literal["iltero"]
    version: Identifier


class ReportedRecord(StrictModel):
    """The record the report is about: its id, and the digest of its canonical JSON as the verifier read it."""

    uuid: Uuid
    digest: Digest


class ReportMetadata(StrictModel):
    """The report's fixed values: the program that wrote it, and when, by its own clock. A result such as a stage
    still pending holds at that time."""

    verifier: Verifier
    verified_at: Timestamp


class VerificationReport(StrictModel):
    """What one verifier found about one record: the trust level it assigns the record, the key that signed the run
    statement that level rests on (null when no statement verified), what reading that statement found (null when none
    was given), the digest of the trust data each stage names (null for a stage that loaded its project's own
    assertions), and the properties."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["VerificationReport"]
    metadata: ReportMetadata
    record: ReportedRecord
    trust_level: AssignedTrustLevel
    trust_root: StatementTrustRoot | None
    run_statement: RunStatementFindings | None
    stage_trust_data_digests: Annotated[dict[StageValue, Digest | None], Field(max_length=len(Stage))]
    properties: Properties

    @model_validator(mode="after")
    def _results(self) -> VerificationReport:
        results = {name: (result.state, result.reason) for name, result in self.properties}
        if results["integrity"] == INTEGRITY_FAILED:
            if any(result != COULD_NOT_DECIDE for name, result in results.items() if name != "integrity"):
                raise ValueError(
                    "when a record's integrity is not established, every other property is could_not_decide with the "
                    "reason integrity_failed"
                )
        elif results["integrity"] == RUNTIME_FILES_NOT_GIVEN:
            if any(result != RUNTIME_FILES_NOT_GIVEN for result in results.values()):
                raise ValueError(
                    "when a file the record lists is not given, every property is could_not_decide with "
                    "the reason runtime_files_not_given"
                )
        else:
            for name, result in results.items():
                if result not in PROPERTY_RESULTS[name]:
                    raise ValueError(f"{name} is one of the results a verifier gives that property")
        problem = trust_level_problem(self.trust_level, self.trust_root, self.run_statement, results)
        if problem is not None:
            raise ValueError(problem)
        return self
