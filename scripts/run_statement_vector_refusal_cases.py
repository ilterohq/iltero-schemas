"""The run statement vector cases of the rules about what a run refused, the upload that exceeded its upload budget and
a run that holds no unit, for ``run_statement_vector_rule_cases.py``. The image cases are of an image build, whose
upload tokens name no unit."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import (
    DEPLOYED,
    OTHER_DIGEST,
    Case,
    Edit,
    differs,
    ended_for,
    final_is,
    refused,
    sets,
)

from iltero_schemas.models.common.run_end import RunEndingReason
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION

IMAGE_BUILD = "image/tracked_run_build.json"
# A time before the image build's run opened.
BEFORE_THE_RUN = "2026-01-01T00:00:00Z"
# The digest of an upload no case names otherwise.
THIRD_DIGEST = "sha256:" + "0" * 63 + "2"
# How a server words why a run ended: closed by its pipeline, or abandoned when no token was requested before its idle
# limit, the server having read nothing of the CI run, since a run that names no stage names no CI run.
ENDING_REASONS: dict[str, RunEndingReason] = {"closed": "completed", "abandoned": "idle"}
REFUSED_UPLOAD_WITH_NO_UNIT = {"unit": None, "stage": "plan", "digest": OTHER_DIGEST, "reason": "too_large"}


def _refused_record(unit: str | None, digest: str = OTHER_DIGEST) -> dict[str, Any]:
    return {
        "unit": unit,
        "stage": "plan",
        "digest": digest,
        "reason": "record_not_accepted",
        "contract_version": CONTRACT_VERSION,
    }


def holds_no_unit(ending: str, *, refused_records: int = 0, refused_uploads: int = 0) -> Edit:
    """The run holds no unit and ends as ``ending``, so it accepted no record and names each expected stage never
    accepted with no unit. With ``refused_records``, it lists the record as refused with no unit; with
    ``refused_uploads``, an upload whose token named no unit."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        record_digest = "sha256:" + subjects.pop()["digest"]["sha256"]
        predicate["run"].update(units=[], run_started_by=None)
        if ending == "abandoned":
            ended_for(ENDING_REASONS[ending], "not_read", "ci_system_not_asked")(predicate, subjects)
        else:
            ended_for(ENDING_REASONS[ending])(predicate, subjects)
        predicate["units"] = []
        gaps = predicate["gaps"]
        gaps["stages_never_accepted"] = [
            {"unit": None, "stage": stage} for stage in predicate["settings"]["expected_stages"]
        ]
        gaps["refused_records"] = [_refused_record(None, record_digest)][:refused_records]
        gaps["refused_uploads"] = [REFUSED_UPLOAD_WITH_NO_UNIT][:refused_uploads]

    return edit


def _leaving_out_a_stage_never_accepted(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    holds_no_unit("closed")(predicate, subjects)
    predicate["gaps"]["stages_never_accepted"].pop()


def _budget_exceeded(
    stage: str = "plan", received_at: str | None = None, received_digest: str | None = OTHER_DIGEST
) -> Edit:
    """The upload that exceeded the run's upload budget came at ``stage`` with a token that named no unit, received at
    ``received_at`` (when the run ended, by default), its bytes of the digest ``received_digest`` (the record's own for
    None)."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        received = received_at or predicate["run"]["ended_at"]
        digest = received_digest or "sha256:" + subjects[0]["digest"]["sha256"]
        predicate["gaps"]["upload_budget_exceeded"] = {
            "stage": stage,
            "unit": None,
            "received_at": received,
            "received_digest": digest,
        }

    return edit


def _not_listed_after_the_budget(received_digest: str | None) -> Edit:
    """Another record counts at the plan stage, and the upload of ``received_digest`` (the record's own for None)
    exceeded the run's upload budget."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        _budget_exceeded(received_digest=received_digest)(predicate, subjects)
        final_is(OTHER_DIGEST)(predicate, subjects)

    return edit


def _not_a_statement(signed: Callable[..., dict[str, Any]], base: dict[str, Any]) -> Callable[[str, Edit, str], Case]:
    def case(name: str, edit: Edit, rule: str) -> Case:
        envelope = signed(edit, base, checked=False)
        return name, base, envelope, "development", refused("payload_not_a_run_statement", rule)

    return case


def iac_refusal_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid ``iac`` cases of these rules; ``signed`` signs an edit of a record's statement."""
    deployed = {"record": DEPLOYED}
    not_a_statement = _not_a_statement(signed, deployed)
    not_listed = differs("another_unit", "record_not_listed", listed_as="not_listed")
    invalid: list[Case] = [
        not_a_statement(
            "statement_naming_a_refused_record_of_no_unit",
            sets({"/gaps/refused_records": [_refused_record(None)]}),
            "every upload token of an iac_change run names a unit, so every record the server refused names one",
        ),
        not_a_statement(
            "statement_of_a_run_holding_no_unit_leaving_out_a_stage_never_accepted",
            _leaving_out_a_stage_never_accepted,
            "stages_never_accepted names exactly the expected stages of each unit that accepted no record, and for a "
            "run that holds no unit each expected stage once with no unit",
        ),
        # Statements the model accepts, read with a record they do not list.
        (
            "statement_of_a_closed_run_naming_no_unit",
            deployed,
            signed(holds_no_unit("closed", refused_uploads=1)),
            "development",
            not_listed,
        ),
        (
            "statement_of_a_run_abandoned_before_any_unit_was_named",
            deployed,
            signed(holds_no_unit("abandoned", refused_uploads=1)),
            "development",
            not_listed,
        ),
        (
            "statement_of_a_closed_run_that_received_no_upload",
            deployed,
            signed(holds_no_unit("closed")),
            "development",
            not_listed,
        ),
    ]
    return invalid, []


def image_refusal_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid ``image`` cases of these rules; ``signed`` signs an edit of a record's statement."""
    build = {"record": IMAGE_BUILD}
    not_a_statement = _not_a_statement(signed, build)
    gaps_rule = "a run statement's gaps name units of the run and stages it expects only"
    budget_upload = {**REFUSED_UPLOAD_WITH_NO_UNIT, "reason": "upload_budget_exceeded"}
    invalid: list[Case] = [
        not_a_statement(
            "statement_naming_a_refused_record_of_a_unit_the_run_does_not_hold",
            sets({"/gaps/refused_records": [_refused_record("network")]}),
            gaps_rule,
        ),
        not_a_statement(
            "statement_refusing_an_upload_for_the_upload_budget",
            sets({"/gaps/refused_uploads": [budget_upload]}),
            "no refused record or refused upload names the reason upload_budget_exceeded: the run statement names the "
            "upload that exceeded the run's upload budget in upload_budget_exceeded",
        ),
        not_a_statement(
            "statement_naming_an_upload_that_exceeded_the_budget_before_the_run_opened",
            _budget_exceeded(received_at=BEFORE_THE_RUN),
            "the server received the upload that exceeded the run's upload budget no earlier than the run opened and "
            "no later than it ended",
        ),
        not_a_statement(
            "statement_naming_an_upload_that_exceeded_the_budget_at_a_stage_the_run_does_not_expect",
            _budget_exceeded("post_deploy"),
            gaps_rule,
        ),
        # Statements the model accepts that do not hold for the record they are read with.
        (
            "statement_listing_the_record_as_refused_with_no_unit",
            build,
            signed(holds_no_unit("closed", refused_records=1), build),
            "development",
            differs("record_refused_by_the_server", listed_as="refused"),
        ),
        (
            "statement_not_listing_the_record_after_the_upload_budget_was_exceeded",
            build,
            signed(_not_listed_after_the_budget(THIRD_DIGEST), build),
            "development",
            differs(
                "record_not_listed",
                listed_as="not_listed",
                notes=("record_may_have_been_refused_for_the_upload_budget",),
            ),
        ),
        (
            "statement_naming_the_record_as_the_upload_that_exceeded_the_budget",
            build,
            signed(_not_listed_after_the_budget(None), build),
            "development",
            differs("record_not_listed", listed_as="not_listed", notes=("record_exceeded_the_upload_budget",)),
        ),
    ]
    valid: list[Case] = [
        (
            "statement_naming_the_upload_that_exceeded_the_run_upload_budget",
            build,
            signed(_budget_exceeded(), build),
            "development",
            differs(),
        ),
        (
            "statement_listing_a_refused_record_of_no_unit_beside_the_accepted_record",
            build,
            signed(sets({"/gaps/refused_records": [_refused_record(None)]}), build),
            "development",
            differs(),
        ),
    ]
    return invalid, valid
