"""The run statement vector cases of the records a server received and could not check, for
``run_statement_vector_cases.py``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import DEPLOYED, OTHER_DIGEST, Case, Edit, differs, no_record_accepted, refused, sets

from iltero_schemas.canonical import digest_of
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.vectors.vector_run_statement_cases import case_record


def _not_checked(stage: str, digest: str = OTHER_DIGEST, unit: str | None = "root") -> dict[str, Any]:
    return {"unit": unit, "stage": stage, "digest": digest, "reason": "check_did_not_finish"}


def _only_a_record_not_checked(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    """No stage accepted a record, and the one the server received at the post-deploy stage was not checked."""
    no_record_accepted(predicate, subjects)
    predicate["gaps"]["records_not_checked"] = [_not_checked("post_deploy")]


IMAGE_DEPLOY = "image/tracked_run_deploy_rolled_out.json"


def image_not_checked_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid ``image`` cases of records not checked: the deploy run's upload tokens name no unit."""
    deploy = {"record": IMAGE_DEPLOY}
    no_unit = _not_checked("pre_deploy", unit=None)
    valid: list[Case] = [
        (
            "statement_naming_a_record_not_checked_of_no_unit",
            deploy,
            signed(sets({"/gaps/records_not_checked": [no_unit]}), deploy),
            "development",
            differs(),
        )
    ]
    return [], valid


def _the_record_not_checked(digest: str) -> Edit:
    """No stage accepted a record, and the record compared is the one received at the post-deploy stage and not
    checked."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        no_record_accepted(predicate, subjects)
        predicate["gaps"]["records_not_checked"] = [_not_checked("post_deploy", digest)]

    return edit


def _not_checked_and_refused(digest: str, not_checked_stage: str, refused_stage: str) -> Edit:
    """No stage accepted a record, and the statement lists the record's bytes as not checked at one stage of its unit
    and as refused at another."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        no_record_accepted(predicate, subjects)
        refusal = {
            "unit": "root",
            "stage": refused_stage,
            "digest": digest,
            "reason": "record_not_accepted",
            "contract_version": CONTRACT_VERSION,
        }
        predicate["gaps"].update(
            refused_records=[refusal], records_not_checked=[_not_checked(not_checked_stage, digest)]
        )

    return edit


def not_checked_cases(signed: Callable[..., dict[str, Any]]) -> tuple[list[Case], list[Case]]:
    """The invalid and the valid cases of the rules about records not checked; ``signed`` signs an edit of the
    statement of the deployed record."""
    deployed = {"record": DEPLOYED}
    record_digest = digest_of(case_record(deployed).model_dump(mode="json", by_alias=True))
    not_listed = differs("record_not_listed", listed_as="not_listed")

    def refused_too(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        refusal = {
            "unit": "root",
            "stage": "plan",
            "digest": OTHER_DIGEST,
            "reason": "record_not_accepted",
            "contract_version": CONTRACT_VERSION,
        }
        predicate["gaps"].update(refused_records=[refusal], records_not_checked=[_not_checked("plan")])

    def not_a_statement(name: str, edit: Edit, rule: str) -> Case:
        return (
            name,
            deployed,
            signed(edit, deployed, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    def a_document_of_the_stage(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        _only_a_record_not_checked(predicate, subjects)
        predicate["gaps"]["documents_never_accepted"] = [
            {
                "unit": "root",
                "stage": "post_deploy",
                "document": "resource_identities",
                "evidence_ref": None,
                "reason": "not_received",
                "received_digest": None,
            }
        ]

    def conflicting_too(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        predicate["units"][0]["stages"][0]["conflicting_uploads"] = [OTHER_DIGEST]
        predicate["gaps"]["records_not_checked"] = [_not_checked("plan")]

    def refused_upload_too(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        upload = {"unit": "root", "stage": "plan", "digest": OTHER_DIGEST, "reason": "too_large"}
        predicate["gaps"].update(refused_uploads=[upload], records_not_checked=[_not_checked("plan")])

    def counted_as_accepted(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        _only_a_record_not_checked(predicate, subjects)
        predicate["gaps"]["stages_never_accepted"].remove({"unit": "root", "stage": "post_deploy"})

    invalid: list[Case] = [
        not_a_statement(
            "statement_naming_a_record_not_checked_that_is_also_a_refused_upload",
            refused_upload_too,
            "a record the server could not check is never also listed as refused at the same unit and stage",
        ),
        not_a_statement(
            "statement_naming_a_record_not_checked_that_is_also_a_conflicting_upload",
            conflicting_too,
            "a record the server could not check is never a record it accepted or one that conflicted",
        ),
        not_a_statement(
            "statement_naming_a_record_not_checked_of_a_stage_the_run_does_not_expect",
            sets({"/gaps/records_not_checked": [_not_checked("runtime")]}),
            "a run statement's gaps name units of the run and stages it expects only",
        ),
        not_a_statement(
            "statement_naming_a_record_not_checked_twice",
            sets({"/gaps/records_not_checked": [_not_checked("plan"), _not_checked("plan")]}),
            "records_not_checked names each entry once, sorted by unit, then stage in the order of the lifecycle, "
            "then assertion id, document and its evidence register entry, or digest",
        ),
        not_a_statement(
            "statement_naming_a_record_not_checked_for_a_reason_other_than_the_two",
            sets({"/gaps/records_not_checked": [{**_not_checked("plan"), "reason": "retries_exhausted"}]}),
            "Input should be 'check_did_not_finish' or 'run_ended_before_check'",
        ),
        (
            "statement_listing_the_record_as_not_checked",
            deployed,
            signed(_the_record_not_checked(record_digest)),
            "development",
            differs("record_not_checked_by_the_server", listed_as="not_checked"),
        ),
        (
            "statement_listing_the_record_as_not_checked_where_it_was_sent_and_refused_elsewhere",
            deployed,
            signed(_not_checked_and_refused(record_digest, "post_deploy", "plan")),
            "development",
            differs(
                "record_not_checked_by_the_server", listed_as="not_checked", notes=("record_also_listed_elsewhere",)
            ),
        ),
        (
            "statement_listing_the_record_as_refused_where_it_was_sent_and_not_checked_elsewhere",
            deployed,
            signed(_not_checked_and_refused(record_digest, "plan", "post_deploy")),
            "development",
            differs("record_refused_by_the_server", listed_as="refused", notes=("record_also_listed_elsewhere",)),
        ),
        (
            "statement_listing_the_record_neither_way_where_it_was_sent_lists_the_refusal",
            deployed,
            signed(_not_checked_and_refused(record_digest, "plan", "pre_deploy")),
            "development",
            differs("record_refused_by_the_server", listed_as="refused", notes=("record_also_listed_elsewhere",)),
        ),
        not_a_statement(
            "statement_naming_a_record_not_checked_that_is_also_refused",
            refused_too,
            "a record the server could not check is never also listed as refused at the same unit and stage",
        ),
        not_a_statement(
            "statement_naming_an_accepted_record_as_not_checked",
            sets({"/gaps/records_not_checked": [_not_checked("post_deploy", record_digest)]}),
            "a record the server could not check is never a record it accepted or one that conflicted",
        ),
        not_a_statement(
            "statement_naming_a_record_not_checked_of_no_unit",
            sets({"/gaps/records_not_checked": [_not_checked("plan", unit=None)]}),
            "every upload token of an iac_change run names a unit, so every record the server could not check "
            "names one",
        ),
        not_a_statement(
            "statement_naming_a_record_not_checked_of_a_unit_the_run_does_not_hold",
            sets({"/gaps/records_not_checked": [_not_checked("plan", unit="network")]}),
            "a run statement's gaps name units of the run and stages it expects only",
        ),
        not_a_statement(
            "statement_naming_records_not_checked_out_of_order",
            sets({"/gaps/records_not_checked": [_not_checked("post_deploy"), _not_checked("plan")]}),
            "records_not_checked names each entry once, sorted by unit, then stage in the order of the lifecycle, "
            "then assertion id, document and its evidence register entry, or digest",
        ),
        not_a_statement(
            "statement_counting_a_stage_accepted_through_a_record_not_checked",
            counted_as_accepted,
            "stages_never_accepted names exactly the expected stages of each unit that accepted no record, and for a "
            "run that holds no unit each expected stage once with no unit",
        ),
        not_a_statement(
            "statement_naming_a_document_never_accepted_of_a_stage_whose_only_record_was_not_checked",
            a_document_of_the_stage,
            "documents_never_accepted names documents of stages that accepted a record only",
        ),
        (
            "statement_of_a_stage_whose_only_record_was_not_checked",
            deployed,
            signed(_only_a_record_not_checked),
            "development",
            not_listed,
        ),
    ]
    valid: list[Case] = [
        (
            "statement_naming_a_record_not_checked_beside_the_accepted_record_of_its_stage",
            deployed,
            signed(sets({"/gaps/records_not_checked": [_not_checked("post_deploy")]})),
            "development",
            differs(),
        ),
        (
            "statement_of_a_run_ended_before_a_record_was_checked",
            deployed,
            signed(
                sets(
                    {"/gaps/records_not_checked": [{**_not_checked("post_deploy"), "reason": "run_ended_before_check"}]}
                )
            ),
            "development",
            differs(),
        ),
    ]
    return invalid, valid
