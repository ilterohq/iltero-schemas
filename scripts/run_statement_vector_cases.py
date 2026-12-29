"""The run statement vector cases, for ``sign_run_statement_vectors.py``: each envelope and what reading it gives."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Mapping
from typing import Any

from es256 import HALF
from run_statement_vector_acceptance_cases import external_image_cases
from run_statement_vector_advisory_cases import advisory_cases
from run_statement_vector_approval_cases import NOT_A_STATEMENT, approval_cases
from run_statement_vector_builders import (
    DEPLOYED,
    IMAGE,
    OTHER_DIGEST,
    UNLISTED_KEY_ID,
    Case,
    Edit,
    Signer,
    accepted_record,
    differs,
    ended_for,
    final_is,
    invalid_files,
    no_record_accepted,
    packaged_case,
    payload_of,
    refused,
    scanner_results_of_a_record_with_none,
    sets,
)
from run_statement_vector_cited_scan_cases import cited_scan_cases
from run_statement_vector_ending_cases import ending_cases
from run_statement_vector_exception_cases import exception_setting_cases
from run_statement_vector_image_cases import image_invalid_cases, image_valid_cases
from run_statement_vector_not_checked_cases import image_not_checked_cases, not_checked_cases
from run_statement_vector_policy_cases import policy_results_cases
from run_statement_vector_reissue_cases import ReissueCases
from run_statement_vector_rule_cases import image_rule_cases, rule_cases
from run_statement_vector_runtime_cases import runtime_cases
from run_statement_vector_scan_cases import scan_cases
from run_statement_vector_stage_cases import stage_difference_cases
from run_statement_vector_storage_cases import iac_storage_cases, image_storage_cases

from iltero_schemas.canonical import digest_of
from iltero_schemas.signing.signature import P256_ORDER
from iltero_schemas.statement import der_signature
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION, stand_in_record
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import RETENTION_DAYS, days_after
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID

# When the run of the case of a key retired before it ended ended.
RETIRED_END = "2026-11-27T00:00:00.000Z"


def cases(
    signer: Signer,
    operator: Signer,
    audit_package: dict[str, Any],
    run_list: dict[str, Any],
    reissues: ReissueCases,
) -> dict[str, list[dict[str, Any]]]:
    """Every case, by its folder of cases, with what reading it gives; ``operator`` signs for the sample operator's
    server, ``audit_package`` and ``run_list`` are envelopes of the other statements the same key signs, and
    ``reissues`` gives the cases of re-issued statements."""
    deployed = {"record": DEPLOYED}
    image = {"record": IMAGE}
    payload = payload_of(deployed)
    statement = signer.envelope(payload)
    record_digest = digest_of(case_record(deployed).model_dump(mode="json", by_alias=True))
    pre_deploy = "/units/0/stages/1"
    image_build = case_record(image).model_dump(mode="json", by_alias=True)["change"]["build"]
    signature = signer.signature(payload)
    high = signature[:HALF] + (P256_ORDER - int.from_bytes(signature[HALF:], "big")).to_bytes(HALF, "big")
    high_s = {
        **statement,
        "signatures": [{"keyid": SERVER_KEY_ID, "sig": base64.b64encode(der_signature(high)).decode()}],
    }

    def signed(edit: Edit, base: Mapping[str, Any] = deployed, *, checked: bool = True) -> dict[str, Any]:
        return signer.envelope(payload_of(base, edit, checked=checked))

    def as_an_image_deploy(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        """The statement of the infrastructure change as one of an image deploy, which has no plan stage."""
        sets({"/run/activity": "image_deploy", "/units/0/accepted_build": image_build})(predicate, subjects)
        predicate["settings"]["required_assertion_digests"].pop("plan")
        predicate["settings"]["expected_stages"].remove("plan")
        predicate["units"][0]["stages"] = [s for s in predicate["units"][0]["stages"] if s["stage"] != "plan"]
        for stage in predicate["units"][0]["stages"]:
            for accepted in stage["accepted_records"]:
                accepted["scanner_results_counted"] = "not_counted_for_this_activity"

    def no_post_verify_expected(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        predicate["settings"]["expected_stages"] = ["plan", "pre_deploy", "post_deploy"]
        predicate["settings"]["required_assertion_digests"].pop("post_verify")

    def no_required_assertions_of_post_verify(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
        predicate["settings"]["required_assertion_digests"].pop("post_verify")

    def unanswered_at(stage: str) -> Edit:
        result = {"unit": "root", "stage": stage, "assertion": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"}
        return sets({"/gaps/unanswered_results": [result]})

    def refused_record(stage: str, digest: str = record_digest) -> dict[str, Any]:
        refusal = {"unit": "root", "stage": stage, "digest": digest, "reason": "record_not_accepted"}
        return {**refusal, "contract_version": CONTRACT_VERSION}

    def refused_upload(stage: str, digest: str = OTHER_DIGEST) -> dict[str, Any]:
        return {"unit": "root", "stage": stage, "digest": digest, "reason": "too_large"}

    def accepted_and_refused(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        predicate["gaps"]["refused_records"] = [refused_record("post_deploy")]

    def refused_as(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        no_record_accepted(predicate, subjects)
        predicate["gaps"]["refused_records"] = [refused_record("post_deploy")]

    def conflicting(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        final_is(OTHER_DIGEST)(predicate, subjects)
        predicate["units"][0]["stages"][-1]["conflicting_uploads"] = [record_digest]

    def subject_without_record(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        no_record_accepted(predicate, subjects)
        subjects.append({"name": "root", "digest": {"sha256": OTHER_DIGEST.removeprefix("sha256:")}})

    # The payload with a lone surrogate, which has no canonical form, written as a JSON escape in its citation.
    surrogate = payload.replace(b'"citation":"The', b'"citation":"\\ud800The', 1)

    invalid_iac: list[Case] = [
        *(
            (f"{name}_given_as_the_run_statement", deployed, other, "development", refused(NOT_A_STATEMENT, rule))
            for name, other, rule in (
                ("audit_package_statement", audit_package, "String should match pattern '^[a-z0-9_][a-z0-9_-]{0,63}$'"),
                ("run_list", run_list, "Input should be 'https://iltero.com/statements/run-close/v1'"),
            )
        ),
        ("statement_signed_with_a_revoked_key", deployed, statement, "development_key_revoked", refused("key_revoked")),
        (
            "statement_signed_with_a_key_not_trusted",
            deployed,
            signer.envelope(payload, key_id="dev-key-not-listed"),
            "development",
            refused("key_not_trusted"),
        ),
        (
            "statement_signed_for_another_server",
            deployed,
            signed(sets({"/run/server": "iltero.operator.example"})),
            "development",
            refused("key_of_another_server"),
        ),
        (
            "statement_of_a_run_that_ended_after_its_key_was_retired",
            deployed,
            signed(sets({"/run/ended_at": RETIRED_END, "/retention/ends_at": days_after(RETIRED_END, RETENTION_DAYS)})),
            "development_key_retired",
            refused("key_not_valid_at_the_run_end"),
        ),
        (
            "statement_whose_signature_was_made_with_another_key",
            deployed,
            Signer(UNLISTED_KEY_ID).envelope(payload),
            "development",
            refused("signature_invalid"),
        ),
        (
            "statement_whose_signature_is_in_its_high_s_form",
            deployed,
            high_s,
            "development",
            refused("signature_invalid"),
        ),
        (
            "statement_with_two_signatures",
            deployed,
            {**statement, "signatures": statement["signatures"] * 2},
            "development",
            refused("not_exactly_one_signature"),
        ),
        (
            "statement_with_no_signature",
            deployed,
            {**statement, "signatures": []},
            "development",
            refused("not_exactly_one_signature"),
        ),
        (
            "statement_of_another_payload_type",
            deployed,
            {**statement, "payloadType": "application/json"},
            "development",
            refused("another_payload_type"),
        ),
        (
            "statement_whose_payload_is_not_canonical",
            deployed,
            signer.envelope(json.dumps(json.loads(payload), indent=2).encode("utf-8")),
            "development",
            refused("payload_not_canonical"),
        ),
        (
            "statement_whose_payload_holds_a_lone_surrogate",
            deployed,
            signer.envelope(surrogate),
            "development",
            refused(
                "payload_not_a_run_statement",
                "Input should be a valid string, unable to parse raw data as a unicode string",
            ),
        ),
        (
            "statement_listing_a_refused_record_as_a_subject",
            deployed,
            signed(accepted_and_refused, checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "an upload the server refused is never a record it accepted or one that conflicted",
            ),
        ),
        (
            "statement_missing_a_stage_never_accepted",
            deployed,
            signed(sets({"/gaps/stages_never_accepted": []}), checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "stages_never_accepted names exactly the expected stages of each unit that accepted no record, and "
                "for a run that holds no unit each expected stage once with no unit",
            ),
        ),
        (
            "statement_with_a_gap_of_a_stage_it_does_not_expect",
            deployed,
            signed(no_post_verify_expected, checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "a run statement's gaps name units of the run and stages it expects only",
            ),
        ),
        (
            "statement_naming_no_required_assertions_of_an_expected_stage",
            deployed,
            signed(no_required_assertions_of_post_verify, checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "a run's settings name the required assertions of every expected stage, and of no other",
            ),
        ),
        (
            "statement_with_an_unanswered_result_of_a_stage_never_accepted",
            deployed,
            signed(unanswered_at("post_verify"), checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "unanswered_results names results of stages that accepted a record only",
            ),
        ),
        (
            "statement_whose_subject_is_not_the_final_record",
            deployed,
            signed(sets({"/subject/0/digest/sha256": OTHER_DIGEST.removeprefix("sha256:")}), checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "a run statement's subjects are the record that counts at each unit's latest stage that accepted one, "
                "and no other",
            ),
        ),
        (
            "statement_with_a_subject_for_a_unit_that_accepted_no_record",
            deployed,
            signed(subject_without_record, checked=False),
            "development",
            refused(
                "payload_not_a_run_statement",
                "a run statement's subjects are the record that counts at each unit's latest stage that accepted one, "
                "and no other",
            ),
        ),
        (
            "statement_with_gaps_out_of_order",
            deployed,
            signed(
                sets({"/gaps/refused_uploads": [refused_upload("post_deploy"), refused_upload("plan")]}),
                checked=False,
            ),
            "development",
            refused(
                "payload_not_a_run_statement",
                "refused_uploads names each entry once, sorted by unit, then stage in the order of the lifecycle, then "
                "assertion id, document and its evidence register entry, or digest",
            ),
        ),
        (
            "statement_with_a_refused_upload_naming_no_stage",
            deployed,
            signed(
                sets({"/gaps/refused_uploads": [{"unit": "root", "digest": OTHER_DIGEST, "reason": "too_large"}]}),
                checked=False,
            ),
            "development",
            refused(
                "payload_not_a_run_statement",
                "Field required",
            ),
        ),
        (
            "statement_not_listing_the_record",
            deployed,
            signed(final_is(OTHER_DIGEST)),
            "development",
            differs("record_not_listed", listed_as="not_listed"),
        ),
        (
            "statement_listing_the_record_as_refused",
            deployed,
            signed(refused_as),
            "development",
            differs("record_refused_by_the_server", listed_as="refused"),
        ),
        (
            "statement_listing_the_record_as_a_conflicting_upload",
            deployed,
            signed(conflicting),
            "development",
            differs("record_is_a_conflicting_upload", listed_as="conflicting_upload"),
        ),
        (
            "statement_of_another_run",
            deployed,
            signed(sets({"/run/id": "1c0a4d63-7d2e-4e5f-8a1b-3b8e6c2d9f54"})),
            "development",
            differs("another_run", listed_as="not_listed"),
        ),
        (
            "statement_of_another_unit",
            deployed,
            signed(
                sets(
                    {
                        "/run/units": ["network"],
                        "/units/0/unit": "network",
                        "/subject/0/name": "network",
                        "/gaps/stages_never_accepted/0/unit": "network",
                    }
                )
            ),
            "development",
            differs("another_unit", "record_not_listed", listed_as="not_listed"),
        ),
        (
            "statement_of_another_activity",
            deployed,
            signed(as_an_image_deploy),
            "development",
            differs("another_activity", "expected_stages_differ", "stage_not_listed"),
        ),
        (
            "statement_of_another_environment",
            deployed,
            signed(sets({"/run/environment": "staging"})),
            "development",
            differs("another_environment"),
        ),
        *stage_difference_cases(signed, operator),
        (
            "statement_for_a_record_of_a_run_the_tool_opened",
            {"record": "iac/local_run.json"},
            None,
            "development",
            differs("run_not_opened_by_the_server", "allowed_pipeline_definitions_differ"),
        ),
    ]
    invalid_image = image_invalid_cases(signed, image)
    earlier = [accepted_record(deployed, counts=False)]
    without_server_reply = {"record": "iac/tracked_run_deployed_without_server_reply.json"}
    post_verify = {"record": "iac/tracked_run_post_verify.json"}

    def abandoned_with_an_unanswered_result(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        unanswered_at("post_deploy")(predicate, subjects)
        ended_for("idle", "failed")(predicate, subjects)

    def later_stage_holds_another_record(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        """A later record counts at the post-verify stage, the record's run expects, and is the unit's subject; the
        run leaves nothing unanswered."""
        later = copy.deepcopy(predicate["units"][0]["stages"][-1])
        counting = stand_in_record(
            OTHER_DIGEST,
            counts=True,
            decided_again="no_result_to_decide_again",
            scanner_results=scanner_results_of_a_record_with_none(predicate),
        )
        later.update(stage="post_verify", accepted_records=[counting])
        later["served_parts"] = {part: None for part in later["served_parts"]}
        predicate["units"][0]["stages"].append(later)
        predicate["gaps"]["stages_never_accepted"] = []
        ended_for("completed")(predicate, subjects)
        subjects[0]["digest"]["sha256"] = OTHER_DIGEST.removeprefix("sha256:")

    valid_iac: list[Case] = [
        ("statement_signed_with_a_retired_key", deployed, statement, "development_key_retired", differs()),
        (
            "statement_listing_the_record_as_an_earlier_accepted_copy",
            deployed,
            signed(final_is(OTHER_DIGEST, also=earlier)),
            "development",
            differs(listed_as="earlier_copy", replaced_by=OTHER_DIGEST, notes=("record_not_the_one_that_counts",)),
        ),
        (
            "statement_signing_parts_the_record_keeps_no_copy_of",
            without_server_reply,
            signed(sets({f"{pre_deploy}/served_parts/approvals": OTHER_DIGEST}), without_server_reply),
            "development",
            differs(not_compared=(("pre_deploy", "approvals"),)),
        ),
        (
            "statement_of_a_closed_run_naming_a_result_no_accepted_record_answered",
            post_verify,
            signed(unanswered_at("post_deploy"), post_verify),
            "development",
            differs(),
        ),
        (
            "statement_of_an_abandoned_run_naming_a_result_no_accepted_record_answered",
            post_verify,
            signed(abandoned_with_an_unanswered_result, post_verify),
            "development",
            differs(),
        ),
        (
            "statement_of_a_run_whose_later_stage_a_later_record_holds",
            deployed,
            signed(later_stage_holds_another_record),
            "development",
            differs(listed_as="counting_record", replaced_by=OTHER_DIGEST),
        ),
    ]
    valid_image = image_valid_cases(signer)
    invalid_rules, valid_rules = rule_cases(signed)
    invalid_not_checked, valid_not_checked = not_checked_cases(signed)
    invalid_image_not_checked, valid_image_not_checked = image_not_checked_cases(signed)
    invalid_reissues, valid_reissues = reissues.verification_cases()
    invalid_image_rules, valid_image_rules = image_rule_cases(signed)
    approvers, advisory = exception_setting_cases(signed), advisory_cases(signed)
    invalid_external, valid_external = external_image_cases(signed)
    invalid_scan, valid_scan = scan_cases(signed)
    invalid_runtime, valid_runtime = runtime_cases(signed)
    endings, policy, approvals = ending_cases(signed), policy_results_cases(signed), approval_cases(signed)
    invalid_cited, valid_cited = cited_scan_cases(signed)
    invalid_storage, valid_storage = iac_storage_cases(signed)
    invalid_image_storage, valid_image_storage = image_storage_cases(signed)
    valid_iac += valid_rules + valid_reissues + approvers.iac_valid + valid_runtime + endings.valid_iac + policy.valid
    valid_iac += approvals.iac_valid + valid_not_checked + valid_storage
    valid_image += (
        valid_image_rules + approvers.image_valid + valid_external + advisory.image_valid + valid_scan + valid_cited
    )
    valid_image += endings.valid_image + valid_image_not_checked + valid_image_storage

    def written(listed: list[Case]) -> list[dict[str, Any]]:
        return [
            {
                "name": name,
                **base,
                "envelope": built or signer.envelope(payload_of(base)),
                "trust_set": trust,
                **expected,
            }
            for name, base, built, trust, expected in listed
        ]

    packaged = {"name": "packaged_record_against_its_statement", **packaged_case(signer), **differs()}
    iac_invalid_groups = {
        "cases": invalid_iac + invalid_rules + invalid_reissues,
        "approval_and_exception_cases": approvers.iac_invalid + advisory.iac_invalid + approvals.iac_invalid,
        "ending_and_policy_cases": endings.invalid_iac + policy.invalid,
        "runtime_check_cases": invalid_runtime,
        "not_checked_cases": invalid_not_checked,
        "storage_and_scanner_results_cases": invalid_storage,
    }
    image_invalid_groups = {
        "cases": invalid_image + invalid_image_rules + invalid_image_not_checked,
        "approval_and_exception_cases": approvers.image_invalid + advisory.image_invalid + approvals.image_invalid,
        "external_acceptance_and_scan_cases": invalid_external + invalid_scan + invalid_cited,
        "storage_and_scanner_results_cases": invalid_image_storage,
    }
    return {
        **invalid_files("iac", {name: written(listed) for name, listed in iac_invalid_groups.items()}),
        **invalid_files("image", {name: written(listed) for name, listed in image_invalid_groups.items()}),
        "run_statements_valid/iac/cases": [*written(valid_iac), packaged],
        "run_statements_valid/image/cases": written(valid_image),
    }
