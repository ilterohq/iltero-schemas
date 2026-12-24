"""The run statement vector cases of an image deploy that read its record as it is, for
``run_statement_vector_cases.py``: a statement signed with a retired key, the deploy that accepted no build, and the
statements that name another accepted build or environment."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, get_args

from run_statement_vector_builders import IMAGE, OTHER_DIGEST, Case, Signer, differs, payload_of, sets
from run_statement_vector_refusal_cases import IMAGE_BUILD

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.report_unit_records import MAX_UNIT_RECORDS
from iltero_schemas.models.common.run_statement_gaps import MAX_UPLOADS_PER_STAGE
from iltero_schemas.models.common.unknown_markers import UnknownReason
from iltero_schemas.vectors.kept_files import kept_files_by_digest, kept_files_of_case
from iltero_schemas.vectors.record_cases import case_document, valid_case
from iltero_schemas.vectors.unit_record_cases import earlier_record_variant, written_record
from iltero_schemas.vectors.vector_accepted_records import stand_in_record
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import vector_run_statement_predicate
from iltero_schemas.verifier.unit_records import record_digest_of

# The earlier record, written after the pre-deploy stage, that the statement of the unit records vectors lists as the
# one that counts at that stage and the deploy record disagrees with: it names another project directory.
EARLIER_RECORD_THAT_DIFFERS = {
    "vector": IMAGE,
    "last_stage": "pre_deploy",
    "set": {"/subject/project_directory": "another/directory"},
}


def _counts_the_earlier_record_that_differs(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
    """The statement lists ``EARLIER_RECORD_THAT_DIFFERS`` as the record that counts at the pre-deploy stage, and the
    record that counted there before as one a later attempt replaced; the deploy record counts at its later stages."""
    stage = predicate["units"][0]["stages"][0]
    for accepted in stage["accepted_records"]:
        accepted["counts"] = False
    counting = stand_in_record(
        record_digest_of(written_record(EARLIER_RECORD_THAT_DIFFERS)),
        counts=True,
        decided_again="no_result_to_decide_again",
        scanner_results="not_counted_for_this_activity",
    )
    stage["accepted_records"].append(counting)


def _lists_the_earlier_records_the_deploy_record_follows(
    predicate: dict[str, Any], _subjects: list[dict[str, Any]]
) -> None:
    """The statement lists, for each stage before the last, the record of the deploy cut after that stage
    (``written_record`` with no change), which the unit records vectors give as the other records of the unit, in place
    of the stand-in the other statements of the deploy list."""
    for stage in predicate["units"][0]["stages"][:-1]:
        (accepted,) = stage["accepted_records"]
        accepted["digest"] = record_digest_of(
            written_record({"vector": IMAGE, "last_stage": stage["stage"], "set": {}})
        )


def _lists_more_accepted_records_than_a_verifier_reads(
    predicate: dict[str, Any], subjects: list[dict[str, Any]]
) -> None:
    """As the statement that lists the earlier records the deploy record follows, and also ``MAX_UNIT_RECORDS`` + 1
    other records a later attempt replaced (``earlier_record_variant`` 1 to ``MAX_UNIT_RECORDS`` + 1), which with the
    other earlier records are more than a verifier reads. A stage accepts at most ``MAX_UPLOADS_PER_STAGE`` records,
    so they are listed at its first two stages."""
    _lists_the_earlier_records_the_deploy_record_follows(predicate, subjects)
    stages = predicate["units"][0]["stages"]
    for number in range(1, MAX_UNIT_RECORDS + 2):
        stages[0 if number <= MAX_UPLOADS_PER_STAGE // 2 else 1]["accepted_records"].append(
            stand_in_record(
                record_digest_of(written_record(earlier_record_variant(number))),
                counts=False,
                decided_again="no_result_to_decide_again",
                scanner_results="not_counted_for_this_activity",
            )
        )


def image_valid_cases(signer: Signer) -> list[Case]:
    """The cases; ``signer`` signs each statement."""
    image = {"record": IMAGE}
    # The deploy record of a run the server opened that accepted no build, as its ``records_valid`` case gives it with
    # the files it kept, and its statement, which names no accepted build either.
    no_build_case = valid_case("image", "image_deploy_of_a_run_the_server_opened_with_no_accepted_build")
    no_build = {"record": IMAGE, "record_set": no_build_case["set"]}
    no_build_files = kept_files_of_case(no_build_case)
    no_build_kept = {
        ref["digest"]: no_build_files[ref["path"]]
        for ref in case_document(no_build_case)["evidence_refs"]
        if ref["path"] in no_build_files
    }
    return [
        (
            "statement_signed_with_a_retired_key",
            image,
            signer.envelope(payload_of(image)),
            "development_key_retired",
            differs(),
        ),
        (
            "statement_counting_an_earlier_record_the_deploy_record_disagrees_with",
            image,
            signer.envelope(payload_of(image, _counts_the_earlier_record_that_differs)),
            "development",
            differs(),
        ),
        (
            "statement_listing_the_earlier_records_the_deploy_record_follows",
            image,
            signer.envelope(payload_of(image, _lists_the_earlier_records_the_deploy_record_follows)),
            "development",
            differs(),
        ),
        (
            "statement_listing_more_accepted_records_than_a_verifier_reads",
            image,
            signer.envelope(payload_of(image, _lists_more_accepted_records_than_a_verifier_reads)),
            "development",
            differs(),
        ),
        (
            "statement_naming_no_accepted_build_for_a_deploy_naming_none",
            no_build,
            signer.envelope(payload_of(no_build, kept=no_build_kept)),
            "development",
            differs(not_compared=(("pre_deploy", "evaluations"), ("pre_deploy", "ci_job_of_the_evaluation_inputs"))),
        ),
        (
            "statement_signing_the_earlier_evaluations_for_an_input_that_cannot_be_read",
            {**image, "kept_input_set": {"stage": "pre_deploy", "unreadable": True}},
            signer.envelope(payload_of(image)),
            "development",
            differs(not_compared=(("pre_deploy", "evaluations"), ("pre_deploy", "ci_job_of_the_evaluation_inputs"))),
        ),
    ]


def not_supplied() -> dict[str, Any]:
    """The marker an evaluation input holds for a part the server could not supply."""
    reason = get_args(UnknownReason)[0]
    return {"__unknown": True, "reason": reason}


SIGNED_EVALUATIONS = "/units/0/stages/0/served_parts/evaluations"


def served_evaluations_digest(image: dict[str, Any]) -> str:
    """The digest of the earlier evaluations the statement of the record ``image`` signs for its first stage."""
    car = case_record(image)
    predicate = vector_run_statement_predicate(
        car, digest_of(car.model_dump(mode="json", by_alias=True)), kept_files_by_digest(image["record"])
    )
    return str(predicate["units"][0]["stages"][0]["served_parts"]["evaluations"])


def image_invalid_cases(signed: Callable[..., dict[str, Any]], image: dict[str, Any]) -> list[Case]:
    """The cases of the deploy record ``image`` read with a statement that differs from it; ``signed`` signs an edit of
    the record's statement."""
    build = {"record": IMAGE_BUILD}
    return [
        (
            "statement_naming_no_accepted_build_for_a_deploy_naming_one",
            image,
            signed(sets({"/units/0/accepted_build": None}), image),
            "development",
            differs("another_build"),
        ),
        (
            "statement_naming_another_build",
            image,
            signed(sets({"/units/0/accepted_build/record_digest": OTHER_DIGEST}), image),
            "development",
            differs("another_build"),
        ),
        (
            "statement_whose_earlier_evaluations_digest_differs",
            image,
            signed(sets({"/units/0/stages/0/served_parts/evaluations": OTHER_DIGEST}), image),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_signing_no_earlier_evaluations_the_inputs_carry",
            image,
            signed(sets({"/units/0/stages/0/served_parts/evaluations": None}), image),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_signing_the_earlier_evaluations_for_an_input_that_says_the_server_could_not_supply_them",
            marked := {**image, "kept_input_set": {"stage": "pre_deploy", "set": {"/evaluations": not_supplied()}}},
            signed(sets({SIGNED_EVALUATIONS: served_evaluations_digest(image)}), marked),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_whose_attestation_outcome_digest_differs",
            build,
            signed(sets({"/units/0/stages/0/served_parts/attestation_outcome": OTHER_DIGEST}), build),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_signing_no_attestation_outcome_the_inputs_carry",
            build,
            signed(sets({"/units/0/stages/0/served_parts/attestation_outcome": None}), build),
            "development",
            differs("served_part_differs"),
        ),
        (
            "statement_of_another_environment",
            image,
            signed(sets({"/run/environment": "staging"}), image),
            "development",
            differs("another_environment"),
        ),
    ]
