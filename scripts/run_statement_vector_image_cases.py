"""The run statement vector cases of an image deploy that read its record as it is, for
``run_statement_vector_cases.py``: a statement signed with a retired key, the deploy that accepted no build, and the
statements that name another accepted build or environment."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, get_args

from run_statement_vector_builders import IMAGE, OTHER_DIGEST, Case, Signer, differs, payload_of, sets
from run_statement_vector_refusal_cases import IMAGE_BUILD

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.unknown_markers import UnknownReason
from iltero_schemas.vectors.kept_files import kept_files_by_digest, kept_files_of_case
from iltero_schemas.vectors.record_cases import case_document, valid_case
from iltero_schemas.vectors.unit_record_cases import written_record
from iltero_schemas.vectors.vector_accepted_records import stand_in_record
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import vector_run_statement_predicate
from iltero_schemas.verifier.unit_records import record_digest_of

# The earlier record, written after the pre-deploy stage, that the statement of the unit records vectors lists and the
# deploy record disagrees with: it names another project directory.
EARLIER_RECORD_THAT_DIFFERS = {
    "vector": IMAGE,
    "last_stage": "pre_deploy",
    "set": {"/subject/project_directory": "another/directory"},
}


def _lists_the_earlier_record_that_differs(predicate: dict[str, Any], _subjects: list[dict[str, Any]]) -> None:
    """The statement lists ``EARLIER_RECORD_THAT_DIFFERS`` as a record it accepted at the pre-deploy stage."""
    listed = stand_in_record(
        record_digest_of(written_record(EARLIER_RECORD_THAT_DIFFERS)),
        counts=False,
        decided_again="no_result_to_decide_again",
    )
    predicate["units"][0]["stages"][0]["accepted_records"].append(listed)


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
            "statement_listing_an_earlier_record_the_deploy_record_disagrees_with",
            image,
            signer.envelope(payload_of(image, _lists_the_earlier_record_that_differs)),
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
