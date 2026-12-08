"""The run statement vector cases of an image deploy that read its record as it is, for
``run_statement_vector_cases.py``: a statement signed with a retired key, the deploy that accepted no build, and the
statements that name another accepted build or environment."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from run_statement_vector_builders import IMAGE, OTHER_DIGEST, Case, Signer, differs, payload_of, sets

from iltero_schemas.vectors.kept_files import kept_files_of_case
from iltero_schemas.vectors.record_cases import case_document, valid_case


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
            "statement_naming_no_accepted_build_for_a_deploy_naming_none",
            no_build,
            signer.envelope(payload_of(no_build, kept=no_build_kept)),
            "development",
            differs(not_compared=(("pre_deploy", "ci_job_of_the_evaluation_inputs"),)),
        ),
    ]


def image_invalid_cases(signed: Callable[..., dict[str, Any]], image: dict[str, Any]) -> list[Case]:
    """The cases of the deploy record ``image`` read with a statement that differs from it; ``signed`` signs an edit of
    the record's statement."""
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
            "statement_of_another_environment",
            image,
            signed(sets({"/run/environment": "staging"}), image),
            "development",
            differs("another_environment"),
        ),
    ]
