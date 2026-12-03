"""The run statement vector cases of the setting that says what to do with an exception approved by the run's starter
(``RunSettings.exceptions_approved_by_the_run_starter``), for ``run_statement_vector_cases.py``: the statements the
model refuses, and what comparing a record whose kept copy of the served exceptions holds each approver gives."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any, NamedTuple

from run_statement_vector_builders import DEPLOYED, IMAGE, Case, differs, refused, sets
from run_statement_vector_refusal_cases import IMAGE_BUILD

from iltero_schemas.vectors.paths import VECTORS

SETTING = "/settings/exceptions_approved_by_the_run_starter"
# A record whose plan stage relies on served exceptions, each approved by someone other than the run's starter.
EXCEPTED = "iac/tracked_run_every_failure_excepted.json"
# The copy's five exceptions are all approved by one Iltero user, who is found to be the run's starter in every one or
# in none (``ServedExceptionsSpec``).
APPROVERS = [f"/spec/exceptions/{each}/approver_and_run_starter" for each in range(5)]
DIFFERENCE = "exception_the_settings_refuse_served"
# The image deploy's pre-deploy stage kept a copy that holds no exception: the cases give it one of the vectors' served
# vulnerability exceptions.
DEPLOY_EXCEPTION = json.loads((VECTORS / "served_exceptions" / "pre_deploy.json").read_text(encoding="utf-8"))["spec"][
    "exceptions"
][0]


class ExceptionSettingCases(NamedTuple):
    """The invalid and the valid cases of each change type."""

    iac_invalid: list[Case]
    iac_valid: list[Case]
    image_invalid: list[Case]
    image_valid: list[Case]


def exception_setting_cases(signed: Callable[..., dict[str, Any]]) -> ExceptionSettingCases:
    """The cases of the setting; ``signed`` signs an edit of a record's statement."""

    def not_a_statement(name: str, base: dict[str, Any], value: str | None, rule: str) -> Case:
        envelope = signed(sets({SETTING: value}), base, checked=False)
        return name, base, envelope, "development", refused("payload_not_a_run_statement", rule)

    def served(approver: str) -> dict[str, Any]:
        return {"record": EXCEPTED, "served_exceptions_set": dict.fromkeys(APPROVERS, approver)}

    def deployed(approver: str) -> dict[str, Any]:
        exception = {**DEPLOY_EXCEPTION, "approver_and_run_starter": approver}
        return {"record": IMAGE, "served_exceptions_set": {"/spec/exceptions": [exception]}}

    def read(name: str, base: dict[str, Any], setting: str, *reasons: str) -> Case:
        return name, base, signed(sets({SETTING: setting}), base), "development", differs(*reasons)

    missing = (
        "the settings of a run statement of an iac_change run say whether exceptions approved by the run's starter "
        "are recorded or refused: the run applies served exceptions"
    )
    return ExceptionSettingCases(
        iac_invalid=[
            not_a_statement(
                "statement_of_an_iac_change_not_saying_what_to_do_with_run_starter_approvals",
                {"record": DEPLOYED},
                None,
                missing,
            ),
            read(
                "statement_refusing_run_starter_approvals_beside_a_copy_holding_one",
                served("same_user"),
                "refused",
                DIFFERENCE,
            ),
            read(
                "statement_refusing_run_starter_approvals_beside_an_approver_not_linked",
                served("could_not_tell"),
                "refused",
                DIFFERENCE,
            ),
        ],
        iac_valid=[
            read(
                "statement_refusing_run_starter_approvals_beside_other_approvers",
                {"record": EXCEPTED},
                "refused",
            ),
            read(
                "statement_recording_an_approval_by_the_run_starter",
                served("same_user"),
                "recorded",
            ),
            read(
                "statement_recording_an_approver_not_linked_to_the_run_starter",
                served("could_not_tell"),
                "recorded",
            ),
        ],
        image_invalid=[
            read(
                "statement_of_an_image_deploy_refusing_an_approval_by_the_run_starter",
                deployed("same_user"),
                "refused",
                DIFFERENCE,
            ),
            not_a_statement(
                "statement_of_an_image_build_naming_what_to_do_with_run_starter_approvals",
                {"record": IMAGE_BUILD},
                "recorded",
                "the settings of a run statement of an image_build run say nothing of exceptions approved by the "
                "run's starter: the run applies no served exception",
            ),
            not_a_statement(
                "statement_of_an_image_deploy_not_saying_what_to_do_with_run_starter_approvals",
                {"record": IMAGE},
                None,
                "the settings of a run statement of an image_deploy run say whether exceptions approved by the run's "
                "starter are recorded or refused: the run applies served exceptions",
            ),
        ],
        image_valid=[
            read(
                "statement_of_an_image_deploy_recording_an_approval_by_the_run_starter",
                deployed("same_user"),
                "recorded",
            )
        ],
    )
