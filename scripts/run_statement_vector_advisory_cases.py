"""The run statement vector cases of the setting that lists the checks which stop the pipeline in advisory mode
(``RunSettings.checks_enforced_in_advisory_mode``), for ``run_statement_vector_cases.py``: the statements the model
refuses, what comparing a record whose stages name another list gives, and the image deploy an administrator holds to
the two acceptance checks."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, NamedTuple

from run_statement_vector_builders import DEPLOYED, IMAGE, Case, differs, refused, sets

from iltero_schemas.change_types import ACTIVITIES
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY

SETTING = "/settings/checks_enforced_in_advisory_mode"
DIFFERENCE = "checks_enforced_in_advisory_mode_differ"
# A check of the plan stage no administrator needs to enforce in advisory mode, as a stand-in for the one they chose.
CHOSEN = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
BUILD_ACCEPTED = "ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT"
EXTERNAL_IMAGE_ACCEPTED = "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT"
ACCEPTANCE_CHECKS = sorted([BUILD_ACCEPTED, EXTERNAL_IMAGE_ACCEPTED])
UNSORTED = "a run's settings name each check enforced in advisory mode once, sorted by id"


class AdvisoryCases(NamedTuple):
    """The invalid and the valid cases of each change type."""

    iac_invalid: list[Case]
    image_invalid: list[Case]
    image_valid: list[Case]


def advisory_cases(signed: Callable[..., dict[str, Any]]) -> AdvisoryCases:
    """The cases of the setting; ``signed`` signs an edit of a record's statement."""
    fixed = sorted(ACTIVITIES[IAC_CHANGE_ACTIVITY].enforced_in_advisory_mode)

    def not_a_statement(name: str, base: dict[str, Any], value: list[str], rule: str, *more: Any) -> Case:
        edit = sets({SETTING: value, **(more[0] if more else {})})
        return (
            name,
            base,
            signed(edit, base, checked=False),
            "development",
            refused("payload_not_a_run_statement", rule),
        )

    def read(name: str, base: dict[str, Any], value: list[str], *reasons: str) -> Case:
        return name, base, signed(sets({SETTING: value}), base), "development", differs(*reasons)

    missing = (
        "the settings of a run statement of an iac_change run list every check the activity always enforces in "
        f"advisory mode, and {fixed[0]} is missing"
    )
    # The image deploy's record names the two acceptance checks at its pre-deploy stage, as a run holds them.
    enforcing_acceptance = {
        "record": IMAGE,
        "record_set": {"/stages/pre_deploy/checks_enforced_in_advisory_mode": ACCEPTANCE_CHECKS},
    }
    return AdvisoryCases(
        iac_invalid=[
            not_a_statement(
                "statement_leaving_out_the_checks_an_iac_change_always_enforces", {"record": DEPLOYED}, [], missing
            ),
            not_a_statement(
                "statement_listing_the_checks_enforced_in_advisory_mode_unsorted",
                {"record": DEPLOYED},
                fixed[::-1],
                UNSORTED,
            ),
            not_a_statement(
                "statement_listing_a_check_enforced_in_advisory_mode_twice",
                {"record": DEPLOYED},
                [fixed[0], *fixed],
                UNSORTED,
            ),
            not_a_statement(
                "statement_listing_a_check_enforced_in_advisory_mode_that_it_excludes",
                {"record": DEPLOYED},
                sorted([*fixed, CHOSEN]),
                f"the settings of a run statement list only checks the run requires, and {CHOSEN} is excluded",
                {
                    "/settings/excluded_assertions": [
                        {"id": CHOSEN, "reason": "excluded_by_policy", "reason_text_digest": None, "ends_at": None}
                    ]
                },
            ),
            read(
                "statement_listing_a_check_enforced_in_advisory_mode_the_record_does_not_name",
                {"record": DEPLOYED},
                sorted([*fixed, CHOSEN]),
                DIFFERENCE,
                DIFFERENCE,
            ),
        ],
        image_invalid=[
            not_a_statement(
                "statement_of_an_image_deploy_listing_the_checks_enforced_in_advisory_mode_unsorted",
                {"record": IMAGE},
                ACCEPTANCE_CHECKS[::-1],
                UNSORTED,
            ),
            read(
                "statement_of_an_image_deploy_listing_checks_enforced_in_advisory_mode_the_record_does_not_name",
                {"record": IMAGE},
                ACCEPTANCE_CHECKS,
                DIFFERENCE,
            ),
        ],
        image_valid=[
            (
                "statement_of_an_image_deploy_enforcing_the_acceptance_checks_in_advisory_mode",
                enforcing_acceptance,
                signed(sets({SETTING: ACCEPTANCE_CHECKS}), enforcing_acceptance),
                "development",
                differs(),
            )
        ],
    )
