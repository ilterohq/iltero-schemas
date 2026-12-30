"""The cases of ``vectors/values_only_a_server_supplies/cases.json``: for one assertion and one subject, whether the
check stayed unknown because it needs a value only a server supplies
(``models.common.checks_only_a_server_decides.value_only_a_server_supplies``)."""

from __future__ import annotations

from typing import Any

from iltero_schemas.assertions.paths import BUILT_FROM_RUN_COMMIT_ID
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.checks_only_a_server_decides import value_only_a_server_supplies
from iltero_schemas.models.common.evidence_status import value_only_a_server_supplies_detail
from iltero_schemas.models.common.fields import Status
from iltero_schemas.models.common.verdicts import Evaluated

DESCRIPTION = (
    "Each entry of checks is one check, of one assertion about one subject, at one stage. evaluations holds every "
    "evaluation the stage has of the check. opened_by says who opened the run: local, the tool, or server. "
    "assertion_id and assertion_source name the assertion and where it came from, policy_observations holds the "
    "evaluation.observations of each evaluation the policy evaluator, opa, made of the check, and "
    "scanner_requirements holds the groups of scanners the run requires. A check counts only when each of its "
    "policy_observations holds, in predicates, at least one entry whose clause is assert, and every such entry has "
    "the status true, or the status unknown while its path or the ref it expects is a value only a server supplies. "
    "value_only_a_server_supplies says whether the check stayed unknown because it needs a value only a server "
    "supplies: a plan stage counts such a check in a gap, and it does not make the stage undecided when at least one "
    "other check passed. details holds the sentence the evidence status gives for a number of such checks."
)
Evaluation = tuple[str, Status, str | None]
NOT_SUPPLIED: Evaluation = ("opa", "unknown", "not_supplied_by_the_server")
STARTER = "contract_starter"
INSTANCE_CLASS_ID = "ILT.IAC.RESOURCE.AWS.RDS.PRODUCTION_INSTANCE_CLASS"
# The assertion each case is about: the commit check, but for a case named here.
_OTHER_ASSERTIONS = {
    "a_shipped_assertion_that_needs_no_value_from_a_server": (
        "ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH_AT_BUILD"
    ),
    "a_database_of_a_class_allowed_in_production": INSTANCE_CLASS_ID,
    "a_database_of_a_class_not_allowed_in_production": INSTANCE_CLASS_ID,
    "a_database_whose_class_is_not_known": INSTANCE_CLASS_ID,
}


def _compared(status: object, path: str = "verified_source.commit", expected: object = None) -> dict[str, Any]:
    """One comparison of a check's condition, as the policy evaluator records it."""
    return {"clause": "assert", "path": path, "expected": expected, "status": status}


def _observed(*comparisons: object) -> list[object]:
    """The observations of one evaluation of a check."""
    return [{"predicates": list(comparisons)}]


_INSTANCE_CLASS = "resource.after.instance_class"
_UNDECIDED_WHEN = {
    "clause": "when",
    "path": "organization_scope.environment.production",
    "expected": True,
    "status": "unknown",
}
_WAITING = _compared("unknown", expected={"ref": "artifact.build_commit"})
# What the policy evaluator recorded in each case: one comparison that waits for a server, but for a case named here.
_OTHER_OBSERVATIONS: dict[str, list[object]] = {
    "a_database_of_a_class_allowed_in_production": _observed(_UNDECIDED_WHEN, _compared("true", _INSTANCE_CLASS)),
    "a_database_of_a_class_not_allowed_in_production": _observed(_UNDECIDED_WHEN, _compared("false", _INSTANCE_CLASS)),
    "a_database_whose_class_is_not_known": _observed(_UNDECIDED_WHEN, _compared("unknown", _INSTANCE_CLASS)),
    "a_build_that_names_no_commit": _observed({**_WAITING, "actual": None, "resolved": None}),
    "the_servers_value_is_what_the_comparison_expects": _observed(
        _compared("unknown", "artifact.build_commit", {"ref": "verified_source.commit"})
    ),
    "one_of_two_conditions_is_known_to_be_false": _observed(_WAITING, _compared("false")),
    "one_of_two_conditions_needs_no_server": _observed(_WAITING, _compared("unknown", "artifact.digest")),
    "no_observations": [None],
    "observations_without_comparisons": [{}],
    "comparisons_that_are_not_a_list": [{"predicates": _WAITING}],
    "no_comparison_of_the_condition": _observed(_UNDECIDED_WHEN),
    "a_comparison_that_is_not_an_object": _observed(_WAITING, "false"),
    "a_comparison_that_names_no_clause": _observed(_WAITING, {}),
    "a_comparison_without_a_status": _observed({"clause": "assert", "path": "verified_source.commit"}),
    "a_comparison_without_a_path": _observed({"clause": "assert", "status": "unknown"}),
    "a_comparison_whose_status_is_not_text": _observed(_compared(False)),
    "the_policy_evaluator_made_no_evaluation": [],
    "no_evaluation_of_the_check": [],
}

# Each case's name, evaluations, who opened the run, stage, assertion source and required groups of scanners.
_CASES: tuple[tuple[str, list[Evaluation], str, Stage, str, list[list[str]]], ...] = (
    ("a_shipped_assertion_in_a_local_run_at_plan", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    (
        "a_shipped_assertion_that_needs_no_value_from_a_server",
        [NOT_SUPPLIED],
        "local",
        Stage.PLAN,
        STARTER,
        [],
    ),
    ("a_database_of_a_class_allowed_in_production", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_database_of_a_class_not_allowed_in_production", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_database_whose_class_is_not_known", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_build_that_names_no_commit", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("the_servers_value_is_what_the_comparison_expects", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("one_of_two_conditions_is_known_to_be_false", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("one_of_two_conditions_needs_no_server", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_comparison_without_a_path", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("the_policy_evaluator_made_no_evaluation", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("no_observations", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("observations_without_comparisons", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("comparisons_that_are_not_a_list", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("no_comparison_of_the_condition", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_comparison_that_is_not_an_object", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_comparison_that_names_no_clause", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_comparison_without_a_status", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_comparison_whose_status_is_not_text", [NOT_SUPPLIED], "local", Stage.PLAN, STARTER, []),
    ("a_run_the_server_opened", [NOT_SUPPLIED], "server", Stage.PLAN, STARTER, []),
    ("the_pre_deploy_stage", [NOT_SUPPLIED], "local", Stage.PRE_DEPLOY, STARTER, []),
    ("a_projects_own_assertion", [NOT_SUPPLIED], "local", Stage.PLAN, "local", []),
    ("a_rule_written_by_hand", [NOT_SUPPLIED], "local", Stage.PLAN, "custom_rego", []),
    ("another_reason", [("opa", "unknown", "not_reported_by_tool")], "local", Stage.PLAN, STARTER, []),
    (
        "a_value_known_only_after_the_deployment",
        [("opa", "unknown", "known_after_deploy")],
        "local",
        Stage.PLAN,
        STARTER,
        [],
    ),
    (
        "a_scanner_unknown_for_another_reason",
        [NOT_SUPPLIED, ("checkov", "unknown", "not_reported_by_tool")],
        "local",
        Stage.PLAN,
        STARTER,
        [],
    ),
    ("a_scanner_passes_the_check", [NOT_SUPPLIED, ("checkov", "pass", None)], "local", Stage.PLAN, STARTER, []),
    ("a_scanner_fails_the_check", [NOT_SUPPLIED, ("checkov", "fail", None)], "local", Stage.PLAN, STARTER, []),
    (
        "a_required_scanner_was_not_run",
        [NOT_SUPPLIED, ("checkov", "not_evaluated", "scanner_not_run")],
        "local",
        Stage.PLAN,
        STARTER,
        [["checkov"]],
    ),
    (
        "a_scanner_ended_in_an_error",
        [NOT_SUPPLIED, ("checkov", "error", "timeout")],
        "local",
        Stage.PLAN,
        STARTER,
        [],
    ),
    ("the_check_passes", [("opa", "pass", None)], "local", Stage.PLAN, STARTER, []),
    ("the_evaluator_ended_in_an_error", [("opa", "error", "timeout")], "local", Stage.PLAN, STARTER, []),
    ("no_evaluation_of_the_check", [], "local", Stage.PLAN, STARTER, []),
)


def cases() -> dict[str, Any]:
    return {
        "description": DESCRIPTION,
        "checks": [
            {
                "name": name,
                "evaluations": [
                    {"engine": engine, "status": status, "status_reason": reason}
                    for engine, status, reason in evaluations
                ],
                "opened_by": opened_by,
                "stage": stage.value,
                "assertion_id": _OTHER_ASSERTIONS.get(name, BUILT_FROM_RUN_COMMIT_ID),
                "assertion_source": source,
                "policy_observations": _OTHER_OBSERVATIONS.get(name, _observed(_WAITING)),
                "scanner_requirements": [{"any_of": group} for group in groups],
                "value_only_a_server_supplies": value_only_a_server_supplies(
                    [Evaluated(*evaluation) for evaluation in evaluations],
                    opened_by=opened_by,
                    stage=stage,
                    assertion_id=_OTHER_ASSERTIONS.get(name, BUILT_FROM_RUN_COMMIT_ID),
                    assertion_source=source,
                    policy_observations=_OTHER_OBSERVATIONS.get(name, _observed(_WAITING)),
                    scanner_requirements=tuple(frozenset(group) for group in groups),
                ),
            }
            for name, evaluations, opened_by, stage, source, groups in _CASES
        ],
        "details": [{"count": count, "detail": value_only_a_server_supplies_detail(count)} for count in (1, 2)],
    }
