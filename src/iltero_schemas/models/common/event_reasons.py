"""Why an evaluation has the status it has: the reasons a runner gives, by status, and the limits on its words."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final

from iltero_schemas.assertions.paths import (
    RENDERED_PLAN_MATCHES_ID,
    REPLAN_MATCHES_ID,
)
from iltero_schemas.compiler.limits import REASON_MAX_BYTES
from iltero_schemas.models.common.fields import Status
from iltero_schemas.models.iac.scanner_evaluator import (
    NO_RESULT_IN_THE_REPORT,
    NO_RESULT_OF_THE_MAPPED_CHECKS,
    NO_SCANNER_REPORT,
    SCANNER_NOT_RUN,
    SCANNER_REPORT_INCOMPLETE,
    SCANNER_RESULT_UNRESOLVED,
    SCANNER_VERSION_NOT_ALLOWED,
    SUPPRESSED_IN_SOURCE,
    TOOL_REPORTS_ONLY_FAILURES,
)
from iltero_schemas.models.image.vulnerability_markers import NO_BUILD_ACCEPTED, VULNERABILITY_SCAN_REASONS

__all__ = [
    "DETAIL_MAX_LENGTH",
    "EVALUATOR_FAULT_REASONS",
    "EVALUATOR_UNAVAILABLE_REASON",
    "MAX_TIMEOUT_SECONDS",
    "NO_ENGINE",
    "NO_EVALUATOR_REASONS",
    "NO_SUBJECT_IN_SCOPE_REASON",
    "NO_SUBJECT_RULE",
    "POLICY_STATUSES",
    "REASONS_OF_ONE_CHECK",
    "RENDERED_PLAN_NOT_SENT",
    "REPLAN_NOT_COMPARED",
    "STATUS_REASONS",
    "STATUS_SEVERITY",
    "SUBJECT_UNRESOLVED_REASON",
]


# Why the rendered-plan check is unknown when the apply job reported no plan rendered from its saved plan file: the
# runner sets it from the apply job's details.
RENDERED_PLAN_NOT_SENT: Final = "rendered_plan_not_sent"
# Why the re-plan check is unknown when the apply job compared no re-plan: the runner sets it from the record.
REPLAN_NOT_COMPARED: Final = "replan_not_compared"
# The reasons only one check gives, by reason: the runner sets each from what the check reads.
REASONS_OF_ONE_CHECK: Mapping[str, str] = MappingProxyType(
    {
        RENDERED_PLAN_NOT_SENT: RENDERED_PLAN_MATCHES_ID,
        REPLAN_NOT_COMPARED: REPLAN_MATCHES_ID,
    }
)
# Why a status is what it is; the runner sets it, a policy never does.
STATUS_REASONS: dict[str, frozenset[str]] = {
    "pass": frozenset(),
    # A failure's reason is the policy's own ``reason``; the runner adds none.
    "fail": frozenset(),
    "unknown": frozenset(
        {
            "known_after_deploy",
            "redacted",
            "path_missing",
            "not_a_list",
            "not_an_address_range",
            "unspecified",
            "not_supplied_by_the_server",
            "not_reported_by_tool",
            "deployment_log_incomplete",
            "state_not_read",
            "resource_type_not_reviewed",
            "referenced_resource_not_shown",
            RENDERED_PLAN_NOT_SENT,
            REPLAN_NOT_COMPARED,
            SCANNER_RESULT_UNRESOLVED,
            SCANNER_REPORT_INCOMPLETE,
        }
        # Why a vulnerability scan of a platform image, or one of its findings, cannot decide, and why a deploy has no
        # scan to read.
        | VULNERABILITY_SCAN_REASONS
        | {NO_BUILD_ACCEPTED}
    ),
    "not_applicable": frozenset({"when_guard_excluded", "no_subject_in_scope"}),
    "not_evaluated": frozenset(
        {
            SCANNER_NOT_RUN,
            "credential_denied",
            "resource_type_unsupported",
            SCANNER_VERSION_NOT_ALLOWED,
            "timeout",
            "subject_unresolved",
            "evaluator_unavailable",
            "identity_unverified",
            "stage_not_run",
            SUPPRESSED_IN_SOURCE,
            TOOL_REPORTS_ONLY_FAILURES,
            NO_RESULT_OF_THE_MAPPED_CHECKS,
            NO_RESULT_IN_THE_REPORT,
            NO_SCANNER_REPORT,
        }
    ),
    "error": frozenset(
        {
            "evaluator_crash",
            "policy_evaluation_error",
            "evaluator_timeout",
            "evaluator_memory_limit",
            "output_overflow",
            "output_contract_violation",
            "adapter_parse_failure",
            "bundle_verification_failed",
            "compile_failure",
        }
    ),
}
# The reasons an evaluation that had its subject and the server's reply did not run, or ended in an error: the evaluator
# or the policy it ran gave no usable answer.
EVALUATOR_FAULT_REASONS: dict[str, frozenset[str]] = {
    "not_evaluated": frozenset({"timeout", "evaluator_unavailable"}),
    "error": frozenset(
        {
            "evaluator_crash",
            "policy_evaluation_error",
            "evaluator_timeout",
            "evaluator_memory_limit",
            "output_overflow",
            "output_contract_violation",
            "bundle_verification_failed",
            "compile_failure",
        }
    ),
}
# Every status, worst first: an evaluation that did not run is worse than an error, an error worse than an
# unknown result, and an unknown result worse than a failure.
# ``not_applicable`` claims less than ``pass``, so it ranks as worse.
STATUS_SEVERITY: tuple[Status, ...] = ("not_evaluated", "error", "unknown", "fail", "not_applicable", "pass")
# Statuses a policy answer may carry; the others come only from the runner's own observation.
POLICY_STATUSES = frozenset({"pass", "fail", "unknown", "not_applicable"})
# The evaluations for which no evaluator ran, so none can be named: there was none to run, or nothing to run it on.
EVALUATOR_UNAVAILABLE_REASON = "evaluator_unavailable"
NO_SUBJECT_IN_SCOPE_REASON = "no_subject_in_scope"
SUBJECT_UNRESOLVED_REASON = "subject_unresolved"
NO_EVALUATOR_REASONS = frozenset(
    {EVALUATOR_UNAVAILABLE_REASON, NO_SUBJECT_IN_SCOPE_REASON, SUBJECT_UNRESOLVED_REASON, NO_SCANNER_REPORT}
)
# The runner's own words about a status (what went wrong, in one sentence): the same cap as a policy's reason.
DETAIL_MAX_LENGTH = REASON_MAX_BYTES
# An hour is already far longer than any evaluation this CLI starts; a record may not ask for more.
MAX_TIMEOUT_SECONDS = 3600.0
NO_SUBJECT_RULE: Final = (
    "a subject has no key and no identity exactly when no subject was in scope, or, at a runtime check's runtime "
    "stage, when the subject could not be resolved"
)
# The engine an event names when no evaluator ran.
NO_ENGINE = "none"
