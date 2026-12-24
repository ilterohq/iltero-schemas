"""The scanner that decided an evaluation: what it names, and the outcomes and reasons only it gives.

A scanner, such as Checkov, ran elsewhere; its results decide an assertion
through a scanner checks entry (``models.iac.scanner_check_mapping``). Its evaluation names the scanner, the
checks its scanner checks entry maps and what their results rest on
(``models.iac.scanner_verdicts``).
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Address, Digest, Identifier
from iltero_schemas.models.iac.local_exceptions import LocalExceptionRef
from iltero_schemas.models.iac.scanner_check_mapping import MAX_RULE_IDS, RuleId, SubjectMatch
from iltero_schemas.models.iac.scanner_tools import IacScannerTool

__all__ = [
    "MAX_RESULT_ADDRESSES",
    "MAX_UNKNOWN_PATHS",
    "NOT_REPORTED_BY_TOOL",
    "NO_RESULT_IN_THE_REPORT",
    "NO_RESULT_OF_THE_MAPPED_CHECKS",
    "NO_SCANNER_REPORT",
    "POSTPONED_REASON",
    "SCANNER_NOT_RUN",
    "SCANNER_ONLY_REASONS",
    "SCANNER_OUTCOMES",
    "SCANNER_REPORT_INCOMPLETE",
    "SCANNER_RESULT_UNRESOLVED",
    "SCANNER_VERSION_NOT_ALLOWED",
    "SUPPRESSED_IN_SOURCE",
    "ScannerChecksRef",
    "ScannerEvaluator",
    "TOOL_REPORTS_ONLY_FAILURES",
]


# Why a scanner's result was read and not accepted: the scanner's version is outside its entry's range.
SCANNER_VERSION_NOT_ALLOWED = "scanner_version_not_allowed"
# Why a scanner decided nothing about a subject: the scanned source asked the tool to skip a mapped check
# (``suppressed_in_source``), or the tool names a resource only when a check fails and named none
# (``tool_reports_only_failures``).
SUPPRESSED_IN_SOURCE = "suppressed_in_source"
TOOL_REPORTS_ONLY_FAILURES = "tool_reports_only_failures"
# Why a scanner's result could not be told apart for a subject: a mapped check failed for a resource address that
# names more than one resource of the plan, this subject among them.
SCANNER_RESULT_UNRESOLVED = "scanner_result_unresolved"
# Why a scanner's results could not pass a subject: the report holds results the stage could not read, files the
# tool could not parse, or, for a mapped check about the subject, a word that is not a decision.
SCANNER_REPORT_INCOMPLETE = "scanner_report_incomplete"
# Why an assertion that only scanners decide was not evaluated: no report the stage was given has checks mapped to it.
NO_SCANNER_REPORT = "no_scanner_report"
# Why a check that read a value the plan leaves unknown decides nothing yet: the value is known after the deployment.
POSTPONED_REASON = "known_after_deploy"
# Why a mapped check with no result for the subject leaves it unknown, from a tool that reports passes.
NOT_REPORTED_BY_TOOL = "not_reported_by_tool"
# A member of a scanner requirement gave no report, so it decided nothing about a subject its checks are mapped to.
SCANNER_NOT_RUN = "scanner_not_run"
# The report of a tool that names resources only when they fail holds no result, passed, failed or skipped, of any
# check a scanner checks entry names, of the input the entry reads, so it says nothing about a subject of the entry.
NO_RESULT_OF_THE_MAPPED_CHECKS = "no_result_of_the_mapped_checks"
# The report of a tool that reports passes holds no result at all (Checkov's summary with no framework): the tool read
# nothing, so its silence about a subject is no result, unlike a report that names other resources.
NO_RESULT_IN_THE_REPORT = "no_result_in_the_report"
# What an evaluation from a scanner's results may be, as (status, status_reason): the decision its mapped checks gave;
# unknown where a passing check read a value the plan knows only after the deployment, where a tool that reports
# passes reported nothing for the subject, or where a failure could be about it; or not evaluated, for the scanner's
# version, a check the source suppressed, a tool that names resources only when they fail, a report with no result of
# the checks or no result at all, or a member of a scanner requirement that gave no report.
SCANNER_OUTCOMES = frozenset(
    {
        ("pass", None),
        ("fail", None),
        ("unknown", "known_after_deploy"),
        ("unknown", "not_reported_by_tool"),
        ("unknown", SCANNER_RESULT_UNRESOLVED),
        ("unknown", SCANNER_REPORT_INCOMPLETE),
        ("not_evaluated", SCANNER_VERSION_NOT_ALLOWED),
        ("not_evaluated", SUPPRESSED_IN_SOURCE),
        ("not_evaluated", TOOL_REPORTS_ONLY_FAILURES),
        ("not_evaluated", NO_RESULT_OF_THE_MAPPED_CHECKS),
        ("not_evaluated", NO_RESULT_IN_THE_REPORT),
        ("not_evaluated", SCANNER_NOT_RUN),
    }
)
# The reasons only an evaluation from a scanner's results gives.
SCANNER_ONLY_REASONS = frozenset(
    {
        SCANNER_VERSION_NOT_ALLOWED,
        SUPPRESSED_IN_SOURCE,
        TOOL_REPORTS_ONLY_FAILURES,
        SCANNER_RESULT_UNRESOLVED,
        SCANNER_REPORT_INCOMPLETE,
        NO_RESULT_IN_THE_REPORT,
        NO_RESULT_OF_THE_MAPPED_CHECKS,
        SCANNER_NOT_RUN,
    }
)
# More plan addresses than the results of one evaluator about one subject come from, and more paths than one
# resource leaves unknown that a reader needs to explain a verdict.
MAX_RESULT_ADDRESSES = 16
MAX_UNKNOWN_PATHS = 512


class ScannerEvaluator(StrictModel):
    """A scanner that ran elsewhere, whose results decided the assertion through a scanner checks entry, the part of a
    scanner check mapping that names the checks of one tool that together decide one assertion at one stage; or a member
    of a scanner requirement that gave no report (``scanner_not_run``), which decided nothing.

    The version is the one the tool wrote into its own report; what ran, and where, is named once on the stage's entry
    for that report, which the evaluation names as its input. The evaluator names the checks its entry maps, how their
    results found the subject, the plan addresses (or, for a scanner of the resources as deployed, the cloud
    identifiers) of the resources those results were about, and the paths the plan leaves unknown on them.
    """

    engine: IacScannerTool
    """The scanner whose results decided the evaluation: ``checkov``, ``prowler`` or ``trivy``."""
    version: Identifier | None
    """The scanner's version, as it wrote it into its report; null exactly when a member of a scanner requirement
    gave no report."""
    rule_ids: Annotated[list[RuleId], Field(min_length=1, max_length=MAX_RULE_IDS)]
    """The scanner's own ids of the checks its scanner checks entry maps to the assertion; sorted, each once."""
    subject_match: SubjectMatch
    """How the scanner's results found the resource they decide: ``exact_address``, by exact address;
    ``plan_configures``, by what the plan configures; ``cloud_identity``, by cloud identifier."""
    result_addresses: Annotated[list[Address], Field(max_length=MAX_RESULT_ADDRESSES)]
    """The plan addresses of the resources the results of the mapped checks were about, or, for a scanner of the
    resources as deployed, their cloud identifiers; sorted, each once; empty when no such result was about the
    subject."""
    unknown_paths: Annotated[list[Identifier], Field(max_length=MAX_UNKNOWN_PATHS)]
    """The paths the plan marks as known only after the deployment on the resources the results were about, that a
    key a result read, or a path the scanner checks entry says its checks read, meets; sorted, each once."""
    failed_rule_ids: Annotated[list[RuleId], Field(max_length=MAX_RULE_IDS)]
    """The ids of the mapped checks that failed for the subject; sorted, each once, and none also undecided."""
    undecided_rule_ids: Annotated[list[RuleId], Field(max_length=MAX_RULE_IDS)]
    """The ids of the mapped checks that decided nothing about the subject, such as suppressed ones, ones with no
    result or ones with no decision; sorted, each once."""
    local_exception: LocalExceptionRef | None
    """The project's own exception that the scanned source's suppression of a mapped check rests on, by its id and
    the digest of its file; named only for an evaluation the source suppressed, and null when none is named."""

    @model_validator(mode="after")
    def _consistent(self) -> ScannerEvaluator:
        for name in ("rule_ids", "result_addresses", "unknown_paths", "failed_rule_ids", "undecided_rule_ids"):
            if not sorted_unique(getattr(self, name)):
                raise ValueError(f"{name} is sorted, each once")
        named = set(self.failed_rule_ids) | set(self.undecided_rule_ids)
        if not named <= set(self.rule_ids) or set(self.failed_rule_ids) & set(self.undecided_rule_ids):
            raise ValueError("failed_rule_ids and undecided_rule_ids name mapped checks, each in one of them")
        return self


class ScannerChecksRef(StrictModel):
    """The scanner checks entry whose checks decided this evaluation: the digest of the entry together with the
    assertion it cites. A scanner checks entry is the part of a scanner check mapping that names the checks of one tool
    that together decide one assertion at one stage. The tool and stage are the event's own."""

    digest: Digest
    """The digest of the scanner checks entry, together with the assertion it cites, whose checks decided the
    evaluation."""
