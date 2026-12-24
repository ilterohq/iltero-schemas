"""Whether a display words file has exactly one entry for each code the contract defines, and none extra.

Every set is taken from the contract's own constants: the result statuses and their reasons (``event.STATUS_REASONS``),
the verdicts and their reasons (``coverage.VERDICT_RANKING``), the reasons a served exception does not cover a result
an exception was about (``served_exceptions.NoServedExceptionReason``), the trust levels and their reasons
(``report_trust.TRUST_LEVEL_RESULTS``), the trust files a signing key is listed in (``trust.operator.ListedIn``),
whose an assertion is (``assertion_origin.AssertionOrigin``), why a server re-issued a run statement
(``run_statement.RunStatementReissueReason``), an audit package (``audit_package.AuditPackageReissueReason``) or a run
list (``run_list.RunListReissueReason``), what the run statement says of the scanner results of an accepted record
(``accepted_record.ScannerResultsCounted``), why it lists a record as refused
(``statement.reasons.POLICY_RESULTS_REFUSALS`` and ``scanner_results_refusals.SCANNER_RESULTS_REFUSALS``), why a run
that ended has no run statement in a run list (``run_list.NoStatementReason``) and the problems and notes of the
checks of run lists (``run_list.reasons``), why the server ended a run and how it read the run's latest
attempt (``run_end.RunEndingReason``, ``run_end.AttemptState`` and ``run_end.NotReadBecause``), the verification
states, the vulnerability scan reasons the note ``vulnerability_gap_from_the_build`` is shown beside
(``vulnerability_markers.FROM_THE_BUILD_AT_A_DEPLOY``), the sources of a vulnerability database age limit
(``setting_sources.SettingSource`` and ``model.DISPLAY_ONLY_AGE_LIMIT_KEYS``), the problems of a run's kept file storage
its note names (``kept_file_storage.KeptFileStorageProblem``), and each property's results
(``verification.PROPERTY_RESULTS``, with the result of a record whose integrity failed).
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from typing import Any, Literal, get_args, get_origin

from iltero_schemas.audit_package.period_report_gaps import PERIOD_REPORT_GAPS
from iltero_schemas.models.common.accepted_record import ScannerResultsCounted
from iltero_schemas.models.common.assertion_origin import AssertionOrigin
from iltero_schemas.models.common.audit_package import AuditPackageReissueReason
from iltero_schemas.models.common.coverage import VERDICT_RANKING, VerdictValue
from iltero_schemas.models.common.display_words import (
    DISPLAY_ONLY_AGE_LIMIT_KEYS,
    PROCESS_OUTCOME_REASONS,
    DisplayWords,
    ProcessOutcome,
)
from iltero_schemas.models.common.event_reasons import STATUS_REASONS
from iltero_schemas.models.common.evidence_status import EvidenceStatus
from iltero_schemas.models.common.fields import Status
from iltero_schemas.models.common.kept_file_storage import KeptFileStorageProblem
from iltero_schemas.models.common.report_trust import TRUST_LEVEL_RESULTS, TrustLevel
from iltero_schemas.models.common.run_end import AttemptState, NotReadBecause, RunEndingReason
from iltero_schemas.models.common.run_list import NoStatementReason, RunListReissueReason
from iltero_schemas.models.common.run_statement import RunStatementReissueReason
from iltero_schemas.models.common.scanner_results_refusals import SCANNER_RESULTS_REFUSALS
from iltero_schemas.models.common.served_exceptions import NoServedExceptionReason
from iltero_schemas.models.common.setting_sources import SettingSource
from iltero_schemas.models.common.verification import COULD_NOT_DECIDE, INTEGRITY_FAILED, RUNTIME_FILES_NOT_GIVEN
from iltero_schemas.models.common.verification_results import PROPERTY_RESULTS
from iltero_schemas.models.common.verification_states import Result, VerificationState
from iltero_schemas.models.iac.resource_exceptions import NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE
from iltero_schemas.models.image.vulnerability_exceptions import NO_EXCEPTION_FOR_THE_ASSERTION_AND_FINDING
from iltero_schemas.models.image.vulnerability_markers import FROM_THE_BUILD_AT_A_DEPLOY
from iltero_schemas.run_list.reasons import (
    CHAIN_PROBLEMS,
    MONTH_NOT_CHECKED_REASONS,
    POPULATION_PROBLEMS,
    RECORD_PROBLEMS,
    RUN_LIST_NOTES,
    STATEMENT_PROBLEMS,
)
from iltero_schemas.statement.reasons import POLICY_RESULTS_REFUSALS
from iltero_schemas.trust.operator import ListedIn

__all__ = ["completeness_problems", "near_miss_reasons", "reported_results", "result_in_words"]

_EVIDENCE_STATUS_VALUES = EvidenceStatus.model_fields["value"].annotation


def _literal_values(annotation: Any) -> frozenset[str]:
    """Every value of a ``Literal``, or of a union of them."""
    if get_origin(annotation) is Literal:
        return frozenset(get_args(annotation))
    return frozenset(value for member in get_args(annotation) for value in _literal_values(member))


def reported_results(name: str) -> frozenset[Result]:
    """Every result a verification report may give property ``name``: those of ``PROPERTY_RESULTS``, the result a
    record whose integrity failed gives it, and the result a record some of whose files are not given gives it."""
    return PROPERTY_RESULTS[name] | {
        INTEGRITY_FAILED if name == "integrity" else COULD_NOT_DECIDE,
        RUNTIME_FILES_NOT_GIVEN,
    }


def near_miss_reasons() -> frozenset[str]:
    """Why a served exception about a failed result's assertion and resource, or finding, did not cover it: every reason
    but those that say no exception came close."""
    return _literal_values(NoServedExceptionReason) - {
        NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE,
        NO_EXCEPTION_FOR_THE_ASSERTION_AND_FINDING,
    }


def result_in_words(key: str | Result) -> str:
    """A code, or a verification result in words: "state verified with reason run_statement", or "… with no reason"."""
    if isinstance(key, str):
        return key
    state, reason = key
    return f"state {state} with {'no reason' if reason is None else f'reason {reason}'}"


def _difference(where: str, given: Iterable[Any], expected: Collection[Any]) -> list[str]:
    given = set(given)
    missing = sorted(map(result_in_words, set(expected) - given))
    extra = sorted(map(result_in_words, given - set(expected)))
    return [f"{where} has no entry for {key}" for key in missing] + [
        f"{where} has an entry for {key}, which the contract does not define" for key in extra
    ]


def _status_reason_problems(words: DisplayWords) -> list[str]:
    problems = _difference("status_reasons", words.status_reasons, STATUS_REASONS)
    groups: dict[str, set[str]] = {}
    for status, reasons in words.status_reasons.items():
        problems += _difference(f"status_reasons.{status}", reasons, STATUS_REASONS.get(status, ()))
        for reason in reasons.values():
            if reason.group is not None:
                groups.setdefault(reason.group, set()).add(status)
    problems += [
        f"status_reason_groups has no group {group}" for group in sorted(set(groups) - set(words.status_reason_groups))
    ]
    problems += [
        f"no status reason reads in group {group}" for group in sorted(set(words.status_reason_groups) - set(groups))
    ]
    return problems + [
        f"group {group} holds reasons of more than one status" for group in sorted(groups) if len(groups[group]) > 1
    ]


def _vulnerability_note_problems(words: DisplayWords) -> list[str]:
    """Every reason the note ``vulnerability_gap_from_the_build`` is shown beside has its own words."""
    return [
        f"notes.vulnerability_gap_from_the_build is shown beside {reason}, "
        "which status_reasons.unknown has no entry for"
        for reason in sorted(FROM_THE_BUILD_AT_A_DEPLOY - set(words.status_reasons.get("unknown", {})))
    ]


def _reason_problems(words: DisplayWords) -> list[str]:
    """The verdicts' and the trust levels' reasons."""
    problems: list[str] = []
    for value, verdict in words.verdicts.items():
        verdict_reasons = {reason for given, reason in VERDICT_RANKING if given == value and reason is not None}
        problems += _difference(f"verdicts.{value}.reasons", verdict.reasons, verdict_reasons)
    for level, entry in words.trust_levels.items():
        level_reasons = {reason for given, reason in TRUST_LEVEL_RESULTS if given == level}
        problems += _difference(f"trust_levels.{level}.reasons", entry.reasons, level_reasons)
    return problems


def _property_problems(words: DisplayWords) -> list[str]:
    """The verification properties and each one's results."""
    problems = _difference("verification_properties", words.verification_properties, PROPERTY_RESULTS)
    for name, entry in words.verification_properties.items():
        given = [(result.state, result.reason) for result in entry.results]
        expected = reported_results(name) if name in PROPERTY_RESULTS else frozenset()
        problems += _difference(f"verification_properties.{name}", given, expected)
    return problems


def completeness_problems(words: DisplayWords) -> list[str]:
    """Every entry ``words`` lacks or holds beyond the contract's codes, and every reason group it names wrongly; none
    for a complete file."""
    return [
        *_difference("result_statuses", words.result_statuses, _literal_values(Status)),
        *_status_reason_problems(words),
        *_difference("evidence_statuses", words.evidence_statuses, _literal_values(_EVIDENCE_STATUS_VALUES)),
        *_difference("period_report.gaps", words.period_report.gaps, PERIOD_REPORT_GAPS),
        *_difference("verdicts", words.verdicts, _literal_values(VerdictValue)),
        *_difference("notes.no_exception_in_force", words.notes.no_exception_in_force, near_miss_reasons()),
        *_vulnerability_note_problems(words),
        *_difference(
            "notes.vulnerability_database_age.limit",
            words.notes.vulnerability_database_age.limit,
            _literal_values(SettingSource) | DISPLAY_ONLY_AGE_LIMIT_KEYS,
        ),
        *_difference(
            "notes.kept_file_storage_not_attested.not_attested",
            words.notes.kept_file_storage_not_attested.not_attested,
            _literal_values(KeptFileStorageProblem),
        ),
        *_difference("trust_levels", words.trust_levels, _literal_values(TrustLevel)),
        *_reason_problems(words),
        *_difference("signed_by", words.signed_by, _literal_values(ListedIn)),
        *_difference("assertion_origins", words.assertion_origins, _literal_values(AssertionOrigin)),
        *_difference("audit_package.signed_by", words.audit_package.signed_by, _literal_values(ListedIn)),
        *_difference(
            "audit_package.replaced_package",
            words.audit_package.replaced_package,
            _literal_values(AuditPackageReissueReason),
        ),
        *_difference(
            "audit_package.population_not_checked",
            words.audit_package.population_not_checked,
            MONTH_NOT_CHECKED_REASONS,
        ),
        *_difference("run_list.signed_by", words.run_list.signed_by, _literal_values(ListedIn)),
        *_difference(
            "run_list.replaced_run_list", words.run_list.replaced_run_list, _literal_values(RunListReissueReason)
        ),
        *_difference(
            "run_list.no_statement_reasons", words.run_list.no_statement_reasons, _literal_values(NoStatementReason)
        ),
        *_difference(
            "run_list.problems",
            words.run_list.problems,
            CHAIN_PROBLEMS | STATEMENT_PROBLEMS | RECORD_PROBLEMS | POPULATION_PROBLEMS | RUN_LIST_NOTES,
        ),
        *_difference(
            "reissued_run_statement", words.reissued_run_statement, _literal_values(RunStatementReissueReason)
        ),
        *_difference("run_ending_reasons", words.run_ending_reasons, _literal_values(RunEndingReason)),
        *_difference("scanner_results_counted", words.scanner_results_counted, _literal_values(ScannerResultsCounted)),
        *_difference(
            "refused_record_reasons",
            words.refused_record_reasons,
            POLICY_RESULTS_REFUSALS | SCANNER_RESULTS_REFUSALS,
        ),
        *_difference("latest_attempt_states", words.latest_attempt_states, _literal_values(AttemptState)),
        *_difference(
            "latest_attempt_not_read_because", words.latest_attempt_not_read_because, _literal_values(NotReadBecause)
        ),
        *_difference("verification_states", words.verification_states, _literal_values(VerificationState)),
        *_property_problems(words),
        *_difference("process_outcomes", words.process_outcomes, _literal_values(ProcessOutcome)),
        *(
            problem
            for outcome, entry in words.process_outcomes.items()
            for problem in _difference(
                f"process_outcomes.{outcome}.reasons", entry.reasons, PROCESS_OUTCOME_REASONS.get(outcome, frozenset())
            )
        ),
    ]
