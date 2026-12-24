"""The facts of a period report: what an audit package and its run lists say about the runs of one period, counted and
listed, with every gap named.

The facts are output. A reader gives what it found (``readings``) and the run lists' comparison with the package
(``run_list.PackagePopulation``), and nothing is verified again here. The report states what the package's documents
say, a signed package's as the server signed them: it is not an attestation, and it never establishes compliance with a
framework. For an unsigned package (``package.signed`` is false) the list of files, the period and the issue time are
the holder's word, and the report says so first (``UNSIGNED_PERIOD_REPORT_DISCLAIMERS``). What a record says of itself
(its verdict, evidence status and exceptions) is counted only for a record the reader checked and that had no problem
(``RecordReading.has_a_problem``) in a run that is relied on (``RunReading.relied_on``); every other record is listed in
a gap. Facts a run's statement gives (when the run ended, its units) are used only for a run that is relied on. The
sentences a display shows beside the facts are display words (``display_words.period_report``), which the facts name by
key and never copy."""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from iltero_schemas.audit_package.period_report_gaps import PERIOD_REPORT_GAPS
from iltero_schemas.audit_package.read_package import ReadAuditPackage
from iltero_schemas.audit_package.readings import RunReading, no_statement_reasons, require_readings_of
from iltero_schemas.audit_package.reasons import RUN_STATEMENT_MISSING
from iltero_schemas.audit_package.record_facts import project_exceptions_files, served_exceptions_used
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.run_list import month_label
from iltero_schemas.run_list.reasons import LISTED_RUN_NOT_PACKAGED, PACKAGED_RUN_NOT_LISTED, TOO_MANY_RUNS_TO_LIST

if TYPE_CHECKING:
    from iltero_schemas.run_list.population import PackagePopulation

__all__ = [
    "PERIOD_REPORT_DISCLAIMERS",
    "PeriodReportFacts",
    "RecordCount",
    "RecordRef",
    "UNSIGNED_NOTHING_SIGNED_PERIOD_REPORT_DISCLAIMERS",
    "UNSIGNED_PERIOD_REPORT_DISCLAIMERS",
    "period_report_facts",
    "period_report_facts_json",
]

# The display words a report shows beside its facts, by their path in the display words: what any verification result
# leaves out, what an audit package leaves out, and what a period report leaves out.
PERIOD_REPORT_DISCLAIMERS: Final = (
    "always_shown.compliance",
    "audit_package.does_not_show",
    "period_report.does_not_show",
)
# The same for an unsigned audit package: what an unsigned package leaves out comes first, right after the sentence
# about compliance. Neither ``audit_package.checks`` nor ``audit_package.signed_by`` is ever shown for it, since no
# signature was checked.
UNSIGNED_PERIOD_REPORT_DISCLAIMERS: Final = (
    "always_shown.compliance",
    "unsigned_audit_package.does_not_show",
    "audit_package.does_not_show",
    "period_report.does_not_show",
)
# The same when no run statement in the package verified and no run list verified: the sentence that says so follows
# what an unsigned package leaves out, so a display that shows only the disclaimers still shows it.
UNSIGNED_NOTHING_SIGNED_PERIOD_REPORT_DISCLAIMERS: Final = (
    "always_shown.compliance",
    "unsigned_audit_package.does_not_show",
    "period_report.nothing_signed",
    "audit_package.does_not_show",
    "period_report.does_not_show",
)


@dataclass(frozen=True)
class RecordRef:
    """A record by the run it belongs to and its unit."""

    run_id: str
    unit: str


@dataclass(frozen=True)
class RecordCount:
    """How many records the reader checked, and that had no problem, have one verdict, evidence status, trust
    level and trust level reason; the trust level is ``policy_enforced`` or ``self_attested``."""

    verdict: str
    evidence_status: str
    trust_level: str
    trust_level_reason: str
    records: int


@dataclass(frozen=True)
class PeriodReportFacts:
    """What a period report states.

    ``package`` names the package: its id, server, organization, period, issue time, the digest of its statement and
    whether it is signed (``signed``, a flag). ``nothing_signed`` is true for an unsigned package when no run
    statement of the package verified and no run list verified for any month of the period, so the report rests on
    nothing the server signed.
    ``runs_in_package`` is how many run folders it holds; ``records_in_package`` how many
    unit folders hold a record file, whether or not the record could be read; ``records_read`` how many of those the
    reader read as a record; ``runs_listed_ended_in_the_period`` how many runs the checked months' run lists list as
    ended in the period; ``months_checked`` the checked months as ``YYYY-MM``. ``counts`` has one entry for each
    combination of verdict, evidence status, trust level and its reason that occurs among the records the reader
    checked that had no problem, sorted. ``served_exceptions`` and ``project_exceptions_files`` list what those
    records used, with the records that used each. ``gaps`` has one entry for each key of ``PERIOD_REPORT_GAPS``, each
    a sorted list of what was found. ``disclaimers`` are the paths of the display words that say what the report
    leaves out.
    """

    package: Mapping[str, str | bool]
    nothing_signed: bool
    runs_in_package: int
    records_in_package: int
    records_read: int
    runs_listed_ended_in_the_period: int
    months_checked: tuple[str, ...]
    counts: tuple[RecordCount, ...]
    served_exceptions: tuple[tuple[str, int, tuple[RecordRef, ...]], ...]
    project_exceptions_files: tuple[tuple[str, tuple[RecordRef, ...]], ...]
    gaps: Mapping[str, tuple[Mapping[str, Any], ...]]
    disclaimers: tuple[str, ...]


def _records_of(refs: set[RecordRef]) -> tuple[RecordRef, ...]:
    return tuple(sorted(refs, key=lambda ref: (ref.run_id, ref.unit)))


def _counts(runs: Sequence[RunReading]) -> tuple[RecordCount, ...]:
    counted: Counter[tuple[str, str, str, str]] = Counter()
    for run in runs:
        for record in run.records:
            car = record.claims
            if car is not None and record.report is not None:
                level = record.report.trust_level
                counted[(car.verdict.value, car.evidence_status.value, str(level.level), level.reason)] += 1
    return tuple(RecordCount(*key, records=records) for key, records in sorted(counted.items()))


def _uses(
    runs: Sequence[RunReading],
) -> tuple[
    tuple[tuple[str, int, tuple[RecordRef, ...]], ...],
    tuple[tuple[str, tuple[RecordRef, ...]], ...],
]:
    """The served exceptions and the project exceptions files the records the reader checked used, each with the records
    that used it."""
    served_failures: Counter[str] = Counter()
    served_records: dict[str, set[RecordRef]] = {}
    files: dict[str, set[RecordRef]] = {}
    for run in runs:
        for record in run.records:
            car = record.claims
            if car is None:
                continue
            ref = RecordRef(run.packaged.run_id, record.unit)
            for identifier, failures in served_exceptions_used(car) or ():
                served_failures[identifier] += failures
                served_records.setdefault(identifier, set()).add(ref)
            for file_digest in project_exceptions_files(car) or ():
                files.setdefault(file_digest, set()).add(ref)
    served = tuple((i, served_failures[i], _records_of(served_records[i])) for i in sorted(served_records))
    return served, tuple((d, _records_of(files[d])) for d in sorted(files))


def _open_after_the_period(population: PackagePopulation) -> list[dict[str, Any]]:
    """The runs still open when the period ended or that ended after it: one entry with the count when the last month
    was checked and some are, one entry with no count and the reason ``month_not_checked`` when it was not, none
    otherwise (also when the population names no month at all)."""
    found = population.runs_open_after_the_period
    if found is not None:
        return [{"month": found.month, "count": found.count, "reason": None}] if found.count > 0 else []
    months = [*population.months_checked, *(each.month for each in population.months_not_checked)]
    if not months:
        return []
    return [{"month": month_label(max(months)), "count": None, "reason": "month_not_checked"}]


def _run_problem_reasons(run: RunReading, without_a_statement: Mapping[str, str]) -> list[str]:
    """The sorted reasons the run's folder does not hold, or the reader refused its run statement. A missing run
    statement is left out when the run list gives the reason the run has none: the run is in the gap of the runs listed
    without a statement, and no run is counted twice."""
    reasons = {problem.reason for problem in run.problems}
    if run.packaged.run_id in without_a_statement:
        reasons.discard(RUN_STATEMENT_MISSING)
    if run.statement_refusal:
        reasons.add(run.statement_refusal)
    return sorted(reasons)


def _gaps(runs: Sequence[RunReading], population: PackagePopulation) -> dict[str, tuple[Mapping[str, Any], ...]]:
    listed_ended_at = {run.run_id: run.end.ended_at for run in population.listed_ended_runs if run.end is not None}
    ended = {
        run.packaged.run_id: run.statement.statement.predicate.run
        for run in runs
        if run.statement is not None and run.relied_on
    }
    explained = {LISTED_RUN_NOT_PACKAGED, PACKAGED_RUN_NOT_LISTED}
    without_a_statement = no_statement_reasons(population)
    with_problems = [
        {"run_id": run.packaged.run_id, "reasons": reasons}
        for run in runs
        if (reasons := _run_problem_reasons(run, without_a_statement))
    ]
    gaps: dict[str, list[dict[str, Any]]] = {
        "runs_listed_without_a_statement": [
            {"run_id": run_id, "ended_at": listed_ended_at[run_id], "reason": reason}
            for run_id, reason in without_a_statement.items()
        ],
        "runs_listed_not_in_package": [
            {"run_id": run_id, "ended_at": listed_ended_at[run_id]} for run_id in population.listed_runs_not_packaged
        ],
        "runs_in_package_not_listed": [
            {"run_id": run_id, "ended_at": ended[run_id].ended_at if run_id in ended else None}
            for run_id in population.packaged_runs_not_listed
        ],
        "months_not_checked": [
            {"month": month_label(each.month), "reason": each.reason} for each in population.months_not_checked
        ],
        "runs_open_after_the_period": _open_after_the_period(population),
        "runs_with_problems": with_problems,
        "records_not_checked": [
            {
                "run_id": run.packaged.run_id,
                "unit": record.unit,
                "reason": record.not_checked_because,
                "files_not_held": record.files_not_held,
            }
            for run in runs
            for record in run.records
            if record.not_checked_because is not None
        ],
        "records_with_a_problem": [
            {"run_id": run.packaged.run_id, "unit": record.unit, "reason": record.has_a_problem}
            for run in runs
            for record in run.records
            if record.has_a_problem is not None
        ],
        "units_without_an_accepted_record": [
            {"run_id": run.packaged.run_id, "unit": unit}
            for run in runs
            if run.statement is not None and run.relied_on
            for unit in run.statement.statement.predicate.run.units
            if unit not in {subject.name for subject in run.statement.statement.subject}
        ],
        "run_list_problems": [
            {"reason": reason, "count": count}
            for reason, count in sorted(
                Counter(p.reason for p in population.problems if p.reason not in explained).items()
            )
        ],
    }
    return {
        key: tuple(sorted(found, key=lambda each: canonical_bytes(list(each.values())))) for key, found in gaps.items()
    }


def period_report_facts(
    package: ReadAuditPackage, runs: Sequence[RunReading], population: PackagePopulation
) -> PeriodReportFacts:
    """The facts of the period report of the audit package ``package``, from what the reader found in its run
    folders (``runs``) and what comparing the package with its run lists found (``population``; every month counts as
    not checked when the reader holds no run list). It raises ``RuntimeError`` when ``runs`` are not the package's run
    folders, run for run."""
    require_readings_of(package, runs)
    predicate = package.statement.predicate
    nothing_signed = (
        not package.signed
        and all(run.statement is None for run in runs)
        and not population.months_checked
        and all(each.reason != TOO_MANY_RUNS_TO_LIST for each in population.months_not_checked)
    )
    counts = _counts(runs)
    served, project_files = _uses(runs)
    gaps = _gaps(runs, population)
    if tuple(gaps) != PERIOD_REPORT_GAPS:
        raise RuntimeError("a period report lists exactly the gaps of PERIOD_REPORT_GAPS, in order")
    return PeriodReportFacts(
        package={
            "package_id": predicate.package_id,
            "server": predicate.server,
            "organization_id": predicate.organization_id,
            "period_start": predicate.period_start,
            "period_end": predicate.period_end,
            "issued_at": predicate.issued_at,
            "statement_digest": package.digest,
            "signed": package.signed,
        },
        nothing_signed=nothing_signed,
        runs_in_package=len(runs),
        records_in_package=sum(len(run.records) for run in runs),
        records_read=sum(1 for run in runs for record in run.records if record.car is not None),
        runs_listed_ended_in_the_period=len(population.listed_ended_runs),
        months_checked=tuple(month_label(month) for month in sorted(population.months_checked)),
        counts=counts,
        served_exceptions=served,
        project_exceptions_files=project_files,
        gaps=gaps,
        disclaimers=_disclaimers(package.signed, nothing_signed),
    )


def _disclaimers(signed: bool, nothing_signed: bool) -> tuple[str, ...]:
    if signed:
        return PERIOD_REPORT_DISCLAIMERS
    return UNSIGNED_NOTHING_SIGNED_PERIOD_REPORT_DISCLAIMERS if nothing_signed else UNSIGNED_PERIOD_REPORT_DISCLAIMERS


def _refs(refs: Sequence[RecordRef]) -> list[dict[str, str]]:
    return [{"run_id": ref.run_id, "unit": ref.unit} for ref in refs]


def period_report_facts_json(facts: PeriodReportFacts) -> bytes:
    """The facts as canonical JSON (RFC 8785): every key is always present and every list is sorted."""
    return canonical_bytes(
        {
            "package": dict(facts.package),
            "nothing_signed": facts.nothing_signed,
            "totals": {
                "runs_in_package": facts.runs_in_package,
                "records_in_package": facts.records_in_package,
                "records_read": facts.records_read,
                "runs_listed_ended_in_the_period": facts.runs_listed_ended_in_the_period,
                "months_checked": list(facts.months_checked),
            },
            "counts": [
                {
                    "verdict": count.verdict,
                    "evidence_status": count.evidence_status,
                    "trust_level": count.trust_level,
                    "trust_level_reason": count.trust_level_reason,
                    "records": count.records,
                }
                for count in facts.counts
            ],
            "exceptions_used": {
                "served": [
                    {"exception_id": identifier, "excepted_failures": failures, "records": _refs(refs)}
                    for identifier, failures, refs in facts.served_exceptions
                ],
                "project_exceptions_files": [
                    {"digest": file_digest, "records": _refs(refs)}
                    for file_digest, refs in facts.project_exceptions_files
                ],
            },
            "gaps": {key: [dict(found) for found in each] for key, each in facts.gaps.items()},
            "disclaimers": list(facts.disclaimers),
        }
    )
