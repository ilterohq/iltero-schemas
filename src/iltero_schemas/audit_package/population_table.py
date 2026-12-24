"""The population table: one row for each run and unit an audit package and its run lists speak of.

A run appears once for each of its units, with the run's own columns repeated. A run that a checked month's run list
lists as ended in the package's period, and the package holds no folder for, has one row of its own. The table says what
is in the package and what is not; it holds codes, never display words, so a spreadsheet can filter on it.

The rows are output: a reader gives what it found (``readings``) and the run lists' comparison with the package
(``run_list.PackagePopulation``), and nothing is verified again here. The bytes of the file are in ``csv_file``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields
from typing import TYPE_CHECKING, Any, Final

from iltero_schemas.audit_package.period_report_gaps import NOT_ASSIGNED
from iltero_schemas.audit_package.read_package import ReadAuditPackage
from iltero_schemas.audit_package.readings import RecordReading, RunReading, no_statement_reasons, require_readings_of
from iltero_schemas.audit_package.record_facts import (
    accepted_stages,
    approvals_by_neither_a_starter_nor_an_author_count,
    approvals_kept,
    approvers,
    commit_review_outcome,
    deploy_job,
    deploy_window,
    distinct_approvals,
    independent_approval_count,
    independent_approver_accounts,
    project_exceptions_files,
    served_exceptions_used,
)
from iltero_schemas.models.common.accounts import CiStarterNamed
from iltero_schemas.models.common.run_list import ListedRun, month_label
from iltero_schemas.models.common.run_statement import RunStatement

if TYPE_CHECKING:
    from iltero_schemas.run_list.population import PackagePopulation

__all__ = ["Cell", "POPULATION_COLUMNS", "PopulationRow", "population_rows"]

# A cell of the table: text, a flag, a whole number, a list of text, or None, which is an empty cell.
Cell = str | bool | int | tuple[str, ...] | None


@dataclass(frozen=True)
class PopulationRow:
    """One row of the population table. A field that is None is an empty cell: it does not apply to the row, or the
    package does not say. A list field that is empty says the list was kept and holds nothing.

    The fields, in column order: the package's id and the digest of its statement, whether the package is signed
    (``true`` only when the package's signature verified when the table was made), the period it covers and the months
    of that period that were not checked against a run list, each as ``YYYY-MM:<reason>``
    (``month_not_ended_when_issued``, ``no_run_list_held`` or ``too_many_runs_to_list``; the list is empty when every
    month was checked), all the same on
    every row (a package issued again keeps its id, so the id alone does not name it); the run's id; whether the package
    holds its folder; how the run lists list it (``listed_with_an_end``, ``not_listed``, ``month_not_checked``); what
    became of its run statement (``verified``, ``refused``, ``missing``, ``none_issued``, ``not_in_package``), the
    reason, and the statement's digest; the reasons its folder does not hold; the run's activity, environment, whether
    the environment is production, when it opened and ended, and how and why it ended; the state of the storage of the
    run's kept files as the server froze it when the run opened (``attested``, ``not_attested`` or ``no_storage``) and,
    for ``not_attested``, the problem; what the run's settings say to do when the storage is not attested or no storage
    is connected (``run_refused`` or ``run_opened``), where that came from and the version of the policy that set it
    (empty for the server's default). When the state is not ``attested``, nothing shows that the storage for the run's
    kept files keeps files where they cannot be deleted before the retention period ends; the unit; what became of the
    unit's record (``checked``, ``record_not_read``, ``cited_files_not_held``, ``run_not_checked``,
    ``check_did_not_finish``, ``accepted_not_in_package``, ``no_record_accepted``), its digest and id, and the stages at
    which the run statement accepted a record of the unit; the trust level the verifier gave it, or ``not_assigned``,
    and the reason. A record has a trust level only when the run it is in is relied on (``RunReading.relied_on``).

    The storage columns are empty for a run known only from a run list and for a run whose statement is held but not
    relied on.

    A run that is not relied on has a row for each unit folder the package holds. When its folder is named by the run
    of its verified statement (``RunReading.statement_is_its_own``) it also has a row for each unit the statement names,
    with ``accepted_not_in_package`` or ``no_record_accepted`` as that statement's fact, not the reason the record was
    not checked. When its folder is named by another run, nothing of the statement gives a row.

    The next fields are what the record says of itself: its verdict, the reason for it and its evidence status; what it
    says of its approvals, how many distinct approvals there are, how many were independent, the accounts of the
    independent approvers, how many were by neither a starter nor an author, the approvers; the outcome of the commit
    review; the served exceptions that covered a failed result; and the digests of the project's exceptions files (empty
    when no stage ran scanners). They are filled only for a record the reader read and checked, and that had no
    problem; for any other record they are empty, and
    ``record_check`` and ``trust_level`` say why. The verifier's results for the approvers' identity
    (``approval_identity``) and for the commit review (``commit_review_check``) are not what the record says: they are
    filled for every record that was checked, also one that had a problem. ``record_id`` is the record's own word for
    its id, kept as an identifier, so it is filled for every record the reader could read, whatever the check gave.
    ``independent_approvals`` counts approvals, not people; ``independent_approver_accounts`` counts each account once.
    Both count independence from whoever started the run or the attempt only: whether an approver is an author of the
    change is in ``approvers``. ``approvals_by_neither_a_starter_nor_an_author`` counts the distinct approvals that are
    both ``independent`` and ``not_an_author``, so one approval passes both tests.
    An item of ``approvers`` is ``<provider>:<id> <independence> <authorship> <authority>`` for one approval, with
    ``authorship`` one of ``not_an_author``, ``author_permitted_by_policy`` or ``could_not_tell``; an id may hold
    spaces, so a reader splits an item from the right, three times.

    The last fields say where the change could have been deployed from: the CI system, its instance, the repository and
    its id, the commit, the CI run, its attempt, the job, who started the attempt, and the window in which the change
    could have been deployed, from the token the server issued the pre-deploy stage to the end of the run. The window
    is wide: the run statement signs no narrower time.
    """

    package_id: str
    package_statement_digest: str
    package_signed: bool
    period_start: str
    period_end: str
    months_not_checked: tuple[str, ...]
    run_id: str
    held_in_package: bool | None
    run_list_listing: str | None
    run_statement: str | None
    run_statement_reason: str | None
    run_statement_digest: str | None
    run_problems: tuple[str, ...] | None
    activity: str | None
    environment: str | None
    production: bool | None
    opened_at: str | None
    ended_at: str | None
    ending: str | None
    ending_reason: str | None
    kept_file_storage_when_opened: str | None
    kept_file_storage_problem_when_opened: str | None
    when_kept_file_storage_is_not_attested: str | None
    when_kept_file_storage_is_not_attested_source: str | None
    when_kept_file_storage_is_not_attested_policy_version: str | None
    unit: str
    record_check: str | None
    record_digest: str | None
    record_id: str | None
    accepted_stages: tuple[str, ...] | None
    trust_level: str | None
    trust_level_reason: str | None
    verdict: str | None
    verdict_reason: str | None
    evidence_status: str | None
    approvals_kept: str | None
    approvals: int | None
    independent_approvals: int | None
    independent_approver_accounts: tuple[str, ...] | None
    approvals_by_neither_a_starter_nor_an_author: int | None
    approvers: tuple[str, ...] | None
    approval_identity: str | None
    commit_review: str | None
    commit_review_check: str | None
    served_exceptions_used: tuple[str, ...] | None
    project_exceptions_files: tuple[str, ...] | None
    deploy_ci_system: str | None
    deploy_ci_instance: str | None
    deploy_repository: str | None
    deploy_repository_id: str | None
    deploy_commit: str | None
    deploy_ci_run_id: str | None
    deploy_ci_run_attempt: int | None
    deploy_ci_job_id: str | None
    deploy_attempt_started_by: str | None
    deploy_window_start: str | None
    deploy_window_end: str | None

    def cells(self) -> tuple[Cell, ...]:
        """The row's cells, in the order of ``POPULATION_COLUMNS``."""
        return tuple(getattr(self, column) for column in POPULATION_COLUMNS)


POPULATION_COLUMNS: Final[tuple[str, ...]] = tuple(field.name for field in fields(PopulationRow))


def _row(**given: Any) -> PopulationRow:
    """A row with the columns ``given`` and every other column empty; ``unit`` is empty unless given."""
    values: dict[str, Any] = {name: None for name in POPULATION_COLUMNS} | {"unit": ""} | given
    return PopulationRow(**values)


def _starter(job_started_by: Any) -> str:
    """Who started the CI run's attempt, as ``<provider>:<id>``, or the reason the server names no account."""
    if isinstance(job_started_by, CiStarterNamed):
        return f"{job_started_by.account.provider}:{job_started_by.account.id}"
    return str(job_started_by.outcome)


def _run_columns_of_listed(run: ListedRun) -> dict[str, Any]:
    end = run.end
    return {
        "activity": run.activity,
        "environment": run.environment,
        "production": run.production,
        "opened_at": run.opened_at,
        "ended_at": None if end is None else end.ended_at,
        "ending": None if end is None else end.ending,
        "ending_reason": None if end is None else end.ending_reason,
    }


def _run_columns_of_statement(statement: RunStatement) -> dict[str, Any]:
    run = statement.predicate.run
    storage = statement.predicate.kept_file_storage
    setting = statement.predicate.settings.when_kept_file_storage_is_not_attested
    return {
        "activity": run.activity,
        "environment": run.environment,
        "production": run.production,
        "opened_at": run.opened_at,
        "ended_at": run.ended_at,
        "ending": run.ending,
        "ending_reason": run.ending_reason,
        "kept_file_storage_when_opened": storage.state,
        "kept_file_storage_problem_when_opened": storage.problem,
        "when_kept_file_storage_is_not_attested": setting.value,
        "when_kept_file_storage_is_not_attested_source": setting.source,
        "when_kept_file_storage_is_not_attested_policy_version": setting.policy_version,
    }


def _listing(run_id: str, listed: Mapping[str, ListedRun], population: PackagePopulation) -> str:
    """How the run lists list a run the package holds a folder for, as the comparison of the package with them says."""
    if run_id in listed:
        return "listed_with_an_end"
    if run_id in population.packaged_runs_not_listed:
        return "not_listed"
    return "month_not_checked"


def _record_columns(reading: RecordReading) -> dict[str, Any]:
    """The columns a unit's record gives, from what the reader found in it. What the record says of itself is given
    only when the reader checked it and it had no problem (``RecordReading.claims``)."""
    found: dict[str, Any] = {
        "record_check": "checked" if reading.report is not None else reading.not_checked_because,
        "record_digest": reading.record_file_digest,
        "trust_level": NOT_ASSIGNED,
    }
    if reading.car is not None:
        found["record_id"] = reading.car.metadata.uuid
    if reading.report is not None:
        found |= {
            "trust_level": reading.report.trust_level.level,
            "trust_level_reason": reading.report.trust_level.reason,
            "approval_identity": str(reading.report.properties.approval_identity.state),
            "commit_review_check": str(reading.report.properties.commit_review.state),
        }
    car = reading.claims
    if car is None:
        return found
    found |= {
        "verdict": car.verdict.value,
        "verdict_reason": car.verdict.reason,
        "evidence_status": car.evidence_status.value,
        "approvals_kept": approvals_kept(car),
        "commit_review": commit_review_outcome(car),
        "project_exceptions_files": project_exceptions_files(car),
    }
    if found["approvals_kept"] == "kept":
        found |= {
            "approvals": len(distinct_approvals(car)),
            "independent_approvals": independent_approval_count(car),
            "independent_approver_accounts": independent_approver_accounts(car),
            "approvals_by_neither_a_starter_nor_an_author": approvals_by_neither_a_starter_nor_an_author_count(car),
            "approvers": approvers(car),
        }
    used = served_exceptions_used(car)
    found["served_exceptions_used"] = None if used is None else tuple(identifier for identifier, _ in used)
    return found


def _deploy_columns(statement: RunStatement | None, unit: str) -> dict[str, Any]:
    if statement is None:
        return {}
    found: dict[str, Any] = {}
    job, window = deploy_job(statement, unit), deploy_window(statement, unit)
    if job is not None:
        found |= {
            "deploy_ci_system": job.ci_provider,
            "deploy_ci_instance": job.ci_instance,
            "deploy_repository": job.repository,
            "deploy_repository_id": job.repository_id,
            "deploy_commit": job.commit,
            "deploy_ci_run_id": job.ci_run_id,
            "deploy_ci_run_attempt": job.ci_run_attempt,
            "deploy_ci_job_id": job.ci_job_id,
            "deploy_attempt_started_by": _starter(job.attempt_started_by),
        }
    if window is not None:
        found |= {"deploy_window_start": window[0], "deploy_window_end": window[1]}
    return found


def _unit_columns(reading: RunReading, unit: str) -> dict[str, Any]:
    """The columns of a unit's record, or why the run has none for the unit."""
    held = {each.unit: each for each in reading.records}.get(unit)
    if held is not None:
        return _record_columns(held)
    if reading.statement is None or not reading.statement_is_its_own or unit == "":
        return {}
    for subject in reading.statement.statement.subject:
        if subject.name == unit:
            return {"record_check": "accepted_not_in_package", "record_digest": subject.record_digest}
    return {"record_check": "no_record_accepted"}


def _packaged_rows(
    reading: RunReading,
    listed: Mapping[str, ListedRun],
    population: PackagePopulation,
    reasons: Mapping[str, str],
    package_columns: Mapping[str, Cell],
) -> list[PopulationRow]:
    statement = None if reading.statement is None else reading.statement.statement
    relied_on = statement if reading.relied_on else None
    run_id = reading.packaged.run_id
    if statement is not None:
        status = "verified"
    elif reading.statement_refusal:
        status = "refused"
    elif run_id in reasons:
        status = "none_issued"
    else:
        status = "missing"
    run_columns: dict[str, Any] = {
        **package_columns,
        "run_id": run_id,
        "held_in_package": True,
        "run_list_listing": _listing(run_id, listed, population),
        "run_statement": status,
        "run_statement_reason": reading.statement_refusal or reasons.get(run_id),
        "run_statement_digest": None if reading.statement is None else reading.statement.digest,
        "run_problems": tuple(sorted({problem.reason for problem in reading.problems})),
    }
    if relied_on is not None:
        run_columns |= _run_columns_of_statement(relied_on)
    elif run_id in listed:
        run_columns |= _run_columns_of_listed(listed[run_id])
    statement_units = statement.predicate.run.units if statement is not None and reading.statement_is_its_own else []
    units = {*reading.packaged.record_files, *statement_units}
    return [
        _row(
            **run_columns,
            unit=unit,
            **_unit_columns(reading, unit),
            accepted_stages=None if relied_on is None else accepted_stages(relied_on, unit),
            **_deploy_columns(relied_on, unit),
        )
        for unit in sorted(units) or [""]
    ]


def _listed_row(run: ListedRun, package_columns: Mapping[str, Cell]) -> PopulationRow:
    reason = None if run.end is None else run.end.no_statement_reason
    return _row(
        **package_columns,
        run_id=run.run_id,
        held_in_package=False,
        run_list_listing="listed_with_an_end",
        run_statement="none_issued" if reason is not None else "not_in_package",
        run_statement_reason=reason,
        **_run_columns_of_listed(run),
    )


def population_rows(
    package: ReadAuditPackage, runs: Sequence[RunReading], population: PackagePopulation
) -> tuple[PopulationRow, ...]:
    """The rows of the population table of the audit package ``package`` (signed or unsigned), sorted by run id and then
    unit, the empty unit first.

    When the package holds and lists no run, the table has one row that holds only the package's columns, with the run
    columns empty (``run_id`` is empty too), so the table still says which package it comes from and which months were
    not checked.

    ``runs`` are what the reader found in the package's run folders and ``population`` is what comparing the package
    with its run lists found (``run_list.package_population``; every month counts as not checked when the reader holds
    no run list). It raises ``RuntimeError`` when ``runs`` are not the package's run folders, run for run.
    """
    require_readings_of(package, runs)
    listed = {run.run_id: run for run in population.listed_ended_runs}
    reasons = no_statement_reasons(population)
    predicate = package.statement.predicate
    package_columns: dict[str, Cell] = {
        "package_id": predicate.package_id,
        "package_statement_digest": package.digest,
        "package_signed": package.signed,
        "period_start": predicate.period_start,
        "period_end": predicate.period_end,
        "months_not_checked": tuple(
            f"{month_label(each.month)}:{each.reason}" for each in population.months_not_checked
        ),
    }
    rows = [row for reading in runs for row in _packaged_rows(reading, listed, population, reasons, package_columns)]
    held = {reading.packaged.run_id for reading in runs}
    rows += [_listed_row(run, package_columns) for run in population.listed_ended_runs if run.run_id not in held]
    if not rows:
        # A package that holds and lists no run still says what it is, and which months were not checked.
        rows = [_row(**package_columns, run_id="")]
    return tuple(sorted(rows, key=lambda row: (row.run_id, row.unit)))
