"""How a stage's scanner report entry is tied to the files the stage kept: the report, its observations and the
plan they were read against. ``observations_problem`` returns the kept observations and plan, or what is wrong with
the entry; ``models.iac.scanner_results`` reports it as a problem of the record."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import CanonicalizationError, canonical_bytes, digest_of
from iltero_schemas.canonical.iac.plan import redacted_plan_digest_of_kept
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.redaction import redacted_value_counts
from iltero_schemas.models.common.scanners import ILTERO_CLI
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.common import Source
from iltero_schemas.models.iac.scanner_reports.readers import SCANNER_REPORT_READERS
from iltero_schemas.models.iac.tools.variants import PLAN_READERS

if TYPE_CHECKING:
    # Only for the type: the record's model imports the module that imports this one.
    from iltero_schemas.models.iac.stage_scanners import ScannerReport
    from iltero_schemas.models.iac.tool_names import IacTool

__all__ = [
    "UNREADABLE",
    "digest_or_none",
    "observations_problem",
    "observations_problem_of_tool",
    "redacted_plan_digest_or_none",
    "runtime_observations_problem",
]

# What reading a kept file the writer controls may raise; each is reported as a problem, never raised.
UNREADABLE = (ValueError, TypeError, AttributeError, KeyError, RecursionError, CanonicalizationError)


def digest_or_none(document: object) -> str | None:
    """The digest of ``document``, or None when it cannot be canonicalized."""
    try:
        return digest_of(document)
    except UNREADABLE:
        return None


def redacted_plan_digest_or_none(tool: IacTool, plan: dict[str, Any]) -> str | None:
    """The redacted plan digest of ``plan``, a kept redacted plan, or None when it cannot be canonicalized: the digest
    wraps the plan one level deeper than its own ``digest_or_none`` does."""
    try:
        return redacted_plan_digest_of_kept(tool, plan)
    except UNREADABLE:
        return None


def _named_observations(report: ScannerReport, files: KeptFiles) -> tuple[ScannerObservations | None, str | None]:
    """The observations ``report`` names, when they are given, are of that report and count what they hold, or what is
    wrong with them."""
    try:
        observed = ScannerObservations.model_validate(files.observations.get(report.observations))
    except ValidationError:
        return None, "names observations that are not given or are not observations"
    named = (
        report.tool,
        report.tool_version,
        report.ran_by,
        report.configuration_digest,
        report.report_digest,
        report.input_kinds,
    )
    if (
        observed.tool,
        observed.tool_version,
        observed.ran_by,
        observed.configuration_digest,
        observed.report_digest,
        observed.input_kinds,
    ) != named:
        return None, "names observations of another report"
    counts = (
        report.results_read,
        report.malformed_results,
        report.redacted_results,
        report.results_about_other_inputs,
        report.written_configuration_results,
        report.tool_parsing_errors,
        report.results_not_listed,
    )
    held = (
        len(observed.results),
        observed.malformed_results,
        observed.redacted_results,
        observed.results_about_other_inputs,
        observed.written_configuration_results,
        observed.tool_parsing_errors,
        observed.results_not_listed,
    )
    if held != counts:
        return None, "does not count what its observations hold"
    return observed, None


def _kept_report(report: ScannerReport, files: KeptFiles, mapped_checks: list[str]) -> tuple[object, str | None]:
    """The report ``report`` names as its stage kept it, or what is wrong with it: it is given, is its digest's file,
    keeps no more of its scanner's report than the contract keeps when read against ``mapped_checks``, and counts the
    values redaction hid."""
    document = files.reports.get(report.report_digest)
    if document is None or digest_or_none(document) != report.report_digest:
        return None, "names a report that is not given"
    try:
        whole = canonical_bytes(SCANNER_REPORT_READERS[report.tool].keep(document, mapped_checks)) != canonical_bytes(
            document
        )
    except UNREADABLE:
        whole = True
    if whole:
        return None, "keeps more of its scanner's report than the contract keeps"
    if redacted_value_counts(document) != report.redacted_values:
        return None, "does not count, for each reason, the redacted values the report the stage kept holds"
    return document, None


def _read_again(
    observed: ScannerObservations, document: object, read_against: list[str], *, of_the_plan: bool
) -> str | None:
    """What is wrong with ``observed`` when ``document``, its report, is read again against ``read_against`` (the
    resource addresses of the plan, or the checks the scanner checks mapping names), or None."""
    source = Source(
        observed.report_digest,
        observed.kept_plan_digest,
        observed.rules_digest,
        observed.configuration_digest,
        observed.ran_by,
        observed.input_kinds[0] if observed.ran_by == ILTERO_CLI else None,
    )
    try:
        rebuilt = SCANNER_REPORT_READERS[observed.tool].read(document, read_against, source)
    except UNREADABLE:
        return "names a report its reader cannot read"
    if rebuilt != observed:
        return (
            "names observations that are not the ones its report and plan give"
            if of_the_plan
            else "names observations that are not the ones its report gives"
        )
    return None


def observations_problem(
    report: ScannerReport, files: KeptFiles, register: frozenset[str]
) -> tuple[ScannerObservations | None, dict[str, Any] | None, str | None]:
    """The report's kept observations and the Terraform plan they were read against, or what is wrong with them."""
    return observations_problem_of_tool("terraform", report, files, register)


def observations_problem_of_tool(
    tool: IacTool, report: ScannerReport, files: KeptFiles, register: frozenset[str]
) -> tuple[ScannerObservations | None, dict[str, Any] | None, str | None]:
    """The report's kept observations and the plan of ``tool`` they were read against, or what is wrong with them."""
    observed, problem = _named_observations(report, files)
    if observed is None:
        return None, None, problem
    if observed.kept_plan_digest is None:
        return None, None, "names observations of resources as deployed, which a stage that scans a plan does not read"
    plan = files.plans.get(observed.kept_plan_digest)
    if observed.kept_plan_digest in register and plan is None:
        return None, None, "names observations of a plan that is not given"
    if (
        observed.kept_plan_digest not in register
        or not isinstance(plan, dict)
        or digest_or_none(plan) != observed.kept_plan_digest
    ):
        return None, None, "names observations of a plan other than the one the stage kept"
    document, problem = _kept_report(report, files, [])
    if problem is not None:
        return None, None, problem
    problem = _read_again(observed, document, PLAN_READERS[tool].resource_addresses(plan), of_the_plan=True)
    return (None, None, problem) if problem is not None else (observed, plan, None)


def runtime_observations_problem(
    report: ScannerReport, files: KeptFiles, mapped_checks: list[str]
) -> tuple[ScannerObservations | None, object, str | None]:
    """The report's kept observations and the report as the stage kept it, or what is wrong with them, for a stage
    that reads the resources as deployed: the report is read against the checks ``mapped_checks`` names, which its
    kept form holds in full and no others, and the observations name no plan."""
    observed, problem = _named_observations(report, files)
    if observed is None:
        return None, None, problem
    if observed.kept_plan_digest is not None:
        return None, None, "names observations of a plan, which a stage that reads the resources as deployed does not"
    document, problem = _kept_report(report, files, mapped_checks)
    if problem is not None:
        return None, None, problem
    problem = _read_again(observed, document, mapped_checks, of_the_plan=False)
    return (None, None, problem) if problem is not None else (observed, document, None)
