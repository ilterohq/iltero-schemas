"""The shape of the display words file (``words.json``): the words every report shows for the codes the contract
defines.

A sentence is a ``Text``: the words, and the named placeholders, such as ``{approver}``, it allows. A tone is a meaning
(``positive``, ``negative``, ``caution``, ``neutral``), never a colour; an icon is a name a display draws its own way;
``plain`` is the form a terminal with no colour and no icons prints, in printable ASCII: a mark for the icon, a space,
and the word.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.display_text import ShortText, Text, Word
from iltero_schemas.models.common.period_report_words import PeriodReportWords
from iltero_schemas.models.common.verification_states import VerificationState

__all__ = [
    "AlwaysShown",
    "AssertionOriginWords",
    "AuditPackageWords",
    "DISPLAY_ONLY_AGE_LIMIT_KEYS",
    "DisplayWords",
    "ExternalImageScanNotes",
    "KeptFileStorageNotAttestedNotes",
    "NOT_SHOWN_SOURCE",
    "NotAllFindingsListedNotes",
    "Notes",
    "PROCESS_OUTCOME_REASONS",
    "PlaceholderWords",
    "ProcessOutcome",
    "ProcessOutcomeWords",
    "PropertyResultWords",
    "PropertyWords",
    "ReasonGroup",
    "RunListWords",
    "ScanNamesAnotherImageNotes",
    "StatusReason",
    "THIS_RUN_SOURCE",
    "TrustLevelWords",
    "UnsignedAuditPackageWords",
    "VULNERABILITY_DATABASE_CHANGED_DURING_SCAN",
    "VerdictWords",
    "VulnerabilityDatabaseAgeNotes",
]

# The outcomes of the CLI's process that no record holds: ``stopped``, a stage that stopped before it could judge the
# change (a usage, input, integrity or connection problem).
ProcessOutcome = Literal["stopped"]
# Why the CLI's process stopped a stage, by outcome: ``vulnerability_database_changed_during_scan``, the vulnerability
# database folder changed while a scanner ran, so the stage stops and writes no record.
VULNERABILITY_DATABASE_CHANGED_DURING_SCAN = "vulnerability_database_changed_during_scan"
PROCESS_OUTCOME_REASONS: Mapping[str, frozenset[str]] = MappingProxyType(
    {"stopped": frozenset({VULNERABILITY_DATABASE_CHANGED_DURING_SCAN})}
)


class AlwaysShown(StrictModel):
    """The sentences every report shows, whatever the record says."""

    compliance: Text
    """The sentence every report shows about compliance, whatever the record says."""


class ReasonGroup(StrictModel):
    """A group of status reasons a display may show as one sentence; the exact reason stays in the data."""

    label: ShortText
    """The short label for the group of reasons."""
    sentence: Text
    """The sentence a display may show for the whole group."""


class StatusReason(StrictModel):
    """One reason a result has its status: the group it reads in, if any, and its own sentence."""

    group: str | None
    """The key of the reason group the reason reads in, such as ``hidden``; null when it belongs to none."""
    sentence: Text
    """The sentence that says why the result has its status."""


class VerdictWords(Word):
    """A verdict's words, and a sentence for each reason it may give."""

    reasons: dict[str, Text]
    """The sentence for each reason the verdict may give, by reason, such as ``not_evaluated``."""


class ProcessOutcomeWords(Word):
    """An outcome of the CLI's process, and a sentence with its next step for each reason it is given."""

    reasons: dict[str, Text]
    """The sentence, with its next step, for each reason the outcome is given, by reason."""


# The keys of the age limit sentences beside the server's sources (``setting_sources.SettingSource``), which only a
# display gives: ``this_run``, a limit a run the Iltero CLI opened was given; ``source_not_shown``, a tracked run's
# limit whose source no verified run statement that agrees with the record shows. A run given no limit has no limit
# sentence: the status reason ``vulnerability_database_age_limit_not_set`` says so beside the same checks.
THIS_RUN_SOURCE = "this_run"
NOT_SHOWN_SOURCE = "source_not_shown"
DISPLAY_ONLY_AGE_LIMIT_KEYS = frozenset({THIS_RUN_SOURCE, NOT_SHOWN_SOURCE})


class VulnerabilityDatabaseAgeNotes(StrictModel):
    """How old the oldest vulnerability database a stage's scans matched against was at the stage's reference time
    (``age``, counting only the databases whose age the scan outcome rules measure), then ``limit``'s sentence for where
    the stage's age limit came from (one of the server's sources, ``server_default``, ``build_policy`` or
    ``environment_policy``, or one only a display gives, ``this_run`` or ``source_not_shown``), then
    ``downloaded_from_a_mirror`` for each database the server served from a mirror the organization declared."""

    age: Text
    """The sentence saying how old the oldest vulnerability database the stage's scans matched against was at the
    stage's reference time."""
    limit: dict[str, Text]
    """The sentence for where the stage's age limit for vulnerability databases came from, by source, such as
    ``environment_policy``; ``this_run`` for a limit given to a local run, ``source_not_shown`` for a tracked run's
    limit whose source no verified run statement that agrees with the record shows."""
    downloaded_from_a_mirror: Text
    """The sentence shown for each database the server served from a mirror the organization declared."""


class ScanNamesAnotherImageNotes(StrictModel):
    """Beside a scan whose reason is ``scan_names_another_image``: ``manifest`` when the kept files name another
    platform image's digest (Grype's report or package list, or Trivy's kept manifest), ``configuration`` when a Trivy
    report names another image configuration than the platform image's kept manifest."""

    manifest: Text
    """The sentence shown when the kept files name the digest of another platform image than the scanned one."""
    configuration: Text
    """The sentence shown when a Trivy report names another image configuration than the platform image's kept
    manifest."""


class NotAllFindingsListedNotes(StrictModel):
    """Beside a failed vulnerability check whose finding lines cannot explain it alone: ``findings_not_read`` when the
    findings of one or more platform images could not be read (the part ``vulnerability_findings``, or a platform image
    in it, holds an unknown marker), so their findings are not listed; ``too_many_to_list`` when an exception covers
    every finding the check fails on but the failure was too large for the record to name as excepted: more findings
    than one scanner report may hold, or more than a quarter of the most bytes a record may hold."""

    findings_not_read: Text
    """The sentence shown when the findings of one or more platform images could not be read, so they are not listed."""
    too_many_to_list: Text
    """The sentence shown when an exception covers every finding the check fails on but the failure was too large for
    the record to name as excepted."""


class ExternalImageScanNotes(StrictModel):
    """Beside the vulnerability checks of an image deploy that read the scan run of an accepted external image:
    ``scan_run``, which run it was, who ran it, how many scan runs the server counted of the digest and the digest of
    the list of their ids; ``scan_age``, when it was made and how old it is at the check, which sits beside the age of
    the oldest vulnerability database (``vulnerability_database_age.age``); ``database``, one sentence for each database
    its scans matched against."""

    scan_run: Text
    """The sentence saying which scan run was read, who ran it, how many scan runs the server counted for the image's
    digest, and the digest of the list of their ids."""
    scan_age: Text
    """The sentence saying when the scan was made and how old it is at the check."""
    database: Text
    """The sentence given for each database the scans matched against."""


class PlaceholderWords(StrictModel):
    """The words a display puts in a placeholder the record holds no value for: ``platform_not_named``, for
    ``{platform}`` when the image index names no platform for the platform image, or the image was pushed as a single
    manifest; ``version_not_stated``, for ``{installed_version}`` when the scanner wrote none."""

    platform_not_named: ShortText
    """The words shown for ``{platform}`` when the image index names no platform for the platform image, or the image
    was pushed as a single manifest."""
    version_not_stated: ShortText
    """The words shown for ``{installed_version}`` when the scanner wrote no installed version."""


class KeptFileStorageNotAttestedNotes(StrictModel):
    """Beside a run for which nothing shows that the storage for its kept files keeps files where they cannot be deleted
    before the retention period ends, because that storage was not attested or the organization had connected none:
    ``no_storage`` when none was connected, otherwise ``not_attested`` with the sentence for the problem the server
    froze when the run opened."""

    no_storage: Text
    """The sentence shown when the organization had connected no storage for the run's kept files."""
    not_attested: dict[str, Text]
    """The sentence shown when the storage was connected but not attested, by the problem the server froze, such as
    ``never_attested``."""


class Notes(StrictModel):
    """The notes a report adds to a result or a gate, each a sentence of its own.

    ``served_exception``: a failed result an exception the server served covers. ``project_exception``: one an
    exception of the project's own file covers, whose approver nothing checks. ``suppressed_in_source_excepted`` and
    ``suppressed_in_source_not_excepted``: a scanner check the source suppressed, covered by a project's exception or by
    none. ``no_exception_in_force``: a failed result an exception was about, by why it did not cover it.
    ``every_failure_excepted``: every failure was excepted, so the gate let the pipeline go on.
    ``advisory_let_through``: shown only when advisory mode let a result not met or undecided through.
    ``incomplete_stopped``: an incomplete verdict stops the pipeline even in advisory mode.
    ``vulnerability_gap_from_the_build``: at an image deploy, beside a vulnerability scan's reason that comes from the
    build's scans, which is every reason but the two of the deploy's own database age limit.
    ``vulnerability_finding_not_excepted`` and ``vulnerability_finding_excepted``: at an image deploy, one line for each
    finding a failed vulnerability check fails on, those no exception covers first, each followed by the
    ``no_exception_in_force`` note about it, if any. ``vulnerability_database_age``: beside the vulnerability checks of
    every stage whose scans matched against databases. ``vulnerability_findings_not_all_listed``: beside a failed
    vulnerability check that can show only the lines of the findings an exception covers.
    ``scan_names_another_image``: beside a scan of another image.
    ``scanner_settings_not_checked``: beside the vulnerability checks, for each kept report a pipeline ran that does not
    show the settings it ran with. ``external_image_not_scanned``: at an image deploy of an image accepted by its digest
    in place of an accepted build whose acceptance names no scan run, it leads the notes, with the remedy.
    ``external_image_scanned`` and ``external_image_scan``: at one whose acceptance names a scan run, what a scan shows
    and which run the vulnerability checks read. ``kept_file_storage_not_attested``: beside a run for which nothing
    shows that the storage for its kept files keeps files where they cannot be deleted before the retention period ends,
    with why.
    """

    served_exception: Text
    """The note for a failed result that an exception the server served covers."""
    project_exception: Text
    """The note for a failed result covered by an exception in the project's own file, whose approver nothing checks."""
    suppressed_in_source_excepted: Text
    """The note for a scanner check suppressed in the source that a project exception covers."""
    suppressed_in_source_not_excepted: Text
    """The note for a scanner check suppressed in the source that no exception covers."""
    no_exception_in_force: dict[str, Text]
    """The note for a failed result an exception was about but did not cover, by the reason it did not."""
    every_failure_excepted: Text
    """The note shown when every failure was excepted, so the gate let the pipeline go on."""
    advisory_let_through: Text
    """The note shown when advisory mode let a result that is not met or undecided through."""
    incomplete_stopped: Text
    """The note shown when an incomplete verdict stops the pipeline even in advisory mode."""
    vulnerability_gap_from_the_build: Text
    """The note shown at an image deploy beside a vulnerability scan reason that comes from the build's scans."""
    vulnerability_finding_not_excepted: Text
    """The line shown at an image deploy for each finding a failed vulnerability check fails on that no exception
    covers."""
    vulnerability_finding_excepted: Text
    """The line shown at an image deploy for each finding a failed vulnerability check fails on that an exception
    covers."""
    vulnerability_database_age: VulnerabilityDatabaseAgeNotes
    """The notes about the age of the vulnerability databases a stage's scans matched against."""
    vulnerability_findings_not_all_listed: NotAllFindingsListedNotes
    """The notes shown beside a failed vulnerability check that cannot list all its findings."""
    scan_names_another_image: ScanNamesAnotherImageNotes
    """The notes shown beside a scan that names another image than the one checked."""
    scanner_settings_not_checked: Text
    """The note shown beside the vulnerability checks for each kept report, of a scanner a pipeline ran, that does
    not show the settings the scanner ran with."""
    external_image_not_scanned: Text
    """The note shown at an image deploy of an external image accepted by its digest whose acceptance names no scan
    run, with the remedy."""
    external_image_scanned: Text
    """The note shown at an image deploy of an external image whose acceptance names a scan run, saying what a scan
    shows."""
    external_image_scan: ExternalImageScanNotes
    """The notes saying which scan run of an accepted external image the vulnerability checks read."""
    kept_file_storage_not_attested: KeptFileStorageNotAttestedNotes
    """The notes saying that nothing shows the storage for a run's kept files keeps files where they cannot be deleted
    before the retention period ends, and why."""


class TrustLevelWords(StrictModel):
    """A trust level's label, and a sentence for each reason a verifier gives it."""

    label: ShortText
    """The label shown for the trust level."""
    reasons: dict[str, Text]
    """The sentence for each reason a verifier gives the trust level, by reason code."""


class AssertionOriginWords(StrictModel):
    """A label for whose an assertion is, by its origin, such as ``project_files``, and the sentence that says what it
    means."""

    label: ShortText
    """The label shown for where an assertion comes from, such as "The project's own"."""
    sentence: Text
    """The sentence that says what the assertion's origin means."""


class PropertyResultWords(StrictModel):
    """The sentence for one result of a property: its state and its reason (null for a result with none)."""

    state: VerificationState
    """The verification state of the result, such as ``verified`` or ``failed``."""
    reason: str | None
    """The reason code of the result; null for a result with none."""
    sentence: Text
    """The sentence shown for the result."""


class PropertyWords(StrictModel):
    """A property's label, and the sentence for each result a verifier gives it."""

    label: ShortText
    """The label shown for the property."""
    results: list[PropertyResultWords]
    """The sentence for each result a verifier gives the property, each result once."""

    @model_validator(mode="after")
    def _each_result_once(self) -> PropertyWords:
        keys = [(result.state, result.reason) for result in self.results]
        if len(set(keys)) != len(keys):
            raise ValueError("a property gives each of its results one sentence")
        return self


class AuditPackageWords(StrictModel):
    """The sentences a reader prints when it verifies an audit package: the runs the package holds and the files their
    records cite.

    ``checks``: what verifying checks. ``does_not_show``: what it does not show, one sentence each, printed after
    ``checks``. ``record_with_its_cited_files``: a record whose cited files are all in the package.
    ``record_without_its_cited_files``: a record whose cited files are not, with the placeholders ``unit``, ``files``
    (each file as its path, digest and size, separated by commas) and ``record_verify_command`` (the command of the
    reader's own tool that verifies a record with its run statement: the contract names none).
    ``record_that_differs_without_its_cited_files``: the same, for a record that also differs from its run statement
    (the differences are printed before it), with the same placeholders. ``signed_by``: who signed the package, with the
    placeholders of the file's top-level ``signed_by`` sentences, by the trust file that lists the key.
    ``given_files_not_used``: the files given beside the package that nothing in it uses, with the placeholder
    ``files``. ``given_files_not_used_count``: the same, as a count when a reader does not list them, with ``count``.
    ``replaced_package``: for a package that replaces another, by the reason the server gave, with the
    placeholders ``replaced_digest`` and ``replaced_key_id``. ``no_run``: a package that holds no run.
    ``server_file``: printed after each file the server added. ``population_checked``: the months whose run list the
    package's runs were compared with, both ways, with the placeholder ``months``. ``population_not_checked``: for
    each month that was not, by why (``no_run_list_held``, ``too_many_runs_to_list`` or
    ``month_not_ended_when_issued``), with ``month``; ``month_not_ended_when_issued`` also takes ``issued_at``.
    ``run_without_a_statement``: a run a run list lists as ended in the period with no run statement, with ``run_id``,
    ``ended_at`` and ``reason``, the sentence of ``run_list.no_statement_reasons``. ``runs_open_after_the_period``:
    how many runs of the period's last month were open when the period ended or ended after it, with ``count`` and
    ``month``.
    """

    checks: Text
    """The sentence saying what verifying an audit package checks."""
    does_not_show: list[Text]
    """The sentences saying what verifying does not show, one each, printed after the checks sentence."""
    record_with_its_cited_files: Text
    """The sentence for a record whose cited files are all in the package."""
    record_without_its_cited_files: Text
    """The sentence for a record whose cited files are not all in the package, with the placeholders ``{unit}``,
    ``{files}`` (each file as its path, digest and size) and ``{record_verify_command}`` (the reader's own command
    that verifies a record with its run statement)."""
    record_that_differs_without_its_cited_files: Text
    """The sentence for a record that differs from its run statement and whose cited files are not all in the
    package, with the placeholders ``{unit}``, ``{files}`` and ``{record_verify_command}``."""
    given_files_not_used: Text
    """The sentence naming the files given beside the package that nothing in it uses, with the placeholder
    ``{files}``."""
    given_files_not_used_count: Text
    """The sentence giving how many files given beside the package no record in it cites, with the placeholder
    ``{count}``."""
    signed_by: dict[str, Text]
    """The sentence saying who signed the package, by the trust file that lists the key: ``iltero``, the file
    the contract package ships; ``operator``, an operator's own file."""
    replaced_package: dict[str, Text]
    """The sentence for a package that replaces another, by the reason the server gave, such as ``rebuilt``, with
    the placeholders ``{replaced_digest}`` and ``{replaced_key_id}``."""
    no_run: Text
    """The sentence for a package that holds no run."""
    server_file: Text
    """The sentence printed after each file the server added."""
    population_checked: Text
    """The sentence naming the months whose run list the package's runs were compared with, both ways, with the
    placeholder ``{months}``."""
    population_not_checked: dict[str, Text]
    """The sentence for a month whose run list the package's runs were not compared with, by why:
    ``no_run_list_held``, ``too_many_runs_to_list`` or ``month_not_ended_when_issued``; with the placeholder
    ``{month}``, and ``{issued_at}`` for the last."""
    run_without_a_statement: Text
    """The sentence for a run a run list says ended in the period but that has no run statement, with the
    placeholders ``{run_id}``, ``{ended_at}`` and ``{reason}``."""
    runs_open_after_the_period: Text
    """The sentence saying how many runs of the period's last month were still open when the period ended, or ended
    after it, with the placeholders ``{count}`` and ``{month}``."""


class UnsignedAuditPackageWords(StrictModel):
    """The sentences a reader prints when it reads an unsigned audit package, in place of ``audit_package.checks`` and
    ``audit_package.signed_by``, which are never shown for it.

    ``not_signed``: what the reader says first, with the placeholders ``package_id`` and ``issued_at``. ``checks``: what
    reading checks. ``does_not_show``: what it does not show, one sentence each, printed after ``checks``.
    """

    not_signed: Text
    """The sentence saying the package is not signed, with the placeholders ``{package_id}`` and ``{issued_at}``."""
    checks: Text
    """The sentence saying what reading an unsigned audit package checks."""
    does_not_show: list[Text]
    """The sentences saying what an unsigned audit package does not show, one each, printed after the checks
    sentence."""


class RunListWords(StrictModel):
    """The sentences a reader prints when it verifies run lists.

    ``checks``: what verifying checks. ``does_not_show``: what it does not show, one sentence each, printed after
    ``checks``. ``problems``: one sentence for each code of the chain, statement, record and audit package problems and
    of the note ``statement_decided_after_the_cut``. ``no_statement_reasons``: one sentence for why a run that ended has
    no run statement. ``open_at_the_period_end``: a run listed with no end. ``too_many_runs_to_list``: a month whose run
    list names no runs, with the placeholder ``run_count``. ``signed_by``: who signed the run list, with the
    placeholders of the file's top-level ``signed_by`` sentences, by the trust file that lists the key.
    ``replaced_run_list``: for a run list that replaces another, by the reason the server gave, with the placeholders
    ``replaced_digest`` and ``replaced_key_id``. ``first_run_list``: a run list that names no previous one.
    """

    checks: Text
    """The sentence saying what verifying run lists checks."""
    does_not_show: list[Text]
    """The sentences saying what verifying does not show, one each, printed after the checks sentence."""
    problems: dict[str, Text]
    """The sentence for each problem code found in verifying the chain of run lists, a run statement, a record or an
    audit package, and for the note ``statement_decided_after_the_cut``, by code."""
    no_statement_reasons: dict[str, Text]
    """The sentence for why a run that ended has no run statement, by reason."""
    open_at_the_period_end: Text
    """The sentence for a run listed with no end."""
    too_many_runs_to_list: Text
    """The sentence for a month whose run list names no runs because there were too many, with the placeholder
    ``{run_count}``."""
    signed_by: dict[str, Text]
    """The sentence saying who signed the run list, by the trust file that lists the key: ``iltero``, the file
    the contract package ships; ``operator``, an operator's own file."""
    replaced_run_list: dict[str, Text]
    """The sentence for a run list that replaces another, by the reason the server gave, such as
    ``signing_key_revoked``, with the placeholders ``{replaced_digest}`` and ``{replaced_key_id}``."""
    first_run_list: Text
    """The sentence for a run list that names no previous one."""


class DisplayWords(StrictModel):
    """The display words file's shape. That it has exactly one entry for each code the contract defines, and none extra,
    is a separate check the contract package applies when it reads the file."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """Always ``iltero.com/v1``, the version of the document format; written under the key ``apiVersion``."""
    kind: Literal["DisplayWords"]
    """Always ``DisplayWords``, which tells this document apart from the other kinds."""
    always_shown: AlwaysShown
    """The sentences a report shows whatever the record says, such as the one about compliance."""
    result_statuses: dict[str, Word]
    """The words for each result status, by status, such as ``pass``."""
    status_reason_groups: dict[str, ReasonGroup]
    """The groups of status reasons a display may show as one sentence, by group, such as ``hidden``."""
    status_reasons: dict[str, dict[str, StatusReason]]
    """The sentence for each reason a result has its status, by status and then by reason."""
    verdicts: dict[str, VerdictWords]
    """The words for each verdict, by verdict, such as ``met``."""
    notes: Notes
    """The notes a report adds to a result or a gate."""
    trust_levels: dict[str, TrustLevelWords]
    """The words for each trust level, by level: ``policy_enforced`` and ``self_attested``."""
    signed_by: dict[str, Text]
    """The sentence saying who signed a run statement, by the trust file that lists the key: ``iltero``, the file
    the contract package ships; ``operator``, an operator's own file."""
    assertion_origins: dict[str, AssertionOriginWords]
    """The words for each origin of an assertion, by origin, such as ``project_files``."""
    reissued_run_statement: dict[str, Text]
    """Beside a run statement that verified and replaces another, why the server re-issued it, by reason."""
    run_ending_reasons: dict[str, Text]
    """The sentence for why the server ended a run, by reason, such as ``completed`` or ``idle``."""
    scanner_results_counted: dict[str, Text]
    """Beside an accepted record, what the run statement says of its scanner results, by value, such as ``counted``."""
    refused_record_reasons: dict[str, Text]
    """Why the server refused a record, by each reason the contract names; show a server's own reason by its code."""
    latest_attempt_states: dict[str, Text]
    """The sentence for each state in which the server read the latest attempt of the run's CI run, by state, such as
    ``succeeded``; every sentence but the one for ``not_read`` holds ``{read_at}``."""
    latest_attempt_not_read_because: dict[str, Text]
    """Beside the ``not_read`` state, the sentence for why the server read nothing, by reason, such as
    ``ci_system_not_asked``."""
    placeholder_words: PlaceholderWords
    """The words a display puts in a placeholder the record holds no value for."""
    verification_states: dict[str, Word]
    """The words for each verification state, by state, such as ``verified``."""
    evidence_statuses: dict[str, Word]
    """The words for whether the evidence behind a verdict is whole or has gaps, by status: ``whole`` and
    ``has_gaps``."""
    verification_properties: dict[str, PropertyWords]
    """The words for each property a verifier checks, by property."""
    process_outcomes: dict[str, ProcessOutcomeWords]
    """The words for each outcome of the Iltero CLI's process that no record holds, by outcome, such as
    ``stopped``."""
    audit_package: AuditPackageWords
    """The sentences printed when verifying an audit package."""
    unsigned_audit_package: UnsignedAuditPackageWords
    """The sentences printed when reading an unsigned audit package."""
    run_list: RunListWords
    """The sentences printed when verifying run lists."""
    period_report: PeriodReportWords
    """The sentences printed for a period report."""
