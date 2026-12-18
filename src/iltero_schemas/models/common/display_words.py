"""The shape of the display words file (``words.json``): the words every report shows for the codes the contract
defines.

A sentence is a ``Text``: the words, and the named placeholders, such as ``{approver}``, it allows. A tone is a meaning
(``positive``, ``negative``, ``caution``, ``neutral``), never a colour; an icon is a name a display draws its own way;
``plain`` is the form a terminal with no colour and no icons prints, in printable ASCII: a mark for the icon, a space,
and the word.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import plain_text
from iltero_schemas.models.common.verification_states import VerificationState

__all__ = [
    "AlwaysShown",
    "AssertionOriginWords",
    "AuditPackageWords",
    "DISPLAY_ONLY_AGE_LIMIT_KEYS",
    "DisplayWords",
    "ExternalImageScanNotes",
    "Icon",
    "MAX_TEXT_LENGTH",
    "MAX_WORD_LENGTH",
    "NOT_SHOWN_SOURCE",
    "NotAllFindingsListedNotes",
    "Notes",
    "PLACEHOLDER",
    "PLACEHOLDER_NAME",
    "PROCESS_OUTCOME_REASONS",
    "PlaceholderWords",
    "ProcessOutcome",
    "ProcessOutcomeWords",
    "PropertyResultWords",
    "PropertyWords",
    "ReasonGroup",
    "RunListWords",
    "ScanNamesAnotherImageNotes",
    "ShortText",
    "StatusReason",
    "THIS_RUN_SOURCE",
    "Text",
    "Tone",
    "TrustLevelWords",
    "VULNERABILITY_DATABASE_CHANGED_DURING_SCAN",
    "VerdictWords",
    "VulnerabilityDatabaseAgeNotes",
    "Word",
]

# A placeholder is a name in braces, in lower case with underscores, such as ``{approver}``.
PLACEHOLDER_NAME = "[a-z][a-z0-9_]*"
PLACEHOLDER = re.compile(rf"\{{({PLACEHOLDER_NAME})\}}")
# Longer than any sentence the file holds, and short enough to read on one screen.
MAX_TEXT_LENGTH = 512
# Longer than any word or label the file holds.
MAX_WORD_LENGTH = 64
# The outcomes of the CLI's process that no record holds: ``stopped``, a stage that stopped before it could judge the
# change (a usage, input, integrity or connection problem).
ProcessOutcome = Literal["stopped"]
# Why the CLI's process stopped a stage, by outcome: ``vulnerability_database_changed_during_scan``, the vulnerability
# database folder changed while a scanner ran, so the stage stops and writes no record.
VULNERABILITY_DATABASE_CHANGED_DURING_SCAN = "vulnerability_database_changed_during_scan"
PROCESS_OUTCOME_REASONS: Mapping[str, frozenset[str]] = MappingProxyType(
    {"stopped": frozenset({VULNERABILITY_DATABASE_CHANGED_DURING_SCAN})}
)
Tone = Literal["positive", "negative", "caution", "neutral"]
Icon = Literal["check", "cross", "dash", "question", "circle", "warning", "info", "stop"]
_PRINTABLE_ASCII = re.compile(r"[ -~]+")

ShortText = Annotated[str, Field(min_length=1, max_length=MAX_WORD_LENGTH), AfterValidator(plain_text)]


def _printable_ascii(value: str) -> str:
    if not _PRINTABLE_ASCII.fullmatch(value):
        raise ValueError("a plain form holds printable ASCII only")
    return value


class Text(StrictModel):
    """A sentence, and the placeholders it allows, each a name in braces it holds, sorted, each once."""

    text: Annotated[str, Field(min_length=1, max_length=MAX_TEXT_LENGTH), AfterValidator(plain_text)]
    placeholders: list[Annotated[str, Field(pattern=f"^{PLACEHOLDER_NAME}$")]]

    @model_validator(mode="after")
    def _placeholders_listed(self) -> Text:
        if not sorted_unique(self.placeholders):
            raise ValueError("a sentence lists its placeholders sorted, each once")
        outside = PLACEHOLDER.sub("", self.text)
        if "{" in outside or "}" in outside:
            raise ValueError("a sentence holds a brace only around a placeholder name")
        if set(PLACEHOLDER.findall(self.text)) != set(self.placeholders):
            raise ValueError("a sentence lists exactly the placeholders it holds")
        return self


class Word(StrictModel):
    """How a display shows one code: its word, its plain form, its tone and icon, and the sentence that says what it
    means."""

    word: ShortText
    plain: Annotated[ShortText, AfterValidator(_printable_ascii)]
    tone: Tone
    icon: Icon
    sentence: Text

    @model_validator(mode="after")
    def _plain_ends_with_the_word(self) -> Word:
        if not self.plain.endswith(f" {self.word}"):
            raise ValueError("a plain form is a mark for its icon, a space, and the word")
        return self


class AlwaysShown(StrictModel):
    """The sentences every report shows, whatever the record says."""

    compliance: Text


class ReasonGroup(StrictModel):
    """A group of status reasons a display may show as one sentence; the exact reason stays in the data."""

    label: ShortText
    sentence: Text


class StatusReason(StrictModel):
    """One reason a result has its status: the group it reads in, if any, and its own sentence."""

    group: str | None
    sentence: Text


class VerdictWords(Word):
    """A verdict's words, and a sentence for each reason it may give."""

    reasons: dict[str, Text]


class ProcessOutcomeWords(Word):
    """An outcome of the CLI's process, and a sentence with its next step for each reason it is given."""

    reasons: dict[str, Text]


# The keys of the age limit sentences beside the server's sources (``setting_sources.SettingSource``), which only a
# display gives: ``this_run``, a limit a run the Iltero CLI opened was given; ``source_not_shown``, a tracked run's
# limit whose source no verified run statement that agrees with the record shows. A run given no limit has no limit
# sentence: the status reason ``vulnerability_database_age_limit_not_set`` says so beside the same checks.
THIS_RUN_SOURCE = "this_run"
NOT_SHOWN_SOURCE = "source_not_shown"
DISPLAY_ONLY_AGE_LIMIT_KEYS = frozenset({THIS_RUN_SOURCE, NOT_SHOWN_SOURCE})


class VulnerabilityDatabaseAgeNotes(StrictModel):
    """How old the oldest vulnerability database a stage's scans matched against was at the stage's reference time
    (``age``, from ``database_age.oldest_counted_database_age``), then ``limit``'s sentence for where the stage's age
    limit came from (a source of ``setting_sources.SettingSource``, or one of ``DISPLAY_ONLY_AGE_LIMIT_KEYS``), then
    ``downloaded_from_a_mirror`` for each database the server served from a mirror the organization declared."""

    age: Text
    limit: dict[str, Text]
    downloaded_from_a_mirror: Text


class ScanNamesAnotherImageNotes(StrictModel):
    """Beside a scan whose reason is ``scan_names_another_image``: ``manifest`` when the kept files name another
    platform image's digest (Grype's report or package list, or Trivy's kept manifest), ``configuration`` when a Trivy
    report names another image configuration than the platform image's kept manifest."""

    manifest: Text
    configuration: Text


class NotAllFindingsListedNotes(StrictModel):
    """Beside a failed vulnerability check whose finding lines cannot explain it alone: ``findings_not_read`` when the
    findings of one or more platform images could not be read (the part ``vulnerability_findings``, or a platform image
    in it, holds an unknown marker), so their findings are not listed; ``too_many_to_list`` when an exception covers
    every finding the check fails on but the failure was too large for the record to name as excepted
    (``MAX_EXCEPTED_FINDINGS_OF_A_FAILURE`` or ``MAX_EXCEPTED_FINDINGS_FAILURE_BYTES``)."""

    findings_not_read: Text
    too_many_to_list: Text


class ExternalImageScanNotes(StrictModel):
    """Beside the vulnerability checks of an image deploy that read the scan run of an accepted external image
    (``external_image_scan_facts``): ``scan_run``, which run it was, who ran it, how many scan runs the server counted
    of the digest and the digest of the list of their ids; ``scan_age``, when it was made and how old it is at the
    check, which sits beside the age of the oldest vulnerability database (``vulnerability_database_age.age``);
    ``database``, one sentence for each database its scans matched against."""

    scan_run: Text
    scan_age: Text
    database: Text


class PlaceholderWords(StrictModel):
    """The words a display puts in a placeholder the record holds no value for: ``platform_not_named``, for
    ``{platform}`` when the image index names no platform for the platform image, or the image was pushed as a single
    manifest; ``version_not_stated``, for ``{installed_version}`` when the scanner wrote none."""

    platform_not_named: ShortText
    version_not_stated: ShortText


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
    build's scans (``vulnerability_markers.FROM_THE_BUILD_AT_A_DEPLOY``).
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
    and which run the vulnerability checks read.
    """

    served_exception: Text
    project_exception: Text
    suppressed_in_source_excepted: Text
    suppressed_in_source_not_excepted: Text
    no_exception_in_force: dict[str, Text]
    every_failure_excepted: Text
    advisory_let_through: Text
    incomplete_stopped: Text
    vulnerability_gap_from_the_build: Text
    vulnerability_finding_not_excepted: Text
    vulnerability_finding_excepted: Text
    vulnerability_database_age: VulnerabilityDatabaseAgeNotes
    vulnerability_findings_not_all_listed: NotAllFindingsListedNotes
    scan_names_another_image: ScanNamesAnotherImageNotes
    scanner_settings_not_checked: Text
    external_image_not_scanned: Text
    external_image_scanned: Text
    external_image_scan: ExternalImageScanNotes


class TrustLevelWords(StrictModel):
    """A trust level's label, and a sentence for each reason a verifier gives it."""

    label: ShortText
    reasons: dict[str, Text]


class AssertionOriginWords(StrictModel):
    """A label for whose an assertion is (``assertion_origin.AssertionOrigin``), and the sentence that says what it
    means."""

    label: ShortText
    sentence: Text


class PropertyResultWords(StrictModel):
    """The sentence for one result of a property: its state and its reason (null for a result with none)."""

    state: VerificationState
    reason: str | None
    sentence: Text


class PropertyWords(StrictModel):
    """A property's label, and the sentence for each result a verifier gives it."""

    label: ShortText
    results: list[PropertyResultWords]

    @model_validator(mode="after")
    def _each_result_once(self) -> PropertyWords:
        keys = [(result.state, result.reason) for result in self.results]
        if len(set(keys)) != len(keys):
            raise ValueError("a property gives each of its results one sentence")
        return self


class AuditPackageWords(StrictModel):
    """The sentences a reader prints when it verifies an audit package (``audit_package.runs`` and
    ``audit_package.cited_files``).

    ``checks``: what verifying checks. ``does_not_show``: what it does not show, one sentence each, printed after
    ``checks``. ``record_with_its_cited_files``: a record whose cited files are all in the package.
    ``record_without_its_cited_files``: a record whose cited files are not, with the placeholders ``unit``, ``files``
    (each file as its path, digest and size, separated by commas) and ``record_verify_command`` (the command of the
    reader's own tool that verifies a record with its run statement: the contract names none).
    ``record_that_differs_without_its_cited_files``: the same, for a record that also differs from its run statement
    (the differences are printed before it), with the same placeholders. ``signed_by``: who signed the package, with
    the placeholders of ``DisplayWords.signed_by``, by the trust file that lists the key. ``replaced_package``: for a
    package that replaces another, by the reason the server gave, with the placeholders ``replaced_digest`` and
    ``replaced_key_id``. ``no_run``: a package that holds no run. ``server_file``: printed after each file the server
    added. ``population_checked``: the months whose run list the package's runs were compared with, both ways, with
    the placeholder ``months``. ``population_not_checked``: for each month that was not, by why
    (``no_run_list_held`` or ``too_many_runs_to_list``), with ``month``. ``run_without_a_statement``: a run a run list
    lists as ended in the period with no run statement, with ``run_id``, ``ended_at`` and ``reason``, the sentence of
    ``run_list.no_statement_reasons``. ``runs_open_after_the_period``: how many runs of the period's last month were
    open when the period ended or ended after it, with ``count`` and ``month``.
    """

    checks: Text
    does_not_show: list[Text]
    record_with_its_cited_files: Text
    record_without_its_cited_files: Text
    record_that_differs_without_its_cited_files: Text
    signed_by: dict[str, Text]
    replaced_package: dict[str, Text]
    no_run: Text
    server_file: Text
    population_checked: Text
    population_not_checked: dict[str, Text]
    run_without_a_statement: Text
    runs_open_after_the_period: Text


class RunListWords(StrictModel):
    """The sentences a reader prints when it verifies run lists (``iltero_schemas.run_list``).

    ``checks``: what verifying checks. ``does_not_show``: what it does not show, one sentence each, printed after
    ``checks``. ``problems``: one sentence for each code of the chain, statement, record and audit package problems and
    of the note ``statement_decided_after_the_cut``. ``no_statement_reasons``: one sentence for why a run that ended
    has no run statement. ``open_at_the_period_end``: a run listed with no end. ``too_many_runs_to_list``: a month whose
    run list names no runs, with the placeholder ``run_count``. ``signed_by``: who signed the run list, with the
    placeholders of ``DisplayWords.signed_by``, by the trust file that lists the key. ``replaced_run_list``: for a run
    list that replaces another, by the reason the server gave, with the placeholders ``replaced_digest`` and
    ``replaced_key_id``. ``first_run_list``: a run list that names no previous one.
    """

    checks: Text
    does_not_show: list[Text]
    problems: dict[str, Text]
    no_statement_reasons: dict[str, Text]
    open_at_the_period_end: Text
    too_many_runs_to_list: Text
    signed_by: dict[str, Text]
    replaced_run_list: dict[str, Text]
    first_run_list: Text


class DisplayWords(StrictModel):
    """The display words file's shape. That it has exactly one entry for each code the contract defines, and none
    extra, is ``complete.completeness_problems``, which ``words.read_display_words`` applies."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    kind: Literal["DisplayWords"]
    always_shown: AlwaysShown
    result_statuses: dict[str, Word]
    status_reason_groups: dict[str, ReasonGroup]
    status_reasons: dict[str, dict[str, StatusReason]]
    verdicts: dict[str, VerdictWords]
    notes: Notes
    trust_levels: dict[str, TrustLevelWords]
    signed_by: dict[str, Text]
    assertion_origins: dict[str, AssertionOriginWords]
    # Beside a run statement that verified and replaces another, the sentence for why the server re-issued it
    # (``run_statement.RunStatementReissueReason``).
    reissued_run_statement: dict[str, Text]
    # The sentence for why the server ended a run (``run_end.RunEndingReason``), and for how the server read the run's
    # CI run's latest attempt (``run_end.AttemptState``): every sentence of a read state names ``{read_at}``.
    run_ending_reasons: dict[str, Text]
    latest_attempt_states: dict[str, Text]
    # Beside a ``not_read`` state, the sentence for why the server read nothing (``run_end.NotReadBecause``).
    latest_attempt_not_read_because: dict[str, Text]
    placeholder_words: PlaceholderWords
    verification_states: dict[str, Word]
    verification_properties: dict[str, PropertyWords]
    process_outcomes: dict[str, ProcessOutcomeWords]
    audit_package: AuditPackageWords
    run_list: RunListWords
