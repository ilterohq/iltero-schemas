"""``ScannerObservations`` v1: what a stage read from one scanner's report, kept as a contract document.

A scanner such as Checkov or Trivy writes its report in its own shape, and one such as Prowler writes one of the
resources as deployed. The stage reads the report once and keeps what a verdict can rest on, in one shape
for every tool: for each result, the check (``rule_id``), the tool's own word
for its outcome and the decision that word names, what the tool read, the
resource address the tool wrote, and, for a scanner of the plan, the plan address that address resolves
to (``models.iac.scanner_addresses``), or why it resolves to none. Titles,
severities and source locations are not kept: no verdict rests on them.

The document names the report it was read from (``report_digest``, the digest
of the report as the stage kept it), for a scanner of the plan the redacted plan the stage kept, by the
digest of the kept copy (``kept_plan_digest``), and who ran the tool
(``ran_by``: the pipeline, or the Iltero CLI on the runner). Either way the
report is the record's own claim: nothing in it shows that the tool read that
plan. In a run the tool opened, the record names no digest of the file the
pipeline gave, so the observations are tied to that file only through the
report they name.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Literal, get_args

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Address, Count, Digest, Identifier
from iltero_schemas.models.common.scanners import ILTERO_CLI, RanBy
from iltero_schemas.models.iac.scanner_check_mapping import (
    TOOL_DECISIONS,
    TOOL_READS,
    AcceptedStatus,
    InputKind,
    RuleId,
)
from iltero_schemas.models.iac.scanner_tools import IacScannerTool

__all__ = [
    "AccountOrRegionFailure",
    "KIND",
    "MAX_EVALUATED_KEYS",
    "MAX_RESULTS",
    "ScannerObservations",
    "ScannerResult",
    "TOOLS_THAT_WRITE_NO_COUNTS",
    "TOOL_CONFIGURATION_WORDS",
    "TOOL_INPUT_KINDS",
    "UnresolvedReason",
    "input_kind_of",
]

KIND = "ScannerObservations"
# Far more results than one report holds, whether of a plan of the largest size or of a reading of the largest
# environment; the bound keeps a reader's work finite.
MAX_RESULTS = 200_000
# More keys than one check reads of one resource.
MAX_EVALUATED_KEYS = 32
# What each tool calls the input it read, and what the contract calls it. A word not listed names no input a scanner
# checks entry reads, so no result read from it decides anything.
TOOL_INPUT_KINDS: Mapping[str, Mapping[str, InputKind]] = MappingProxyType(
    {
        "checkov": MappingProxyType({"terraform_plan": "plan"}),
        "prowler": MappingProxyType({"aws": "deployed_resources"}),
        "trivy": MappingProxyType({"terraformplan": "plan"}),
    }
)
# Each tool's word for the configuration as written: its results there are counted and left out, never read as
# undecided.
TOOL_CONFIGURATION_WORDS: Mapping[str, frozenset[str]] = MappingProxyType(
    {"checkov": frozenset({"terraform"}), "prowler": frozenset(), "trivy": frozenset({"terraform"})}
)
# The tools whose reports count neither the files they could not parse nor their results, so whose observations give
# both counts as null; every other tool's give both.
TOOLS_THAT_WRITE_NO_COUNTS = frozenset({"prowler", "trivy"})

# Why a result's address resolves to no resource of the plan: it names none (``not_in_plan``), it could name more
# than one (``ambiguous``), or the tool wrote no address for it (``no_address``).
UnresolvedReason = Literal["not_in_plan", "ambiguous", "no_address"]


def input_kind_of(tool: str, word: str) -> InputKind | None:
    """The input kind ``tool`` means by ``word``; None for a word that names no input a scanner checks entry reads."""
    return TOOL_INPUT_KINDS[tool].get(word)


class ScannerResult(StrictModel):
    """One result of one check, as the tool reported it and as the stage resolved it."""

    rule_id: RuleId
    """The scanner's own id of the check the result is about."""
    tool_status: Identifier
    """The scanner's own word for the result's outcome, such as Checkov's ``PASSED``, ``FAILED`` or ``SKIPPED``."""
    decision: AcceptedStatus | None
    """The decision the scanner's word for the outcome names, ``pass`` or ``fail``; null when the word is not a
    decision, such as for a skipped check, and always null for a suppressed result."""
    suppressed: bool
    """Whether the tool skipped the check because the scanned source asked it to."""
    input_kind: InputKind
    """What the tool read for this result: ``plan``, the plan, or ``deployed_resources``, the resources as
    deployed."""
    scanner_address: Address | None
    """The resource address exactly as the tool wrote it; null when it wrote none. For a result about the resources
    as deployed, the cloud's own identifier of the resource, such as an Amazon Resource Name (ARN), which such a
    result always has."""
    plan_address: Address | None
    """The address of the plan's resource the result resolves to; null when it resolves to none, and always null for
    a result about the resources as deployed."""
    unresolved_reason: UnresolvedReason | None
    """Why the result's address resolves to no resource of the plan: ``not_in_plan``, it names none; ``ambiguous``, it
    could name more than one; ``no_address``, the tool wrote none. Null when it resolves to a plan address, and for a
    result about the resources as deployed."""
    connected_scanner_address: Address | None
    """The address of another resource the tool read for this result, as the tool wrote it, when the check relates
    two resources, such as a recorder status and its recorder; null otherwise, and always null for a result about the
    resources as deployed."""
    connected_plan_address: Address | None
    """The plan address that the connected resource's address resolves to; null when there is no connected address or
    it did not resolve."""
    evaluated_keys: Annotated[list[Identifier], Field(max_length=MAX_EVALUATED_KEYS)]
    """The attribute paths the tool says it read for the result; sorted, each once; empty when the tool names
    none."""

    @property
    def key(self) -> tuple[str, str, str]:
        """What tells results apart: the check, what the tool read, and the address it wrote."""
        return self.rule_id, self.input_kind, self.scanner_address or ""

    @model_validator(mode="after")
    def _consistent(self) -> ScannerResult:
        if self.input_kind == "deployed_resources":
            if self.scanner_address is None:
                raise ValueError("a result about the resources as deployed names the resource it is about")
            if (self.plan_address, self.unresolved_reason, self.connected_scanner_address) != (None, None, None):
                raise ValueError("a result about the resources as deployed resolves against no plan and names no other")
        elif (self.plan_address is None) == (self.unresolved_reason is None):
            raise ValueError("a result resolves to a plan address, or names why it resolves to none")
        if (self.scanner_address is None) != (self.unresolved_reason == "no_address"):
            raise ValueError("a result resolves to no address exactly when the tool wrote none")
        if self.connected_plan_address is not None and self.connected_scanner_address is None:
            raise ValueError("a connected plan address is resolved from the connected address the tool wrote")
        if self.suppressed and self.decision is not None:
            raise ValueError("a suppressed result is no decision")
        if not sorted_unique(self.evaluated_keys):
            raise ValueError("evaluated_keys is sorted, each key once")
        return self


class AccountOrRegionFailure(StrictModel):
    """A failed check about an account or a region as a whole, which names no resource: the check, and the account and
    region the identifier it was written for names (``region`` is null when it names none, so the failure covers every
    region of the account)."""

    rule_id: RuleId
    """The scanner's own id of the check that failed."""
    account: Identifier
    """The cloud account that the failed check's identifier names."""
    region: Identifier | None
    """The cloud region that the failed check's identifier names; null when it names none, so the failure covers
    every region of the account."""

    @property
    def order(self) -> tuple[str, str, bool, str]:
        """The order failures are kept in: by check, account, then region, with a failure that names none first."""
        return self.rule_id, self.account, self.region is not None, self.region or ""


class ScannerObservations(StrictModel):
    """Every result a stage read from one scanner's report, and what it was read from."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format, always ``iltero.com/v1``."""
    kind: Literal["ScannerObservations"]
    """Always ``ScannerObservations``, which tells this document apart from other kinds."""
    tool: IacScannerTool
    """The scanner whose report the observations were read from: ``checkov``, ``prowler`` or ``trivy``."""
    tool_version: Identifier
    """The scanner's version, as it wrote it in its own report; nothing checks it against the scanner that ran."""
    ran_by: RanBy
    """Who ran the scanner: ``pipeline``, the pipeline, which gave the stage the report, or ``iltero_cli``, the
    Iltero CLI on the runner; the same as on the report the observations were read from."""
    rules_digest: Digest | None
    """The digest of the separately downloaded checks the pipeline ran the scanner with, such as Trivy's checks
    bundle; always null when the Iltero CLI ran it, which uses only the checks built into the pinned release. When the
    pipeline ran it, null means the stage was not given them, never that none was used."""
    configuration_digest: Digest | None
    """The digest of the reviewed run configuration the Iltero CLI ran the scanner with, the one its report names;
    null exactly when the pipeline ran the scanner."""
    report_digest: Digest
    """The digest of the scanner's report as the stage kept it."""
    kept_plan_digest: Digest | None
    """The digest of the stage's kept copy of the redacted plan the report was read against; null exactly for a
    scanner of the resources as deployed, whose report is read against no plan."""
    input_kinds: Annotated[list[InputKind], Field(max_length=len(get_args(InputKind)))]
    """What the scanner read; sorted, each once. When the Iltero CLI ran it, the one input it gave the scanner, even
    when the scanner found nothing; when the pipeline ran it, the inputs its results cover, from the scanner's own
    words for them."""
    malformed_results: Count
    """How many results of the report the stage could not read for a reason other than hidden text, so they decide
    nothing: such as a value of the wrong type, a redaction marker of anything but text, a status that disagrees with
    the list it came from, or more than 32 evaluated keys. A result that is also redacted is counted here."""
    redacted_results: Count
    """How many results of the report the stage did not read for one reason alone: a value in them is a marker of
    hidden text."""
    results_about_other_inputs: Count
    """How many results were about an input that no scanner checks entry reads, such as a secrets scan; the scanner
    wrote them as it should, and they decide nothing."""
    results_about_an_account_or_region: Count
    """How many results of a scanner of the resources as deployed were about an account or a region as a whole, so
    about no resource, and were counted and left out; 0 for a scanner of the plan. Prowler writes such a result, with
    an identifier shaped like an Amazon Resource Name (ARN) that names no resource, for a check of an account's
    settings."""
    results_of_unmapped_checks: Count
    """How many results of a scanner of the resources as deployed were counted and left out because the scanner
    check mapping does not name their check, so they decide nothing; 0 for a scanner of the plan."""
    failures_about_an_account_or_region: Annotated[list[AccountOrRegionFailure], Field(max_length=MAX_RESULTS)]
    """The failed results among those about an account or a region, one for each check, account and region; sorted
    by check, then account, then region, a failure that names no region first; empty for a scanner of the plan. Such
    a failure of a mapped check may be about any resource of that account and region, so no resource there passes
    the check; one with no region covers every region of the account."""
    written_configuration_results: Count
    """How many results were about the configuration as written, which no stage reads, so were counted and left
    out."""
    tool_parsing_errors: Count | None
    """How many files the scanner itself says it could not parse, so whose resources it never scanned; null for a
    scanner that writes no such count, Prowler and Trivy."""
    results_not_listed: Count | None
    """How many results the scanner's own summary counts that its report does not list, such as the passes Checkov
    leaves out when run with ``--quiet``; null for a scanner that writes no counts, Prowler and Trivy. The scanner's
    own word: 0 shows only that every result it counts is listed, not that every check ran."""
    results: Annotated[list[ScannerResult], Field(max_length=MAX_RESULTS)]
    """The results the stage read from the report; sorted by check, then input kind, then the address the scanner
    wrote, a result with no address first; each once."""

    @property
    def read_in_full(self) -> bool:
        """Whether the stage read every result the report holds or counts: none malformed, redacted or about another
        input, no file the tool could not parse, none counted but not listed. A result not read or an unparsed file may
        hide a failure; a result counted but not listed is about no resource the report names, so a subject with no
        listed failure may have passed, been skipped or not been checked. The results counted and left out because
        they are about an account or a region as a whole (``results_about_an_account_or_region``) or of a check the
        mapping does not name (``results_of_unmapped_checks``) are not part of it: no verdict rests on them."""
        return not (
            self.malformed_results
            or self.redacted_results
            or self.results_about_other_inputs
            or self.tool_parsing_errors
            or self.results_not_listed
        )

    @model_validator(mode="after")
    def _consistent(self) -> ScannerObservations:
        ran_by_cli = self.ran_by == ILTERO_CLI
        if (self.configuration_digest is not None) != ran_by_cli or (ran_by_cli and self.rules_digest is not None):
            raise ValueError(
                "observations name the configuration a scanner ran with exactly when the Iltero CLI ran it, and then "
                "no separately downloaded checks"
            )
        reads_the_plan = TOOL_READS[self.tool] == frozenset({"plan"})
        if (self.kept_plan_digest is not None) != reads_the_plan:
            raise ValueError("observations name the kept plan exactly when the scanner reads the plan")
        if reads_the_plan and (self.results_about_an_account_or_region or self.results_of_unmapped_checks):
            raise ValueError("a scanner of the plan leaves no result out for the account, the region or the mapping")
        orders = [failure.order for failure in self.failures_about_an_account_or_region]
        if orders != sorted(set(orders)):
            raise ValueError("failures_about_an_account_or_region are sorted by check, account and region, each once")
        if len(orders) > self.results_about_an_account_or_region:
            raise ValueError("no more failures about an account or a region are listed than results were counted")
        if not sorted_unique(self.input_kinds):
            raise ValueError("input_kinds is sorted, each kind once")
        if ran_by_cli and len(self.input_kinds) != 1:
            raise ValueError("observations of a scanner the Iltero CLI ran name the one input it gave the scanner")
        without_counts = self.tool in TOOLS_THAT_WRITE_NO_COUNTS
        if any((count is None) != without_counts for count in (self.tool_parsing_errors, self.results_not_listed)):
            raise ValueError(
                "the counts of unparsed files and of results not listed are given exactly when the tool writes counts"
            )
        decisions = TOOL_DECISIONS[self.tool]
        keys: list[tuple[str, str, str]] = []
        for result in self.results:
            if result.input_kind not in TOOL_READS[self.tool]:
                raise ValueError(f"a result is of an input kind {self.tool} does not read")
            if result.input_kind not in self.input_kinds:
                raise ValueError("a result is of an input kind the observations name")
            if decisions.get(result.tool_status) != result.decision:
                raise ValueError(f"a result's decision is the one {self.tool}'s word for it names, or none")
            keys.append(result.key)
        if keys != sorted(keys) or len(set(keys)) != len(keys):
            raise ValueError("results are sorted by check, input kind and address, each once")
        return self
