"""The scanners a stage read: each report it was given and what it did with it, the scanner check mappings it applied,
and the scanners it required.

A stage of a change made with an IaC tool may be given the reports of scanners such as Checkov, run by the pipeline or
by the Iltero CLI itself. The stage record (``models.common.car.StageRecord``) names them in its ``scanners`` block.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, model_validator

from iltero_schemas.models.common.assertion import ID_MAX_LENGTH, ID_PATTERN, VERSION_MAX_LENGTH, VERSION_PATTERN
from iltero_schemas.models.common.assertion_id import check_project_id
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.declared_in import DeclaredIn
from iltero_schemas.models.common.fields import (
    Count,
    Digest,
    Identifier,
    MemberPath,
    ProjectPath,
)
from iltero_schemas.models.common.redaction import RedactedValueCounts
from iltero_schemas.models.common.scanner_run_details import ScannerRunDetails
from iltero_schemas.models.common.scanners import (
    ILTERO_CLI,
    MAX_SCANNER_REQUIREMENTS,
    RecordedScannerRequirement,
    check_requirement_declared_in,
)
from iltero_schemas.models.iac.local_exceptions import LocalExceptionsUsed
from iltero_schemas.models.iac.scanner_check_mapping import InputKind, MappingOrigin
from iltero_schemas.models.iac.scanner_check_mapping_descriptor import Signature
from iltero_schemas.models.iac.scanner_tools import IacScannerTool
from iltero_schemas.scanner_check_mappings.iac.paths import STARTER_MAPPING_ID

__all__ = ["MAX_INPUT_KINDS", "MAX_SCANNER_REPORTS", "ScannerCheckMappingUsed", "ScannerReport", "Scanners"]

# More reports than a stage is ever given; one per tool is the rule the model enforces.
MAX_SCANNER_REPORTS = 16
# More kinds of input than one scanner report reads; the bound keeps the list a reader compares small.
MAX_INPUT_KINDS = 16


class ScannerReport(ScannerRunDetails[IacScannerTool]):
    """One scanner report a stage was given, and what it did with it. Which scanner ran, who ran it, and what ran where
    are the report's run details; when the Iltero CLI ran the scanner, it ran it as one of the reviewed scanner runs the
    contract package ships for changes made with an infrastructure as code (IaC) tool."""

    input_kinds: Annotated[list[InputKind], Field(max_length=MAX_INPUT_KINDS)]
    """What the scanner read, ``plan`` or ``deployed_resources``; sorted, each once. When the Iltero CLI ran it, the
    one input it gave the scanner, even when the scanner found nothing; when the pipeline ran it, the inputs its
    results cover."""
    report_digest: Digest
    """The digest of the report as the stage kept it, redacted and canonical, which is the input digest of every
    evaluation the report's results decided."""
    observations: MemberPath
    """The path in the record of the stage's observations of the report: every result the stage read from it, and
    what the report was read from."""
    results_read: Count
    """How many results of the report the stage read."""
    malformed_results: Count
    """How many results of the report were not read because a value in them is malformed, so they decide
    nothing."""
    redacted_results: Count
    """How many results of the report the stage did not read for one reason alone: a value in them is a marker of
    hidden text."""
    results_about_other_inputs: Count
    """How many results were about an input that no scanner checks entry reads, such as a secrets scan."""
    written_configuration_results: Count
    """How many results were about the configuration as written, which no stage reads, and were left out."""
    tool_parsing_errors: Count | None
    """How many files the scanner itself says it could not parse; null for a scanner that writes no such count."""
    results_not_listed: Count | None
    """How many results the scanner's own summary counts that its report does not list; null for a scanner that
    writes no counts."""
    redacted_values: RedactedValueCounts
    """How many values redaction hid in the report as the stage kept it, for each reason; an empty object when none.
    A value hidden in a field the kept report leaves out is not counted."""

    @model_validator(mode="after")
    def _consistent(self) -> ScannerReport:
        if self.input_kinds != sorted(set(self.input_kinds)):
            raise ValueError("input_kinds is sorted, each kind once")
        if self.ran_by == ILTERO_CLI and len(self.input_kinds) != 1:
            raise ValueError("a report of a scanner the Iltero CLI ran names the one input it gave the scanner")
        return self


class ScannerCheckMappingUsed(StrictModel):
    """A scanner check mapping in force, so a reader can say which entries applied.

    ``origin`` is set by the record's writer, never by the scanner check mapping: a file cannot claim to be the mapping
    the contract package ships. ``digest`` is over the scanner check mapping's canonical JSON as it was parsed, not the
    file's bytes. The stage keeps that canonical copy at ``copy_path``, an entry of the evidence register under the same
    digest, so the ``digest`` of an event's ``scanner_checks`` resolves to an entry a reader can see.
    """

    id: Annotated[str, Field(pattern=ID_PATTERN, max_length=ID_MAX_LENGTH)]
    """The id of the scanner check mapping the stage applied."""
    version: Annotated[str, Field(pattern=VERSION_PATTERN, max_length=VERSION_MAX_LENGTH)]
    """The version of the scanner check mapping the stage applied."""
    origin: MappingOrigin
    """Where the mapping came from: ``shipped``, the mapping the contract package ships; ``file``, the project's own;
    ``served``, a signed mapping the server served for the run."""
    file_path: ProjectPath | None
    """The path in the project of the file the mapping was read from; null for the shipped and the served mapping."""
    digest: Digest
    """The digest of the mapping's canonical JSON as it was parsed, not of the file's bytes."""
    copy_path: MemberPath
    """The path in the record of the stage's canonical copy of the mapping, an entry of the evidence register under
    the same digest."""
    assertions_mapped: Count
    """How many assertion mappings the scanner check mapping holds, one for each assertion it maps scanner checks
    to."""
    descriptor_digest: Digest | None
    """The digest of the signed descriptor the server served the mapping in; null unless the mapping was served. The
    kept copy, the key id and the signature rebuild the descriptor byte for byte, so a reader can recompute this
    digest and verify the signature."""
    key_id: Identifier | None
    """The id of the key that signed the served mapping's descriptor; null unless the mapping was served."""
    signature: Signature | None
    """The signature of the served mapping's descriptor, as base64url text with no padding; null unless the mapping
    was served."""

    @model_validator(mode="after")
    def _a_file_is_named(self) -> ScannerCheckMappingUsed:
        if (self.file_path is not None) != (self.origin == "file"):
            raise ValueError("a scanner check mapping read from a file names it, and no other mapping names one")
        served = self.origin == "served"
        if any((value is not None) != served for value in (self.descriptor_digest, self.key_id, self.signature)):
            raise ValueError(
                "a scanner check mapping names its descriptor, signing key and signature exactly when it was served"
            )
        if self.origin != "shipped" and self.id == STARTER_MAPPING_ID:
            raise ValueError(f"only the shipped scanner check mapping is {STARTER_MAPPING_ID}")
        if self.origin == "file":
            check_project_id(self.id)
        return self


class Scanners(StrictModel):
    """The scanner reports a stage was given, and the scanner check mappings it read their results with. Each verdict a
    scanner's results gave is an event of the stage.

    A stage always applies the scanner check mapping Iltero ships, so adding a project's own mapping never takes away
    the scanner verdicts on Iltero's starter assertions. The project's mapping can only decide the project's own
    assertions, and the shipped mapping only the starters, so no assertion is decided by both, and each scanner verdict
    comes from a scanner checks entry in exactly one of the two mappings.
    """

    scanner_check_mappings: Annotated[list[ScannerCheckMappingUsed], Field(min_length=1)]
    """The scanner check mappings the stage applied: the one Iltero ships, after the project's own when there is one,
    or only the one the server served."""
    scanner_requirements: Annotated[list[RecordedScannerRequirement], Field(max_length=MAX_SCANNER_REQUIREMENTS)]
    """The groups of scanners the run requires, one scanner of each group, as the record states them; sorted by their
    members, each scanner in one group at most. A member that gave no report gives each subject its checks are mapped
    to an evaluation that is ``not_evaluated`` with ``scanner_not_run``. When every member that evaluated an
    assertion and subject left a gap, the group is a gap no other evaluator's pass fills."""
    scanner_requirements_declared_in: DeclaredIn | None
    """The project file the stage read its scanner requirements from, by path and digest, even one that declares
    none; null when the stage read none. The contract package does not check the groups against the file."""
    reports: Annotated[list[ScannerReport], Field(max_length=MAX_SCANNER_REPORTS)]
    """The scanner reports the stage was given, at most one for each scanner, sorted by scanner."""
    scanner_pin_digest: Digest | None
    """The digest of the scanner pin the Iltero CLI ran the scanners under; set exactly when a kept report names a
    scanner the Iltero CLI ran, null when the pipeline ran every scanner whose report is kept."""
    redacted_plan: MemberPath | None
    """The path in the record of the redacted plan the stage's reports were read against, an entry of the evidence
    register; null at a stage whose scanners read the resources as deployed, which have no plan."""
    local_exceptions: LocalExceptionsUsed | None
    """The project's own exceptions file the stage applied to the scanner results the scanned source suppressed;
    null when the project gave none."""

    @model_validator(mode="after")
    def _consistent(self) -> Scanners:
        if [used.origin for used in self.scanner_check_mappings] not in (["shipped"], ["file", "shipped"], ["served"]):
            raise ValueError(
                "a stage applies the scanner check mapping Iltero ships, with at most one of the project's own listed "
                "first, or only the one the server served"
            )
        if len({report.tool for report in self.reports}) != len(self.reports):
            raise ValueError("one report per tool per stage")
        if [report.tool for report in self.reports] != sorted(report.tool for report in self.reports):
            raise ValueError("a stage's scanner reports are listed in order of their tool")
        check_requirement_declared_in(
            self.scanner_requirements, self.scanner_requirements_declared_in, "a stage's scanners"
        )
        groups = [requirement.any_of for requirement in self.scanner_requirements]
        if groups != sorted(groups):
            raise ValueError("the scanner requirements are sorted by their members")
        members = [tool for group in groups for tool in group]
        if len(set(members)) != len(members):
            raise ValueError("a scanner is a member of one scanner requirement at most")
        if (self.scanner_pin_digest is None) == any(report.scanner_digest is not None for report in self.reports):
            raise ValueError(
                "a stage's scanners name the scanner pin they ran under exactly when the Iltero CLI ran one of the "
                "scanners whose report they keep"
            )
        if not self.reports and not self.scanner_requirements:
            raise ValueError("a stage's scanners keep a report or name a scanner requirement")
        return self

    @property
    def required_members(self) -> frozenset[str]:
        """Every scanner a scanner requirement names: each one that gave no report gives ``scanner_not_run``."""
        return frozenset(tool for requirement in self.scanner_requirements for tool in requirement.any_of)
