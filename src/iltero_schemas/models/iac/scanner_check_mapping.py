"""``ScannerCheckMapping``: which scanner checks decide which assertion.

A scanner such as Checkov or Trivy runs its own checks and says which passed.
A mapping lists assertion mappings. Each names one assertion and lists its
scanner checks entries. Each entry says: *these checks of this tool, at a
version the constraint admits, read from this kind of input, together decide the
assertion at this stage*. Nothing is executed for a mapped check: the tool
already ran, and its results become one evaluation of the assertion, beside the
assertion's own condition if it has one.

The checks of one entry decide together (all of them): any check that fails
fails the assertion, all of them passing passes it, and a check with no result
leaves it undecided. A tool has one entry per assertion and stage.

An event decided this way names the digest of its entry together with the
assertion it cites (by id, version and document digest), so a later change to
either is visible in what a past record meant.

Rules enforced when a mapping is read rather than when a run uses it:

* each assertion is mapped once, and its entries are one per tool and stage;
* a tool's check is used once per stage across the whole mapping;
* an entry reads input its stage stands for (``STAGE_INPUT_KINDS``): a result about the configuration never
  decides anything the plan settles, and only deployed resources decide a running state;
* no entry decides an assertion in ``NOT_DECIDED_BY_SCANNERS``: a built-in, or one decided from values no scanner
  reports.

That an entry's stage is one of the assertion's stages needs the assertion's
document, so a reader checks it with the document (``models.iac.scanner_results``).
A mapping read from a project's own file decides only the project's own
assertions, never one in Iltero's namespace or one that reads like it
(``check_project_mapping``): those ids are mapped only by the mappings Iltero
ships. A check mapped nowhere is not an error: its result is kept as evidence
and counted, never turned into a verdict no entry gave it.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from functools import cached_property
from types import MappingProxyType
from typing import Annotated, Literal

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion, Version
from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.assertions.paths import NOT_DECIDED_BY_SCANNERS
from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.assertion import ID_MAX_LENGTH, ID_PATTERN, VERSION_MAX_LENGTH, VERSION_PATTERN, Stage
from iltero_schemas.models.common.assertion_id import ILTERO_NAMESPACE, check_project_id
from iltero_schemas.models.common.base import API_VERSION as API_VERSION
from iltero_schemas.models.common.base import StageValue, StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Digest
from iltero_schemas.models.iac.scanner_tools import IacScannerTool

__all__ = [
    "ATTRIBUTE_PATH_PATTERN",
    "AcceptedStatus",
    "AssertionCite",
    "AssertionMapping",
    "AttributePath",
    "InputKind",
    "KIND",
    "MAX_ASSERTION_MAPPINGS",
    "MAX_PATHS_READ",
    "MAX_RULE_IDS",
    "MAX_SCANNER_CHECKS",
    "MappingMetadata",
    "MappingOrigin",
    "RULE_ID_MAX_LENGTH",
    "RULE_ID_PATTERN",
    "RuleId",
    "STAGE_INPUT_KINDS",
    "SUBJECT_MATCHES",
    "ScannerCheckMapping",
    "ScannerCheckMappingSpec",
    "ScannerChecks",
    "SubjectMatch",
    "TOOL_DECISIONS",
    "TOOL_READS",
    "VersionConstraint",
    "check_project_mapping",
    "checks_to_run",
    "constraint_met",
]

KIND = "ScannerCheckMapping"
# A tool names its checks in its own way: Checkov's ``CKV_AWS_16``, Trivy's ``AWS-0080``.
RULE_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._-]*$"
RULE_ID_MAX_LENGTH = 128
# Far more assertions than any mapping lists; the bound stops a file from being read without limit.
MAX_ASSERTION_MAPPINGS = 10_000
# One scanner checks entry per tool and stage, with room for every tool at every stage.
MAX_SCANNER_CHECKS = 32
# More checks than one tool needs to decide one assertion: an S3 public access block, for one, has four settings,
# each its own check.
MAX_RULE_IDS = 16

# What a scanner's result may decide. Only a decision counts: the tool found the
# thing true or found it false. A check the tool skipped, or could not settle,
# leaves the assertion undecided.
AcceptedStatus = Literal["pass", "fail"]
# Each scanner's own words for a decision, and the decision each names. No other word of a tool is read as one.
TOOL_DECISIONS: Mapping[str, Mapping[str, AcceptedStatus]] = MappingProxyType(
    {
        "checkov": MappingProxyType({"PASSED": "pass", "FAILED": "fail"}),
        "prowler": MappingProxyType({"PASS": "pass", "FAIL": "fail"}),
        "trivy": MappingProxyType({"PASS": "pass", "FAIL": "fail"}),
    }
)

# What a scanner read, in the contract's words, whatever the tool calls it: the plan (the values the plan settled on),
# or the resources as deployed. A tool's results about the configuration as written, where a value may still be a
# variable, decide nothing (``models.iac.scanner_observations``).
InputKind = Literal["plan", "deployed_resources"]
# The input each scanner reads: Checkov and Trivy read the plan, Prowler the resources as deployed.
TOOL_READS: Mapping[IacScannerTool, frozenset[InputKind]] = MappingProxyType(
    {
        "checkov": frozenset({"plan"}),
        "prowler": frozenset({"deployed_resources"}),
        "trivy": frozenset({"plan"}),
    }
)
# The input whose results may decide an assertion at each stage.
STAGE_INPUT_KINDS: Mapping[Stage, frozenset[InputKind]] = MappingProxyType(
    {
        Stage.PLAN: frozenset({"plan"}),
        Stage.RUNTIME: frozenset({"deployed_resources"}),
    }
)
# How a result of a mapped check finds the subject it decides: the result's resource address is the subject's own, the
# result is about a resource the plan says configures the subject (an S3 bucket's public access block), or, for a
# result about the resources as deployed, the result's cloud identifier is the subject's own.
SubjectMatch = Literal["exact_address", "plan_configures", "cloud_identity"]
# The subject match of each input: results about the plan are matched by plan address, results about the resources as
# deployed by cloud identifier.
SUBJECT_MATCHES: Mapping[InputKind, frozenset[SubjectMatch]] = MappingProxyType(
    {"plan": frozenset({"exact_address", "plan_configures"}), "deployed_resources": frozenset({"cloud_identity"})}
)
# Where a scanner check mapping in force came from: ``shipped`` is the one this package ships; ``file`` is the
# project's own; ``served`` is the one the server that opened the run served, signed. The tool sets it, never the file.
MappingOrigin = Literal["shipped", "file", "served"]
# The operators that bound a range from above: a constraint without one would admit a future major version, whose
# checks may decide something else.
_UPPER_BOUNDS = frozenset({"<", "<=", "==", "~=", "==="})


def _specifier(value: str) -> str:
    """A PEP 440 version specifier with an upper bound, as ``packaging`` reads it, kept as written."""
    try:
        specifiers = SpecifierSet(value)
    except InvalidSpecifier:
        raise ValueError("is not a version specifier") from None
    if not any(spec.operator in _UPPER_BOUNDS for spec in specifiers):
        raise ValueError("bounds the version from above, such as <4")
    return value


VersionConstraint = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_specifier)]
# More attribute paths than the checks of one entry read.
MAX_PATHS_READ = 32
ATTRIBUTE_PATH_PATTERN = r"^[A-Za-z0-9_-]+(/([A-Za-z0-9_-]+|\*))*$"
AttributePath = Annotated[str, Field(pattern=ATTRIBUTE_PATH_PATTERN, max_length=256)]
RuleId = Annotated[str, Field(pattern=RULE_ID_PATTERN, max_length=RULE_ID_MAX_LENGTH)]


def constraint_met(constraint: str, version: str) -> bool:
    """Whether ``version``, the tool's version string, satisfies ``constraint``.

    A pre-release satisfies nothing: ``4.0.0b1`` sits inside ``<4`` by version
    order, and an entry written against the released 3.x does not admit a 4.0
    beta. A local build (``3.2.1+patched``) satisfies nothing: its checks may not be
    the released ones. A version string that is not written as the tool releases
    it (``v3.2.1``, surrounding spaces), or not a version at all, satisfies nothing
    either. Each leaves the tool's results undecided rather than decided on a guess.
    """
    try:
        parsed = Version(version)
    except InvalidVersion:
        return False
    if parsed.is_prerelease or parsed.local is not None or str(parsed) != version:
        return False
    return parsed in SpecifierSet(constraint)


def _unique(values: list[object], message: str) -> None:
    seen: set[object] = set()
    for value in values:
        if value in seen:
            raise ValueError(message)
        seen.add(value)


class AssertionCite(StrictModel):
    """The assertion an assertion mapping decides: its id, its version and the digest of its document."""

    id: Annotated[str, Field(pattern=ID_PATTERN, max_length=ID_MAX_LENGTH)]
    """The id of the assertion the mapping decides; never a built-in assertion, nor one decided from values no
    scanner reports."""
    version: Annotated[str, Field(pattern=VERSION_PATTERN, max_length=VERSION_MAX_LENGTH)]
    """The version of the assertion the mapping decides."""
    digest: Digest
    """The digest of the document of the assertion the mapping decides."""


class MappingMetadata(StrictModel):
    """Which scanner check mapping this is, and which revision of it."""

    id: Annotated[str, Field(pattern=ID_PATTERN, max_length=ID_MAX_LENGTH)]
    """The id that names the scanner check mapping; a project's own mapping is never named in Iltero's namespace."""
    version: Annotated[str, Field(pattern=VERSION_PATTERN, max_length=VERSION_MAX_LENGTH)]
    """The version of the scanner check mapping."""


# Lifecycle order is the order ``Stage`` lists its stages in (a test pins it).
_STAGE_ORDER = list(Stage)


class ScannerChecks(StrictModel):
    """One scanner checks entry of an assertion mapping (an item of its ``scanner_checks``): the checks of one scanner,
    at a version the constraint admits, read from one kind of input, that together decide the assertion at one
    stage."""

    tool: IacScannerTool
    """The scanner whose checks the entry lists: ``checkov``, ``prowler`` or ``trivy``."""
    stage: StageValue
    """The stage of the change at which the checks decide the assertion; it must be one of the assertion's
    stages."""
    rule_ids: Annotated[list[RuleId], Field(min_length=1, max_length=MAX_RULE_IDS)]
    """The scanner's own ids of the checks that together decide the assertion, compared exactly as the scanner writes
    them; sorted, each once."""
    tool_version_constraint: VersionConstraint
    """The scanner versions whose results the entry accepts, as a version specifier with an upper bound, such as
    ``>=3,<4``; a result from any other version, a pre-release or a local build decides nothing."""
    input_kind: InputKind
    """What the scanner reads for these checks: ``plan``, the plan, or ``deployed_resources``, the resources as
    deployed; the input the entry's stage stands for."""
    subject_match: SubjectMatch
    """How a result of these checks is matched to the resource it decides: ``exact_address`` or ``plan_configures``
    for the plan, by exact address or by what the plan configures; ``cloud_identity`` for the resources as deployed,
    by cloud identifier."""
    paths_read: Annotated[list[AttributePath], Field(max_length=MAX_PATHS_READ)]
    """The attribute paths the checks read on the resources their results are about, with ``/`` between names and
    ``*`` for any list element, such as ``ingress/*/cidr_blocks``; sorted, each once. A result that passes while one
    of these values is known only after the deployment does not pass. At least one for an entry that reads the plan;
    none for one that reads the resources as deployed."""

    @model_validator(mode="after")
    def _checks_and_input(self) -> ScannerChecks:
        if not sorted_unique(self.rule_ids):
            raise ValueError("rule_ids is sorted, each check once")
        if not sorted_unique(self.paths_read):
            raise ValueError("paths_read is sorted, each path once")
        allowed = STAGE_INPUT_KINDS.get(self.stage, frozenset())
        if self.input_kind not in allowed:
            reads = " or ".join(sorted(allowed)) + " input" if allowed else "no scanner input"
            raise ValueError(f"a scanner checks entry at {self.stage.value} reads {reads}")
        if self.input_kind not in TOOL_READS[self.tool]:
            raise ValueError(f"a scanner checks entry names a {self.tool} check of an input {self.tool} does not read")
        if self.subject_match not in SUBJECT_MATCHES[self.input_kind]:
            matches = " or ".join(sorted(SUBJECT_MATCHES[self.input_kind]))
            what = "the plan" if self.input_kind == "plan" else "the resources as deployed"
            raise ValueError(f"a scanner checks entry that reads {what} matches its subject by {matches}")
        if (self.input_kind == "plan") != bool(self.paths_read):
            raise ValueError("a scanner checks entry names the paths it reads exactly when it reads the plan")
        return self

    @property
    def key(self) -> tuple[int, str]:
        """Where the entry sits among its assertion's entries: by stage in lifecycle order, then by tool."""
        return _STAGE_ORDER.index(self.stage), self.tool


class AssertionMapping(StrictModel):
    """One assertion and the scanner checks that decide it, one entry per tool and stage."""

    assertion: AssertionCite
    """The assertion the scanner checks entries decide, by its id, version and document digest."""
    scanner_checks: Annotated[list[ScannerChecks], Field(min_length=1, max_length=MAX_SCANNER_CHECKS)]
    """The scanner checks entries that decide the assertion, one for each tool and stage; sorted by stage in the
    order of a change, then by tool."""

    @model_validator(mode="after")
    def _one_per_tool_and_stage(self) -> AssertionMapping:
        if self.assertion.id in NOT_DECIDED_BY_SCANNERS:
            raise ValueError(f"no scanner checks decide {self.assertion.id}: a scanner's result never decides it")
        keys = [checks.key for checks in self.scanner_checks]
        if keys != sorted(set(keys)):
            raise ValueError(
                "scanner_checks are in lifecycle order of their stage, then by tool, one per tool and stage"
            )
        return self

    def scanner_checks_digest(self, checks: ScannerChecks) -> str:
        """The digest an event names for ``checks`` deciding this assertion: over the assertion it cites and the
        entry, so an edit to either is visible."""
        return digest_of(
            {"assertion": self.assertion.model_dump(mode="json"), "scanner_checks": checks.model_dump(mode="json")}
        )


class ScannerCheckMappingSpec(StrictModel):
    """The mapping's assertion mappings, sorted by assertion id, each assertion once and each check of a tool at a
    stage once."""

    assertion_mappings: Annotated[list[AssertionMapping], Field(min_length=1, max_length=MAX_ASSERTION_MAPPINGS)]
    """The assertions the mapping decides, each with its scanner checks entries; sorted by assertion id, each once,
    and no check of a scanner used twice at one stage."""

    @model_validator(mode="after")
    def _unambiguous(self) -> ScannerCheckMappingSpec:
        if not sorted_unique([entry.assertion.id for entry in self.assertion_mappings]):
            raise ValueError("assertion_mappings are sorted by assertion id, each assertion once")
        _unique(
            [
                (checks.stage.value, checks.tool, rule)
                for entry in self.assertion_mappings
                for checks in entry.scanner_checks
                for rule in checks.rule_ids
            ],
            "two assertion mappings use the same check of the same tool at the same stage",
        )
        return self


class ScannerCheckMapping(StrictModel):
    """A list of assertion mappings, read as a whole so its rules hold before any is used."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format, always ``iltero.com/v1``."""
    kind: Literal["ScannerCheckMapping"]
    """Always ``ScannerCheckMapping``, which tells this document apart from other kinds."""
    metadata: MappingMetadata
    """The id and the version of the scanner check mapping."""
    spec: ScannerCheckMappingSpec
    """The assertions the mapping decides and the scanner checks that decide each."""

    @cached_property
    def by_digest(self) -> Mapping[str, tuple[AssertionMapping, ScannerChecks]]:
        """Each scanner checks entry of the mapping and the assertion mapping it belongs to, by the digest an event
        names it by."""
        return MappingProxyType(
            {
                entry.scanner_checks_digest(checks): (entry, checks)
                for entry in self.spec.assertion_mappings
                for checks in entry.scanner_checks
            }
        )


def checks_to_run(mappings: Sequence[ScannerCheckMapping], tool: str, stage: Stage) -> list[str]:
    """The checks ``tool`` runs at ``stage`` for ``mappings``: every check of each entry of ``tool`` at ``stage``,
    sorted, each once. ``ValueError`` when there are none, since a scanner given no list of checks runs every one."""
    rules = {
        rule
        for mapping in mappings
        for entry in mapping.spec.assertion_mappings
        for checks in entry.scanner_checks
        if checks.tool == tool and checks.stage is stage
        for rule in checks.rule_ids
    }
    if not rules:
        raise ValueError(f"no scanner checks entry names a check of {tool} at {stage.value}")
    return sorted(rules)


def check_project_mapping(mapping: ScannerCheckMapping) -> None:
    """Raise ``ValueError`` unless ``mapping``, read from a project's own file, decides only the project's own
    assertions, none in Iltero's namespace or one that reads like it, and is not named as one of Iltero's mappings."""
    check_project_id(mapping.metadata.id)
    for entry in mapping.spec.assertion_mappings:
        if entry.assertion.id.split(".")[0].startswith(ILTERO_NAMESPACE):
            raise ValueError(
                f"a project's scanner check mapping decides only the project's own assertions, not {entry.assertion.id}"
            )
