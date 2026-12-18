"""The parts of the reader's check of a stage's scanner evaluations that do not depend on what the stage read: the
scanner check mappings it kept, and how one evaluation compares with the verdict its scanner's results give.

``scanner_result_problems`` reads a stage that scans a plan and ``runtime_scanner_problems`` one that reads the
resources as deployed; each uses these to read the mapping copies, find the scanner checks entry an evaluation names
and compare the evaluation with its verdict.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError

from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.subjects import local_identity
from iltero_schemas.models.iac.scanner_check_mapping import (
    AssertionMapping,
    ScannerCheckMapping,
    ScannerChecks,
    check_project_mapping,
)
from iltero_schemas.models.iac.scanner_evaluator import SCANNER_NOT_RUN, ScannerEvaluator
from iltero_schemas.models.iac.scanner_report_evidence import digest_or_none
from iltero_schemas.models.iac.scanner_verdicts import ScannerVerdict
from iltero_schemas.scanner_check_mappings.iac.descriptor import descriptor_digest, kept_descriptor

if TYPE_CHECKING:
    from iltero_schemas.models.iac.stage_scanners import ScannerCheckMappingUsed, Scanners

__all__ = [
    "Problems",
    "kept_mappings",
    "mapping_copy",
    "not_run_verdict",
    "scanner_checks_by_digest",
    "subject_of",
    "subject_problem",
]

Problems = list[tuple[str, str]]


def _descriptor_digest(used: ScannerCheckMappingUsed, document: Any) -> str | None:
    """The digest of the descriptor a served mapping's kept copy, key id and signature rebuild, or None when they make
    none."""
    if used.key_id is None or used.signature is None:
        return None
    try:
        rebuilt = kept_descriptor(document, key_id=used.key_id, signature=used.signature)
    except (ValidationError, ValueError):
        return None
    return descriptor_digest(rebuilt)


def mapping_copy(used: ScannerCheckMappingUsed, files: KeptFiles) -> tuple[ScannerCheckMapping | None, str | None]:
    """A scanner check mapping the stage kept, or None and what is wrong with it."""
    if used.copy_path not in files.scanner_check_mappings:
        return None, "is not given"
    document = files.scanner_check_mappings[used.copy_path]
    try:
        copy = ScannerCheckMapping.model_validate(document)
    except ValidationError:
        return None, "is not a scanner check mapping"
    if digest_or_none(document) != used.digest:
        return None, "does not name its copy's digest"
    if (copy.metadata.id, copy.metadata.version, len(copy.spec.assertion_mappings)) != (
        used.id,
        used.version,
        used.assertions_mapped,
    ):
        return None, "does not name the copy's id, version and number of assertions mapped"
    if used.origin == "served" and _descriptor_digest(used, document) != used.descriptor_digest:
        return None, "does not name the digest of the descriptor its copy, key id and signature rebuild"
    if used.origin == "file":
        try:
            check_project_mapping(copy)
        except ValueError:
            return None, "is a project's mapping in Iltero's namespace, or one that decides an assertion of it"
    return copy, None


def scanner_checks_by_digest(
    scanner_check_mappings: Sequence[ScannerCheckMapping],
) -> Mapping[str, tuple[AssertionMapping, ScannerChecks]]:
    """Every scanner checks entry of a stage's scanner check mappings, keyed by the digest a scanner verdict names it
    with. Raises ``ValueError`` when two mappings hold the same scanner checks entry, since a verdict would then point
    to both."""
    found: dict[str, tuple[AssertionMapping, ScannerChecks]] = {}
    for scanner_check_mapping in scanner_check_mappings:
        for digest, entry in scanner_check_mapping.by_digest.items():
            if digest in found:
                raise ValueError("two scanner check mappings of one stage hold the same scanner checks entry")
            found[digest] = entry
    return MappingProxyType(found)


def subject_of(event: AssuranceEvent) -> str | None:
    """The local identity of ``event``'s subject, a plan address, or None for an evaluation that found no subject."""
    return local_identity(event.subject.kind, event.subject.identities).value if event.subject.key else None


def not_run_verdict(checks: ScannerChecks) -> ScannerVerdict:
    """The verdict a member of a scanner requirement that gave no report gives every subject its checks are mapped
    to."""
    return ScannerVerdict("not_evaluated", SCANNER_NOT_RUN, (), (), (), tuple(checks.rule_ids))


def _event_problem(
    event: AssuranceEvent, evaluator: ScannerEvaluator, verdict: ScannerVerdict
) -> tuple[str, str] | None:
    """How ``event`` differs from the verdict its scanner's results give, as (field, what); None when it does not."""
    if (event.evaluation.status, event.evaluation.status_reason) != (verdict.status, verdict.status_reason):
        return "evaluation", "is not the verdict its scanner's results give"
    named = (
        evaluator.result_addresses,
        evaluator.unknown_paths,
        evaluator.failed_rule_ids,
        evaluator.undecided_rule_ids,
    )
    rests_on = (verdict.result_addresses, verdict.unknown_paths, verdict.failed_rule_ids, verdict.undecided_rule_ids)
    if tuple(tuple(names) for names in named) != rests_on:
        return "provenance.evaluator", "does not name the checks, resources and unknown paths its verdict rests on"
    return None


def _scanner_checks_problem(
    event: AssuranceEvent, evaluator: ScannerEvaluator, found: tuple[AssertionMapping, ScannerChecks] | None
) -> tuple[str, str] | None:
    """How ``event`` differs from the scanner checks entry ``found`` that its ``scanner_checks`` digest names, as
    (field, what); None when it does not. ``found`` is None when the stage's mappings hold no such entry."""
    entry = "provenance.scanner_checks"
    if found is None:
        return entry, "names no scanner checks entry of its stage's scanner check mappings"
    cited, mapped = found
    if (cited.assertion.id, cited.assertion.version, cited.assertion.digest) != (
        event.assertion.id,
        event.assertion.version,
        event.assertion.digest,
    ):
        return entry, "names a scanner checks entry of another assertion"
    if (mapped.tool, mapped.stage) != (evaluator.engine, event.evaluation.stage):
        return entry, "names a scanner checks entry of another tool or stage"
    if (mapped.rule_ids, mapped.subject_match) != (evaluator.rule_ids, evaluator.subject_match):
        return "provenance.evaluator", "names other checks, or another match, than its scanner checks entry"
    return None


def kept_mappings(scanners: Scanners, files: KeptFiles, where: str, problems: Problems) -> list[ScannerCheckMapping]:
    """The scanner check mappings the stage kept, each read from its copy; a copy that does not hold is a problem."""
    kept: list[ScannerCheckMapping] = []
    for number, used in enumerate(scanners.scanner_check_mappings):
        copy, problem = mapping_copy(used, files)
        if copy is None:
            problems.append((f"{where}.scanner_check_mappings.{number}", problem or ""))
        else:
            kept.append(copy)
    return kept


def subject_problem(
    by_digest: Mapping[str, tuple[AssertionMapping, ScannerChecks]],
    entry: AssertionMapping,
    checks: ScannerChecks,
    given: tuple[int, AssuranceEvent, ScannerEvaluator],
    verdict: ScannerVerdict,
    place: str = "events",
) -> tuple[str, str] | None:
    """How one subject's evaluation from ``checks.tool``'s results differs from what the kept files give it; ``place``
    is where the evaluations are in the record: its events, or for a runtime check its evaluations."""
    index, event, scanner = given
    named = event.provenance.scanner_checks
    issue: tuple[str, str] | None
    if named is None or named.digest != entry.scanner_checks_digest(checks):
        elsewhere = by_digest.get(named.digest) if named is not None else None
        issue = _scanner_checks_problem(event, scanner, elsewhere) or (
            "provenance.scanner_checks",
            "names another scanner checks entry than its scanner check mappings give it",
        )
    else:
        issue = _scanner_checks_problem(event, scanner, (entry, checks)) or _event_problem(event, scanner, verdict)
    return None if issue is None else (f"{place}.{index}.{issue[0]}", issue[1])
