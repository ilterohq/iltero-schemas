"""A generated record of a runtime check of any size, with its files in a folder, for measuring what checking one costs.

``generate`` makes the record of a shape (``large_runtime_documents.Shape``) from the sample records of the conformance
vectors: its checks, the report of the deployed resources, the applied identities documents, the resolved resources and
the evaluation files, which ``EvaluationFileWriter`` writes one evaluation at a time. The same shape gives the same
files every time. The record is the sample record with its numbers, digests and register changed to match, so it holds
exactly when the checks of a reader find nothing wrong.

``large_runtime_reading.read_generated`` gives a generated record back from its folder with the files a reader is given.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from large_runtime_documents import (
    UNIT,
    Shape,
    applied_document,
    arn_of,
    assertion_files,
    assertion_members,
    identities_of,
    key_of,
    mapped_checks,
    mapping_document,
    report_of,
    resources_in_the_order_of_the_files,
    sample_file,
    sample_record,
)

from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes, digest, digest_of, required_assertion_digest
from iltero_schemas.categories.common.shipped import SHIPPED_CATEGORY_TABLE
from iltero_schemas.models.common.assertion import Stage, TargetKind
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.checked_content import CheckedDeployedResources
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.coverage_gaps import CountGap
from iltero_schemas.models.common.event import (
    AssuranceEvent,
    Compiler,
    Evaluation,
    EventSubject,
    Executor,
    Provenance,
    Run,
)
from iltero_schemas.models.common.fields import AssertionRef
from iltero_schemas.models.common.register_order import in_register_order
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.common.stages import record_outcome
from iltero_schemas.models.iac.applied_identities import AppliedIdentities
from iltero_schemas.models.iac.identity_resolution import (
    AppliedDocument,
    ReadIdentity,
    index_applied_documents,
    resolve_in_index,
)
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_check_rows import row_counts
from iltero_schemas.models.iac.runtime_evaluation_files import evaluation_file_path, evaluation_file_ref_id
from iltero_schemas.models.iac.runtime_evaluation_writing import EvaluationFileWriter, RecordFacts
from iltero_schemas.models.iac.runtime_resolution_files import (
    RuntimeResolutionEntry,
    resolution_file_path,
    resolution_file_ref_id,
    resolution_files_identity,
    write_resolutions,
)
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_evaluator import ScannerChecksRef, ScannerEvaluator
from iltero_schemas.models.iac.scanner_reports.prowler import MAX_FINDINGS, kept_prowler, read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_reading import prowler_reading
from iltero_schemas.models.iac.scanner_verdicts import deployed_resource_verdict_of
from iltero_schemas.scanner_check_mappings.iac.descriptor import descriptor_digest, kept_descriptor
from iltero_schemas.vectors.prowler_report_cases import source_of

RECORD_FILE = "record.json"
SHAPE_FILE = "shape.json"
FILES_FOLDER = "files"
# The key and signature the generated mapping is named under. The checks of a runtime check's files only rebuild the
# descriptor digest from them; the signature itself is checked by the verifier.
_MAPPING_KEY = "dev-signing-key-vectors"
_MAPPING_SIGNATURE = "A" * 86
_OTHER_UNIT = "other-{:02d}"


class _Keeper:
    """Writes the files of a record to its folder and lists them in its evidence register."""

    def __init__(self, folder: Path, document: dict[str, Any]) -> None:
        self.folder = folder
        self.document = document
        self.refs: list[dict[str, Any]] = []
        self._templates = {ref["ref_id"]: ref for ref in document["evidence_refs"]}

    def template(self, ref_id: str) -> dict[str, Any]:
        return copy.deepcopy(self._templates[ref_id])

    def canonical_template(self) -> dict[str, Any]:
        """A register entry for a file of canonical JSON the Iltero CLI wrote."""
        return {**self.template("runtime/compiled.json"), "canonicalization": CANONICALIZATION}

    def keep(self, ref_id: str, path: str, data: bytes, template: dict[str, Any]) -> str:
        """Write ``data`` at ``path``, list it as ``ref_id`` like ``template``, and return its digest."""
        target = self.folder / FILES_FOLDER / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        self.refs.append({**template, "ref_id": ref_id, "path": path, "digest": digest(data), "size_bytes": len(data)})
        return digest(data)


def _path(name: str) -> str:
    return f"units/{UNIT}/runtime/{name}"


def _events(shape: Shape, facts: RecordFacts, members: list[Any], observed: Any, mapping: ScannerCheckMapping) -> Any:
    """The function that gives a shape's evaluations from the start each time, one event at a time, in the order of the
    files. An event is built without the checks of its own fields, which the writer's own checks stand in for."""
    order = resources_in_the_order_of_the_files(shape)
    tracked = shape.run == "tracked"
    identities = [identities_of(number, shape.identity_length, resolved=tracked) for number in range(shape.resources)]
    keys = [key_of(number, shape.identity_length, resolved=tracked) for number in range(shape.resources)]
    read = [ReadIdentity(provider="aws", scheme="aws_arn", value=arn_of(n, shape.identity_length)) for n in order]
    checked = CheckedDeployedResources(
        kind="deployed_resources", reading_digest=facts.reading_digest, identities_digests=facts.identities_digests
    )
    entries = {entry.assertion.id: entry for entry in mapping.spec.assertion_mappings}
    sample = sample_record(shape.run)["change"]["evaluations"]["checks"][0]

    def events() -> Iterator[AssuranceEvent]:
        for member in members:
            ref = AssertionRef(id=member.id, version=member.version, digest=member.digest)
            source = "server_bundle" if tracked else "local"
            common: dict[str, Any] = {
                "run": Run(id=facts.run, unit=facts.unit),
                "source_commit": facts.source_commit,
                "checked_content": checked,
                "executor": facts.executor,
                "assertion_source": source,
                "assertion_source_digest": member.source_digest,
                "bundle": None,
                "served_by": None,
            }
            if tracked:
                entry = entries[member.id]
                checks = next(each for each in entry.scanner_checks if each.stage.value == "runtime")
                reference = ScannerChecksRef(digest=entry.scanner_checks_digest(checks))
                verdict_of = deployed_resource_verdict_of(checks, observed)
                module: dict[str, Any] = {"compiled_digest": None, "compiler": None}
            else:
                module = {"compiled_digest": member.compiled_digest, "compiler": _compiler_of(sample)}
            for place, number in enumerate(order[: shape.evaluated or shape.resources]):
                if tracked:
                    verdict = verdict_of(read[place])
                    status, reason = verdict.status, verdict.status_reason
                    evaluator = ScannerEvaluator.model_construct(
                        engine=checks.tool,
                        version=observed.tool_version,
                        rule_ids=list(checks.rule_ids),
                        subject_match=checks.subject_match,
                        result_addresses=list(verdict.result_addresses),
                        unknown_paths=[],
                        failed_rule_ids=list(verdict.failed_rule_ids),
                        undecided_rule_ids=list(verdict.undecided_rule_ids),
                        local_exception=None,
                    )
                    provenance = Provenance.model_construct(
                        **common,
                        **module,
                        input_digest=facts.reading_digest,
                        evaluator=evaluator,
                        scanner_checks=reference,
                    )
                else:
                    status, reason = "not_evaluated", "subject_unresolved"
                    provenance = Provenance.model_construct(
                        **common, **module, input_digest=None, evaluator=None, scanner_checks=None
                    )
                yield AssuranceEvent.model_construct(
                    assertion=ref,
                    subject=EventSubject.model_construct(
                        kind=TargetKind.RESOURCE, key=keys[number], identities=identities[number]
                    ),
                    evaluation=Evaluation.model_construct(
                        activity="iac_runtime_check",
                        stage=Stage.RUNTIME,
                        status=status,
                        status_reason=reason,
                        status_detail=None,
                        policy_reason=None,
                        observations=None,
                    ),
                    provenance=provenance,
                    observed_at=facts.observed_at,
                )

    return events


def _compiler_of(row: dict[str, Any]) -> Any:
    return Compiler.model_validate(row["compiler"])


def generated_events(folder: Path) -> Any:
    """The function that gives the evaluations of the record in ``folder``, one event at a time, for the write phase.
    The shape and the record are read from the folder, and nothing is written."""
    shape = Shape(**json.loads((folder / SHAPE_FILE).read_text()))
    document = json.loads((folder / RECORD_FILE).read_text())
    members = assertion_members(shape)
    mapping = ScannerCheckMapping.model_validate(mapping_document(shape, members))
    report = report_of(shape)
    mapped = mapped_checks(shape)
    observed = read_prowler(report, mapped, source_of(report, mapped))
    stage = document["stages"]["runtime"]
    facts = RecordFacts(
        run=document["run"]["id"],
        unit=document["unit"],
        reading_digest=stage["redaction"]["input"]["digest"],
        executor=Executor.model_validate(document["change"]["evaluations"]["executor"]),
        observed_at=stage["observed_at"],
        source_commit=document["subject"]["source"]["commit"]["sha"],
        identities_digests=sorted(entry["digest"] for entry in document["change"]["applied_identities"]),
    )
    return _events(shape, facts, members, observed, mapping), facts


def generate(shape: Shape, folder: Path) -> dict[str, Any]:
    """Make the record of ``shape`` with its files in ``folder`` (which must be empty), and return its document.
    ``ValueError`` when the shape asks for what no record can be."""
    refused = shape.problem()
    if refused is not None:
        raise ValueError(refused)
    tracked = shape.run == "tracked"
    document = sample_record(shape.run)
    keeper = _Keeper(folder, document)
    members = assertion_members(shape)
    files = assertion_files(shape, members)
    for path, data in files.items():
        name = path.rsplit("/", 1)[-1]
        ref_id = "runtime/compiled.json" if name == "compiled.json" else name
        sample_ref_id = (
            "runtime/compiled.json" if not name.endswith(("yaml", "rego", "ast.json")) else _sample_name(name)
        )
        keeper.keep(ref_id, path, data, keeper.template(sample_ref_id))
    compiled = files[_path("assertions/compiled.json")]
    mapping_doc = mapping_document(shape, members)
    mapping_bytes = canonical_bytes(mapping_doc)
    mapping = ScannerCheckMapping.model_validate(mapping_doc)
    keeper.keep(
        "scanner-check-mapping.json",
        _path("scanner-check-mapping.json"),
        mapping_bytes,
        keeper.template("scanner-check-mapping.json"),
    )
    report = report_of(shape)
    mapped = mapped_checks(shape)
    kept = canonical_bytes(kept_prowler(report, mapped))
    reading_digest = digest(kept)
    sample_report = next(ref for ref in document["evidence_refs"] if ref["ref_id"].startswith("sha256-"))
    keeper.keep(
        f"sha256-{reading_digest[7:]}", _path(f"sha256-{reading_digest[7:]}"), kept, copy.deepcopy(sample_report)
    )
    observed = read_prowler(report, mapped, source_of(report, mapped))
    observations = canonical_bytes(observed.model_dump(mode="json", by_alias=True))
    keeper.keep(
        "prowler-observations.json",
        _path("prowler-observations.json"),
        observations,
        keeper.template("prowler-observations.json"),
    )
    reading = prowler_reading(report, mapped)
    for ref_id in ("runtime/redaction-policy.json", "runtime/bundle.tar.gz"):
        name = ref_id.rsplit("/", 1)[-1]
        if tracked or name != "bundle.tar.gz":
            keeper.keep(ref_id, _path(name), sample_file(shape.run, name), keeper.template(ref_id))
    # The applied identities documents: the unit's binds every resource, the others fill their share of the total.
    entries: list[dict[str, Any]] = []
    documents: list[AppliedDocument] = []
    if tracked:
        sample_entry = sample_record("tracked")["change"]["applied_identities"][0]
        units = [UNIT] + [_OTHER_UNIT.format(number) for number in range(1, shape.applied_documents)]
        for position, unit in enumerate(sorted(units)):
            data = applied_document(shape, *_numbers_and_fill(shape, unit, position))
            name = f"applied-identities-{unit}.json"
            entry_digest = keeper.keep(f"runtime/{name}", _path(name), data, keeper.canonical_template())
            entry = {**sample_entry, "unit": unit, "digest": entry_digest}
            entries.append(entry)
            if unit == UNIT:
                documents.append(
                    AppliedDocument(
                        AppliedIdentities.model_validate(entry), ResourceIdentities.model_validate(json.loads(data))
                    )
                )
    index = index_applied_documents(documents, SHIPPED_CATEGORY_TABLE)
    read_at = reading.read_at
    # The resources the reading names that resolve to no unit: every resource of a local run, and those beyond the
    # unit's.
    first_unresolved = shape.resources if tracked else 0
    last_unresolved = shape.resources + shape.unresolved if tracked else shape.resources
    unresolved = sorted(
        (
            {
                "identity": {"provider": "aws", "scheme": "aws_arn", "value": arn_of(number, shape.identity_length)},
                "resolution": resolve_in_index(
                    ReadIdentity(provider="aws", scheme="aws_arn", value=arn_of(number, shape.identity_length)),
                    index,
                    str(read_at),
                ).model_dump(mode="json"),
            }
            for number in range(first_unresolved, last_unresolved)
        ),
        key=lambda each: each["identity"]["value"],
    )
    run = document["run"]["id"]
    unresolved_bytes = canonical_bytes(
        {
            "apiVersion": "iltero.com/v1",
            "kind": "UnresolvedResources",
            "read_at": read_at,
            "reading_digest": reading_digest,
            "resources": unresolved,
            "run": run,
        }
    )
    unresolved_digest = keeper.keep(
        "runtime/unresolved-resources.json",
        _path("unresolved-resources.json"),
        unresolved_bytes,
        keeper.template("runtime/unresolved-resources.json"),
    )
    resolutions = {"count": 0, "files": []}
    if tracked:
        unit_entry = next(entry for entry in entries if entry["unit"] == UNIT)
        written = write_resolutions(
            (
                RuntimeResolutionEntry.model_validate(
                    {
                        "identity": {"provider": "aws", "scheme": "aws_arn", "value": arn_of(n, shape.identity_length)},
                        "tool": "terraform",
                        "address": identities_of(n, shape.identity_length, resolved=True)[0].value,
                    }
                )
                for n in range(shape.resources)
            ),
            resolution_files_identity(run, UNIT, reading_digest, unit_entry["digest"]),
        )
        template = keeper.canonical_template()
        for number, data in enumerate(written.files, 1):
            keeper.keep(resolution_file_ref_id(number), resolution_file_path(UNIT, number), data, template)
        resolutions = written.body.model_dump(mode="json")
    stage = document["stages"]["runtime"]
    facts = RecordFacts(
        run=run,
        unit=UNIT,
        reading_digest=reading_digest,
        executor=Executor.model_validate(document["change"]["evaluations"]["executor"]),
        observed_at=stage["observed_at"],
        source_commit=document["subject"]["source"]["commit"]["sha"],
        identities_digests=sorted(entry["digest"] for entry in entries),
    )
    writer = EvaluationFileWriter(_events(shape, facts, members, observed, mapping), facts)
    template = keeper.canonical_template()
    for number, data in enumerate(writer.files(), 1):
        keeper.keep(evaluation_file_ref_id(number), evaluation_file_path(UNIT, number), data, template)
    made = _Made(
        compiled, mapping_doc, observed, reading, entries, resolutions, unresolved_digest, reading_digest, members
    )
    return _finish(shape, document, keeper, writer, made)


def _numbers_and_fill(shape: Shape, unit: str, position: int) -> tuple[Iterator[int] | None, str, int]:
    """What ``applied_document`` is given for the ``position``-th unit: the resources it binds, its unit, and how many
    bytes it fills to."""
    if unit == UNIT:
        return iter(range(shape.resources)), unit, shape.applied_document_bytes
    if shape.dense_documents:
        # Resources of their own, found in no other document and beyond those the reading names.
        first = MAX_FINDINGS + position * (shape.dense_document_resources or MAX_RESOURCES)
        last = unit == _OTHER_UNIT.format(shape.applied_documents - 1) and shape.dense_last_document_resources > 0
        listed = shape.dense_last_document_resources if last else shape.dense_document_resources or MAX_RESOURCES
        return iter(range(first, first + listed)), unit, 0
    return None, unit, shape.applied_document_bytes


def _sample_name(name: str) -> str:
    return str(
        next(
            ref
            for ref in sample_record("tracked")["evidence_refs"]
            if ref["ref_id"].endswith(name.rsplit(".", 1)[-1]) and ref["ref_id"].startswith("ILT.IAC")
        )["ref_id"]
    )


@dataclass(frozen=True)
class _Made:
    """What ``generate`` made besides the evaluation files, for ``_finish`` to put in the record."""

    compiled: bytes
    mapping_doc: dict[str, Any]
    observed: Any
    reading: Any
    entries: list[dict[str, Any]]
    resolutions: dict[str, Any]
    unresolved_digest: str
    reading_digest: str
    members: list[Any]


def _finish(
    shape: Shape, document: dict[str, Any], keeper: _Keeper, writer: EvaluationFileWriter, made: _Made
) -> dict[str, Any]:
    """The document of the record, with the numbers, digests and register of what was written."""
    compiled, mapping_doc, observed, reading = made.compiled, made.mapping_doc, made.observed, made.reading
    entries, resolutions, members = made.entries, made.resolutions, made.members
    unresolved_digest, reading_digest = made.unresolved_digest, made.reading_digest
    tracked = shape.run == "tracked"
    body = writer.body
    stage = document["stages"]["runtime"]
    stage["assertions"].update(count=shape.checks, digest=digest(compiled))
    stage["redaction"]["input"]["digest"] = reading_digest
    report = stage["scanners"]["reports"][0]
    report.update(report_digest=reading_digest, results_read=len(observed.results))
    used = stage["scanners"]["scanner_check_mappings"][0]
    used["digest"] = digest_of(mapping_doc)
    if tracked:
        used["assertions_mapped"] = shape.checks
        used["descriptor_digest"] = descriptor_digest(
            kept_descriptor(mapping_doc, key_id=_MAPPING_KEY, signature=_MAPPING_SIGNATURE)
        )
        used["signature"] = _MAPPING_SIGNATURE
    counts = row_counts(body.checks)
    gaps = [
        CountGap(kind=kind, count=count).model_dump(mode="json")
        for kind, count in sorted(counts.no_decision_reasons.items())
    ]
    coverage = stage["coverage"]
    coverage.update(
        assertions_evaluated=counts.assertions_evaluated,
        evaluations=counts.evaluations,
        status_counts=counts.status_counts,
        evaluator_status_counts=counts.evaluator_status_counts,
        gaps=gaps,
        subjects_per_assertion=counts.subjects_per_assertion,
        subjects_evaluated=(shape.evaluated or shape.resources) if tracked else 0,
    )
    coverage["assertions_required"].update(
        value=shape.checks,
        required_assertion_digest=required_assertion_digest((m.id, m.version, m.digest) for m in members),
    )
    coverage["subjects_in_scope"].update(source_digest=reading_digest, value=shape.resources if tracked else 0)
    outcome = stage_outcome(Coverage.model_validate(coverage))
    stage["verdict"] = outcome.verdict.model_dump(mode="json")
    stage["evidence_status"] = outcome.evidence_status.model_dump(mode="json")
    change = document["change"]
    change.update(
        applied_identities=entries,
        unresolved_resources_digest=unresolved_digest,
        reading_covers=[reading.covers.model_dump(mode="json")]
        if reading.covers.accounts or reading.covers.regions
        else [],
        read_at=reading.read_at,
        resolutions=resolutions,
    )
    change["evaluations"].update(body.model_dump(mode="json"))
    document["evidence_refs"] = in_register_order(keeper.refs, lambda ref: (ref["path"], ref["ref_id"]))
    neutral = copy.deepcopy(document)
    neutral["change"]["resolutions"] = {"count": 0, "files": []}
    neutral["evidence_refs"] = [
        ref for ref in neutral["evidence_refs"] if not ref["ref_id"].startswith("runtime/resolutions/")
    ]
    neutral["stages"]["runtime"]["coverage"]["subjects_in_scope"]["value"] = 0
    combined = record_outcome(CAR.model_validate(neutral, context={SKIP_INTEGRITY_CHECKS: True}))
    document["coverage"] = combined.coverage.model_dump(mode="json")
    document["coverage"]["subjects_in_scope"]["value"] = coverage["subjects_in_scope"]["value"]
    document["verdict"] = combined.verdict.model_dump(mode="json")
    document["evidence_status"] = combined.evidence_status.model_dump(mode="json")
    (keeper.folder / RECORD_FILE).write_text(json.dumps(document))
    (keeper.folder / SHAPE_FILE).write_text(json.dumps(dataclasses.asdict(shape)))
    return document
