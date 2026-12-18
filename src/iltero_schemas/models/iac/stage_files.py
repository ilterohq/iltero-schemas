"""The files a stage of a change made with an IaC (infrastructure as code) tool sends the server with its record.

A stage that reads scanner reports keeps, in the record's evidence register, the redacted plan the reports were read
against (a stage whose scanners read the resources as deployed has no plan), each report as it kept it and the
observations it read from each. In a run the server opened, the stage sends these files with its record
(``named_documents``). Each file is one entry of the register, kept as canonical JSON, so a reader can check the bytes
it receives against the entry's digest; the redacted plan and each report name the redaction policy that ran over
them. A later record of the run still names a stage's files; they are sent with the record of that stage.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING

from iltero_schemas.canonical.common.encoding import CANONICALIZATION
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.iac.sent_document_limits import sent_document_limits
from iltero_schemas.models.iac.tool_names import PLAN_COLLECTORS, IacTool

if TYPE_CHECKING:
    from iltero_schemas.models.common.assertion import Stage
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.record_files import EvidenceRef

__all__ = [
    "SCANNER_STAGE_DOCUMENTS",
    "check_stage_files",
    "named_scanner_documents",
    "redacted_plan_entry",
    "sent_documents",
    "sent_documents_within_limits",
    "stage_file_entries",
]

# The documents a stage that reads scanner reports sends with its record in a run the server opened, in the order it
# sends them: the redacted plan, each report it kept, and the observations it read from each.
SCANNER_STAGE_DOCUMENTS: tuple[DocumentName, DocumentName, DocumentName] = (
    "redacted_plan",
    "scanner_report",
    "scanner_observations",
)


def redacted_plan_entry(car: CAR, stage: Stage) -> EvidenceRef | None:
    """The register entry of the redacted plan ``stage``'s scanner reports were read against, the one its scanners
    name; None for a stage that reads no scanner report, or reads the resources as deployed, or names a path the
    register does not hold."""
    scanners = car.stages[stage].scanners
    if scanners is None or scanners.redacted_plan is None:
        return None
    # The register lists its entries in order of their paths, so the first entry of a path is the first by name.
    return next((ref for ref in car.evidence_refs if ref.path == scanners.redacted_plan), None)


def sent_documents(car: CAR, stage: Stage) -> list[tuple[DocumentName, EvidenceRef]]:
    """Each file ``stage`` sends with its record, by the name of its kind, in the order it sends them: the redacted
    plan, then each scanner report it kept and the observations it read from it, in the order the stage lists its
    reports."""
    scanners = car.stages[stage].scanners
    if scanners is None:
        return []
    plan_name, report_name, observations_name = SCANNER_STAGE_DOCUMENTS
    plan = redacted_plan_entry(car, stage)
    sent: list[tuple[DocumentName, EvidenceRef]] = [(plan_name, plan)] if plan is not None else []
    for report in scanners.reports:
        sent += [(report_name, ref) for ref in _report_entries(car, report.report_digest)]
        sent += [(observations_name, ref) for ref in car.evidence_refs if ref.path == report.observations]
    return sent


def named_scanner_documents(car: CAR) -> Mapping[Stage, Mapping[DocumentName, tuple[str, ...]]]:
    """For each stage of a run the server opened that reads scanner reports, the files it read them with, by name, each
    by the ``ref_id`` of its register entry: the redacted plan (only a stage that reads a plan has one), each report it
    kept and the observations it read from each (``Activity.named_documents``). A run the tool opened sends none."""
    if car.run.opened_by != "server":
        return MappingProxyType({})
    named: dict[Stage, Mapping[DocumentName, tuple[str, ...]]] = {}
    # The register lists its entries in order of their paths, so when a digest or path names several entries the last
    # in that order is the one kept here.
    by_digest = {ref.digest: ref.ref_id for ref in car.evidence_refs}
    by_path = {ref.path: ref.ref_id for ref in car.evidence_refs}
    for stage, record in car.stages.items():
        if record.scanners is None:
            continue
        reports = record.scanners.reports
        plan_name, report_name, observations_name = SCANNER_STAGE_DOCUMENTS
        refs: dict[DocumentName, tuple[str, ...]] = {}
        if record.scanners.redacted_plan is not None:
            refs[plan_name] = (by_path[record.scanners.redacted_plan],)
        refs[report_name] = tuple(by_digest[report.report_digest] for report in reports)
        refs[observations_name] = tuple(by_path[report.observations] for report in reports)
        named[stage] = MappingProxyType(refs)
    return MappingProxyType(named)


def stage_file_entries(car: CAR, stage: Stage) -> list[EvidenceRef]:
    """The register entries ``stage`` sends with its record, in the order it sends them (``sent_documents``); none
    for a stage that reads no scanner report. Call only on a record whose stage files hold (``check_stage_files``)."""
    return [ref for _name, ref in sent_documents(car, stage)]


def _report_entries(car: CAR, report_digest: str) -> list[EvidenceRef]:
    return [ref for ref in car.evidence_refs if ref.digest == report_digest]


def check_stage_files(car: CAR, plan_tool: IacTool | None) -> None:
    """Raise ``ValueError`` unless each stage that reads scanner reports names each file it would send once, under one
    name: the redacted plan its scanners name, when they read a plan, an entry the plan's collector (that of
    ``plan_tool``, the IaC tool of the record's plan; none for a record that has no plan) wrote that names the
    redaction policy, and one entry of each report and of its observations, each kept as canonical JSON. In a run the
    server opened, such a stage exempts no path from its redaction policy, since the files it sends were redacted under
    it."""
    for stage, record in car.stages.items():
        if record.scanners is None:
            continue
        where = f"the {stage.value} stage"
        if record.scanners.redacted_plan is not None:
            plan = redacted_plan_entry(car, stage)
            if plan is None or plan_tool is None or plan.collector.tool != PLAN_COLLECTORS[plan_tool]:
                raise ValueError(
                    f"the redacted plan {where}'s scanner reports were read against is an entry of the evidence "
                    "register that the plan's collector wrote"
                )
            if plan.redaction_policy is None:
                raise ValueError(
                    f"the redacted plan {where}'s scanner reports were read against names the redaction policy that "
                    "ran over it"
                )
        for report in record.scanners.reports:
            if len(_report_entries(car, report.report_digest)) != 1:
                raise ValueError(f"{where} keeps one entry of its {report.tool} report")
        if car.run.opened_by == "server" and record.redaction.exempted:
            raise ValueError(
                f"{where} of a run the server opened, which reads scanner reports, exempts no path from its redaction "
                "policy"
            )
        entries = stage_file_entries(car, stage)
        if len({ref.ref_id for ref in entries}) != len(entries):
            raise ValueError(f"{where} sends each file with its record once, under one name")
        if any(ref.canonicalization != CANONICALIZATION for ref in entries):
            raise ValueError(f"{where} keeps the files it sends with its record as canonical JSON ({CANONICALIZATION})")


def sent_documents_within_limits(car: CAR, stage: Stage) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """The ``ref_id`` of each file ``stage`` sends with its record, in the order it sends them, split into those within
    the limits of its activity and stage (``sent_document_limits``) and those over one, decided from the sizes
    the register names so the writer and every reader decide the same: a file larger than its own limit is over it, and
    so is a file that would take the files sent before it past the total. Values are counted only when a file is read
    (``read_sent_document``), so a writer reads each file it sends that way first. The stage's scanner verdicts rest on
    every file it names, so one over a limit leaves them resting on a file a reader was not sent. Call only on a record
    whose stage files hold (``check_stage_files``). A stage that sends no scanner document gives ``((), ())``."""
    documents = sent_documents(car, stage)
    if not documents:
        # A stage that sends no scanner document has no limits to choose, and nothing to be over them.
        return (), ()
    limits = sent_document_limits(car.change.activity, stage)
    sent: list[str] = []
    over: list[str] = []
    total = 0
    for name, ref in documents:
        if ref.size_bytes > limits.documents[name].max_bytes or total + ref.size_bytes > limits.max_stage_bytes:
            over.append(ref.ref_id)
            continue
        total += ref.size_bytes
        sent.append(ref.ref_id)
    return tuple(sent), tuple(over)
