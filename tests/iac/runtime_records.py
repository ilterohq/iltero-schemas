"""A record of a runtime check built from the parts of a case of ``identity_resolution/cases.json``: the applied
identities documents and the unresolved resources document the case names, kept as entries of its evidence register,
and the resolutions it lists, on the record of the vectors that has none. No tracked line holds a cloud identifier."""

from __future__ import annotations

import copy
import dataclasses
import json
import sys
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from typing import Any

from iltero_schemas.canonical import CANONICALIZATION, canonical_bytes, digest, record_uuid, required_assertion_digest
from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.coverage import Coverage, stage_outcome
from iltero_schemas.models.common.coverage_gaps import NOT_IN_THE_READING, READ_BEFORE_THE_APPLIED_IDENTITIES, CountGap
from iltero_schemas.models.common.event import AssuranceEvent, Executor
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.numbered_files import NumberedFileKind, split_into_files
from iltero_schemas.models.common.stages import record_outcome
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.iac.runtime_check_rows import ListedEvaluationFile, RuntimeCheckEvaluations
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATIONS_PER_FILE,
    evaluation_file_path,
    evaluation_file_ref_id,
    evaluation_files_folder,
    short_evaluation_of,
)
from iltero_schemas.models.iac.runtime_evaluation_reading import (
    EvaluationObserver,
    EvaluationsChecked,
    check_evaluations,
)
from iltero_schemas.models.iac.runtime_evaluation_writing import EvaluationFileWriter, RecordFacts, record_facts
from iltero_schemas.models.iac.runtime_resolution_files import (
    RESOLUTION_FILES,
    ListedResolutionFile,
    RuntimeCheckResolutions,
    RuntimeResolutionEntry,
    WrittenResolutions,
    resolution_file_path,
    resolution_file_ref_id,
    resolution_files_identity,
)
from iltero_schemas.models.iac.runtime_resolution_reading import read_resolutions
from iltero_schemas.models.providers.aws import account_and_region_of_arn
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import ACCOUNT, REGION, arn
from tests.iac.identity_resolution import applied_documents, arn_of, identity_of
from tests.register_order import list_register_in_order

RECORD = "iac/tracked_run_runtime_check"
# The record whose one evaluation has no subject, which a case that evaluates an assertion takes it from.
NO_SUBJECT_RECORD = "iac/tracked_run_runtime_check_empty_reading_no_selected_type"
FOLDER = "units/root/runtime"
RESOLUTIONS_FOLDER = f"{FOLDER}/resolutions/"


def _keep(document: dict[str, Any], files: dict[str, bytes], name: str, data: bytes) -> str:
    """Keep ``data`` as the register entry ``runtime/<name>`` of ``document``, and return its digest."""
    template = next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/compiled.json")
    entry = {**copy.deepcopy(template), "ref_id": f"runtime/{name}", "path": f"{FOLDER}/{name}"}
    entry.update(digest=digest(data), size_bytes=len(data), canonicalization=CANONICALIZATION)
    document["evidence_refs"].append(entry)
    list_register_in_order(document)
    files[entry["path"]] = data
    return str(entry["digest"])


def _covers(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The accounts and regions the ARNs of ``entries`` name, as the reading that named them covered."""
    accounts: set[str] = set()
    regions: set[str] = set()
    for entry in entries:
        account, region = account_and_region_of_arn(arn_of(entry["identity_parts"]))
        accounts |= {account} if account else set()
        regions |= {region} if region else set()
    if not accounts and not regions:
        return []
    return [{"provider": "aws", "accounts": sorted(accounts), "regions": sorted(regions)}]


def _without_evaluations(document: dict[str, Any], files: dict[str, bytes]) -> None:
    """Take the evaluations out of the base record: a case here is about what the resolutions and documents say, not
    about the evaluations of the report the base was built from, which no longer follow its resources."""
    # The cases name the unit ``root``, as the base of the vectors names its own.
    text = json.dumps(document).replace("units/database/", "units/root/")
    document.clear()
    document.update(json.loads(text), unit="root")
    document["subject"]["unit"] = "root"
    document["metadata"]["uuid"] = record_uuid(document["run"]["id"], "root")
    for path in [path for path in files if path.startswith("units/database/")]:
        files[path.replace("units/database/", "units/root/")] = files.pop(path)
    stage = document["stages"]["runtime"]
    # The cases' times are those of the first base of the vectors.
    stage.update(observed_at="2026-11-26T00:30:00.000Z")
    stage["reference_time"]["value"] = "2026-11-26T00:18:00Z"
    document["change"]["read_at"] = "2026-11-26T00:30:00.000Z"
    document["events"] = None
    stage["events"] = None
    _keep_evaluations(document, files, [])
    compiled = json.loads(files[stage["assertions"]["index"]])
    compiled["assertions"] = []
    index = stage["assertions"]["index"]
    files[index] = (json.dumps(compiled, indent=2, sort_keys=True) + "\n").encode()
    stage["assertions"].update(count=0, digest=digest(files[index]))
    for ref in document["evidence_refs"]:
        if ref["path"] == index:
            ref.update(digest=digest(files[index]), size_bytes=len(files[index]))
    stage["coverage"]["assertions_required"].update(value=0, required_assertion_digest=required_assertion_digest([]))
    counts = dict.fromkeys(stage["coverage"]["status_counts"], 0)
    stage["coverage"].update(
        evaluations=0,
        status_counts=counts,
        evaluator_status_counts={},
        assertions_evaluated=0,
        subjects_evaluated=0,
        subjects_per_assertion={},
    )


class FilesAskedFor(Mapping[str, bytes]):
    """Files given by key, each a new copy of its bytes, that remember what was asked for and, each time one is asked
    for, how many holders the one asked for before it still has beyond this mapping. ``asked`` counts every ask, so a
    file read twice is listed twice."""

    def __init__(self, files: Mapping[str, bytes]) -> None:
        self._files = {key: bytearray(value) for key, value in files.items()}
        self.asked: list[str] = []
        self.still_held: list[int] = []
        self._previous: bytes | None = None

    def __getitem__(self, key: str) -> bytes:
        if self._previous is not None:
            # One for this mapping's own reference and one for the argument of the call that counts them. This sees only
            # references the interpreter counts, which is what a reader holding a file in a list or a variable would
            # add; it cannot see a copy the reader made of the bytes (a slice or a decoded text).
            self.still_held.append(sys.getrefcount(self._previous) - 2)
        self.asked.append(key)
        self._previous = bytes(self._files[key])
        return self._previous

    def __iter__(self) -> Iterator[str]:
        return iter(self._files)

    def __len__(self) -> int:
        return len(self._files)


@dataclass(frozen=True)
class EvaluationsRead:
    """What reading a runtime check's evaluation files gave: the evaluations as events, in the order of the files, and
    the problems, as (where, what) pairs. A reading with problems gives no events."""

    events: list[AssuranceEvent] = field(default_factory=list)
    problems: list[tuple[str, str]] = field(default_factory=list)


class _CollectedEvents:
    def __init__(self) -> None:
        self.events: list[AssuranceEvent] = []

    def see(self, index: int, event: AssuranceEvent) -> None:
        self.events.append(event)


def checked_evaluations(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, observer: EvaluationObserver
) -> EvaluationsChecked:
    """What ``check_evaluations`` gives for the evaluation files of ``files``, with the resolutions its resolution files
    give."""
    return check_evaluations(car, change, files, observer, read_resolutions(car, change, files))


def read_evaluations(car: CAR, change: IacRuntimeCheck, files: KeptFiles) -> EvaluationsRead:
    """The evaluations of ``car`` as events, held all at once, or the problems that keep them from being read."""
    collected = _CollectedEvents()
    problems = check_evaluations(car, change, files, collected, read_resolutions(car, change, files)).problems
    return EvaluationsRead(problems=problems) if problems else EvaluationsRead(events=collected.events)


@dataclass(frozen=True)
class WrittenEvaluations:
    """The body and the bytes of every file of written evaluations, for a test that holds them all."""

    body: RuntimeCheckEvaluations
    files: list[bytes]


def write_all_evaluations(events: Iterable[AssuranceEvent], facts: RecordFacts) -> WrittenEvaluations:
    """The body and the files for ``events``, given to the writer in the order of the files, as it asks for them."""
    ordered = sorted(events, key=lambda event: short_evaluation_of(event).order_key)
    writing = EvaluationFileWriter(lambda: ordered, facts)
    files = list(writing.files())
    return WrittenEvaluations(writing.body, files)


def _of_the_record(event: AssuranceEvent, facts: RecordFacts) -> AssuranceEvent:
    """``event`` as an evaluation of the record ``facts`` describe: its run, executor, time, source commit and reading
    are the record's, which a case that takes an evaluation of another sample needs."""
    provenance = event.provenance
    checked = provenance.checked_content.model_copy(
        update={"reading_digest": facts.reading_digest, "identities_digests": facts.identities_digests}
    )
    run = provenance.run.model_copy(update={"id": facts.run, "unit": facts.unit})
    changed = provenance.model_copy(
        update={
            "run": run,
            "executor": facts.executor,
            "source_commit": facts.source_commit,
            "checked_content": checked,
        }
    )
    return event.model_copy(update={"provenance": changed, "observed_at": facts.observed_at})


def _keep_evaluations(document: dict[str, Any], files: dict[str, bytes], events: list[AssuranceEvent]) -> None:
    """Keep ``events`` as the evaluation files of the record, listed in its body and named in its register."""
    stage = document["stages"]["runtime"]
    folder = evaluation_files_folder(document["unit"])
    body = document["change"]["evaluations"]
    template = copy.deepcopy(next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/compiled.json"))
    document["evidence_refs"] = [ref for ref in document["evidence_refs"] if not ref["path"].startswith(folder)]
    for path in [path for path in files if path.startswith(folder)]:
        del files[path]
    facts = RecordFacts(
        run=document["run"]["id"],
        unit=document["unit"],
        reading_digest=stage["redaction"]["input"]["digest"],
        executor=Executor.model_validate(body["executor"]),
        observed_at=stage["observed_at"],
        source_commit=document["subject"]["source"]["commit"]["sha"],
        identities_digests=sorted(entry["digest"] for entry in document["change"]["applied_identities"]),
    )
    written = write_all_evaluations([_of_the_record(event, facts) for event in events], facts)
    body.update(written.body.model_dump(mode="json"))
    for number, data in enumerate(written.files, 1):
        path = evaluation_file_path(document["unit"], number)
        document["evidence_refs"].append(
            {
                **template,
                "canonicalization": CANONICALIZATION,
                "digest": digest(data),
                "path": path,
                "ref_id": evaluation_file_ref_id(number),
                "size_bytes": len(data),
            }
        )
        list_register_in_order(document)
        files[path] = data


def written_resolutions(
    resolutions: list[RuntimeResolutionEntry],
    identity: dict[str, str],
    kind: NumberedFileKind[RuntimeResolutionEntry],
) -> WrittenResolutions:
    """What ``write_resolutions`` gives, with the limits of ``kind`` (a test lowers them to fill several files)."""
    ordered = sorted(resolutions, key=kind.order_key)
    written = list(split_into_files(kind, identity, ordered))
    body = RuntimeCheckResolutions(
        count=len(ordered),
        files=[ListedResolutionFile(digest=each.summary.digest, count=each.summary.count) for each in written],
    )
    return WrittenResolutions(body, [each.data for each in written])


def keep_resolutions(
    document: dict[str, Any],
    files: dict[str, bytes],
    resolutions: list[RuntimeResolutionEntry],
    kind: NumberedFileKind[RuntimeResolutionEntry] = RESOLUTION_FILES,
) -> dict[str, Any]:
    """Keep ``resolutions`` as the resolution files of the record, named in its register, and return the part of the
    body that lists them. The record must name an applied identities entry for its unit, unless it has no resolution."""
    stage = document["stages"]["runtime"]
    entry = next((each for each in document["change"]["applied_identities"] if each["unit"] == document["unit"]), None)
    if not resolutions:
        return {"count": 0, "files": []}
    assert entry is not None
    identity = resolution_files_identity(
        document["run"]["id"], document["unit"], stage["redaction"]["input"]["digest"], entry["digest"]
    )
    written = written_resolutions(resolutions, identity, kind)
    template = copy.deepcopy(next(ref for ref in document["evidence_refs"] if ref["ref_id"] == "runtime/compiled.json"))
    for number, data in enumerate(written.files, 1):
        path = resolution_file_path(document["unit"], number)
        document["evidence_refs"].append(
            {
                **template,
                "canonicalization": CANONICALIZATION,
                "digest": digest(data),
                "path": path,
                "ref_id": resolution_file_ref_id(number),
                "size_bytes": len(data),
            }
        )
        files[path] = data
    list_register_in_order(document)
    return written.body.model_dump(mode="json")


def with_resolutions(
    document: dict[str, Any],
    files: dict[str, bytes],
    resolutions: list[RuntimeResolutionEntry],
    kind: NumberedFileKind[RuntimeResolutionEntry] = RESOLUTION_FILES,
) -> tuple[dict[str, Any], dict[str, bytes]]:
    """A copy of ``document`` and ``files`` whose resolutions are ``resolutions``, written as its resolution files and
    listed in its body and register; the number of resources its stage counts in scope follows, and nothing else of the
    record does."""
    changed = copy.deepcopy(document)
    kept = {
        path: data
        for path, data in files.items()
        if not path.startswith(f"units/{changed['unit']}/runtime/resolutions/")
    }
    changed["evidence_refs"] = [
        ref for ref in changed["evidence_refs"] if not ref["ref_id"].startswith("runtime/resolutions/")
    ]
    changed["change"]["resolutions"] = keep_resolutions(changed, kept, resolutions, kind)
    for coverage in (changed["stages"]["runtime"]["coverage"], changed["coverage"]):
        coverage["subjects_in_scope"]["value"] = len(resolutions)
    return changed, kept


def resolutions_of(document: dict[str, Any], files: dict[str, bytes]) -> list[RuntimeResolutionEntry]:
    """The entries of the record's resolution files, in order."""
    entries: list[RuntimeResolutionEntry] = []
    for number in range(1, len(document["change"]["resolutions"]["files"]) + 1):
        data = json.loads(files[resolution_file_path(document["unit"], number)])
        entries += [RuntimeResolutionEntry.model_validate(each) for each in data["resolutions"]]
    return entries


def keep_events(document: dict[str, Any], files: dict[str, bytes]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """A copy of ``document`` whose ``events`` (each as JSON) are kept as the record's evaluation files, and the files
    with them; the record then lists no event. For a test that edits the evaluations of a sample as events."""
    changed = copy.deepcopy(document)
    kept = dict(files)
    events = [AssuranceEvent.model_validate(each) for each in changed["events"]]
    changed["events"] = None
    _keep_evaluations(changed, kept, events)
    return changed, kept


def with_evaluations_of(car: CAR, files: KeptFiles, events: list[AssuranceEvent]) -> tuple[CAR, KeptFiles]:
    """``car`` and ``files`` with the evaluations of ``car``'s runtime check changed to ``events``, written as its files
    and listed in its body (its stage and register are left as they are: for a reader that only reads the files)."""
    change = car.change
    assert isinstance(change, IacRuntimeCheck)
    facts = record_facts(car)
    written = write_all_evaluations(events, facts)
    folder = evaluation_files_folder(car.unit)
    template = next(ref for ref in car.evidence_refs if ref.path.startswith(folder))
    refs = [ref for ref in car.evidence_refs if not ref.path.startswith(folder)] + [
        template.model_copy(
            update={
                "digest": digest(data),
                "path": evaluation_file_path(car.unit, number),
                "ref_id": evaluation_file_ref_id(number),
                "size_bytes": len(data),
            }
        )
        for number, data in enumerate(written.files, 1)
    ]
    changed = car.model_copy(
        update={"change": change.model_copy(update={"evaluations": written.body}), "evidence_refs": refs}
    )
    return changed, dataclasses.replace(files, evaluation_files={digest(data): data for data in written.files})


LOCAL_RUNTIME_CHECK = "iac/local_run_runtime_check"


def many_local_events(count: int) -> list[AssuranceEvent]:
    """``count`` evaluations of the local sample's check, each about another resource and not evaluated for want of a
    subject, in the order of the files: a record of them needs no resolution and counts no resource that reached a
    result."""
    first = events_of(LOCAL_RUNTIME_CHECK)[0]
    events = []
    for number in range(count):
        identity = Identity(
            scheme="aws_arn", value=arn("rds", REGION, ACCOUNT, f"db:resource-{number:07d}"), scope=None
        )
        subject = first.subject.model_copy(
            update={"identities": [identity], "key": subject_key("resource", [identity])}
        )
        events.append(first.model_copy(update={"subject": subject}))
    return sorted(events, key=lambda event: short_evaluation_of(event).order_key)


def local_record_of(events: list[AssuranceEvent]) -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    """The local runtime check sample with its evaluations replaced by ``events``, the record's body and register naming
    the files that hold them."""
    document = json.loads((VECTORS / "records" / f"{LOCAL_RUNTIME_CHECK}.json").read_bytes())
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    files = reader_kept_files(document, kept_files_of(LOCAL_RUNTIME_CHECK))
    car, files = with_evaluations_of(car, files, events)
    assert isinstance(car.change, IacRuntimeCheck)
    return car, car.change, files


def local_record_of_many_evaluations(count: int) -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    """The local runtime check sample with ``count`` evaluations (``many_local_events``) in its files."""
    return local_record_of(many_local_events(count))


def local_record_repeating_an_evaluation_beyond_a_file_not_given() -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    """A record of three evaluation files whose second is not given, and whose third holds the evaluation the first
    begins with, so the same assertion and subject are in files 1 and 3."""
    car, change, files = local_record_of_many_evaluations(2 * EVALUATIONS_PER_FILE + 1)
    first = change.evaluations.files[0].digest
    document = json.loads(files.evaluation_files[first])
    third = canonical_bytes({**document, "number": 3, "evaluations": [document["evaluations"][0]]})
    listed = [*change.evaluations.files[:2], ListedEvaluationFile(digest=digest(third), count=1)]
    changed = change.model_copy(update={"evaluations": change.evaluations.model_copy(update={"files": listed})})
    given = {first: files.evaluation_files[first], digest(third): third}
    refs = [
        ref.model_copy(update={"digest": digest(third), "size_bytes": len(third)})
        if ref.ref_id == evaluation_file_ref_id(3)
        else ref
        for ref in car.evidence_refs
    ]
    changed_car = car.model_copy(update={"change": changed, "evidence_refs": refs})
    return changed_car, changed, dataclasses.replace(files, evaluation_files=given)


def local_record_whose_last_evaluation_is_about_a_resolved_resource() -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    """A record of two files whose last evaluation, alone in the second file, is about a resource for want of an
    evaluator: a run the tool opened resolves no resource, so each evaluation of it is not evaluated for want of a
    subject."""
    events = many_local_events(EVALUATIONS_PER_FILE + 1)
    last = events[-1]
    decided = last.evaluation.model_copy(update={"status_reason": "evaluator_unavailable"})
    return local_record_of([*events[:-1], last.model_copy(update={"evaluation": decided})])


def with_events(name: str) -> dict[str, Any]:
    """The sample record ``name`` with its evaluations listed in ``events``, each as JSON, for ``keep_events``."""
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_bytes())
    document["events"] = [event.model_dump(mode="json", by_alias=True) for event in events_of(name)]
    return document


def events_of(name: str) -> list[AssuranceEvent]:
    """The evaluations of the sample record ``name``, as events."""
    document = json.loads((VECTORS / "records" / f"{name}.json").read_bytes())
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    return read_evaluations(car, car.change, reader_kept_files(document, kept_files_of(name))).events


def _evaluating_one_assertion(document: dict[str, Any], files: dict[str, bytes], compiled: bytes) -> None:
    """Give the record back the one assertion the base evaluates, as an evaluation without a subject, so a case can say
    which resource types its checks select. Its content is named once the case's documents are known."""
    stage = document["stages"]["runtime"]
    index = stage["assertions"]["index"]
    files[index] = compiled
    stage["assertions"].update(count=1, digest=digest(compiled))
    entries = json.loads(compiled)["assertions"]
    event = events_of(NO_SUBJECT_RECORD)[0]
    _keep_evaluations(document, files, [event])
    for ref in document["evidence_refs"]:
        if ref["path"] == index:
            ref.update(digest=digest(files[index]), size_bytes=len(files[index]))
    statuses = dict.fromkeys(stage["coverage"]["status_counts"], 0)
    statuses["not_applicable"] = 1
    key = f"{event.assertion.id}@{event.assertion.version}"
    stage["coverage"]["assertions_required"].update(
        value=1,
        required_assertion_digest=required_assertion_digest(
            (entry["id"], entry["version"], entry["document_digest"]) for entry in entries
        ),
    )
    stage["coverage"].update(
        evaluations=1,
        status_counts=statuses,
        evaluator_status_counts={"none": statuses},
        assertions_evaluated=1,
        subjects_evaluated=0,
        subjects_per_assertion={key: 0},
    )


def runtime_record(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The document of a record of the runtime check of the vectors, with the resolutions and documents ``case`` names,
    and the files it kept, by path."""
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{RECORD}.json").read_bytes())
    files = dict(kept_files_of(RECORD))
    compiled = files[document["stages"]["runtime"]["assertions"]["index"]]
    _without_evaluations(document, files)
    if case.get("keeps_the_base_evaluation"):
        _evaluating_one_assertion(document, files, compiled)
    old = {
        ref["path"]
        for ref in document["evidence_refs"]
        if ref["ref_id"].startswith(("runtime/applied", "runtime/unres", "runtime/resolutions/"))
    }
    document["evidence_refs"] = [ref for ref in document["evidence_refs"] if ref["path"] not in old]
    files = {path: data for path, data in files.items() if path not in old}
    served = applied_documents(case["applied"])
    entries = []
    for each in served:
        data = canonical_bytes(each.identities.model_dump(mode="json", by_alias=True))
        entries.append(
            {
                **each.entry.model_dump(mode="json"),
                "digest": _keep(document, files, f"applied-{each.entry.unit}.json", data),
            }
        )
    resources = sorted(
        (
            {"identity": identity_of(entry["identity_parts"]), "resolution": entry["resolution"]}
            for entry in case["unresolved"]
        ),
        key=lambda resource: resource["identity"]["value"],
    )
    unresolved_document = {
        "apiVersion": "iltero.com/v1",
        "kind": "UnresolvedResources",
        "read_at": case.get("unresolved_read_at", document["change"]["read_at"]),
        "reading_digest": case.get(
            "unresolved_reading_digest", document["stages"]["runtime"]["redaction"]["input"]["digest"]
        ),
        "resources": resources,
        "run": case.get("unresolved_run", document["run"]["id"]),
    }
    unresolved = canonical_bytes(unresolved_document)
    if case.get("not_canonical") == "unresolved":
        unresolved = json.dumps(unresolved_document, indent=1).encode()
    unresolved_digest = _keep(document, files, "unresolved-resources.json", unresolved)
    resolutions = [
        RuntimeResolutionEntry.model_validate(
            {
                "identity": identity_of(entry["identity_parts"]),
                "tool": entry["resolution"]["tool"],
                "address": entry["resolution"]["address"],
            }
        )
        for entry in case["resolutions"]
    ]
    covers = case.get("reading_covers", _covers([*case["resolutions"], *case["unresolved"]]))
    if covers == "of_the_resolutions":
        covers = _covers(case["resolutions"])
    document["change"].update(
        applied_identities=entries, unresolved_resources_digest=unresolved_digest, reading_covers=covers
    )
    document["change"]["resolutions"] = keep_resolutions(document, files, resolutions)
    if "read_at" in case:
        document["change"]["read_at"] = case["read_at"]
    stage = document["stages"]["runtime"]
    listed = {
        NOT_IN_THE_READING: case["listed_gap_count"],
        READ_BEFORE_THE_APPLIED_IDENTITIES: case.get("listed_read_before_count", 0),
        **case.get("listed_gaps", {}),
    }
    gaps = [CountGap(kind=kind, count=count).model_dump(mode="json") for kind, count in listed.items() if count]
    stage["coverage"].update(gaps=gaps)
    stage["coverage"]["subjects_in_scope"]["value"] = len(resolutions)
    outcome = stage_outcome(Coverage.model_validate(stage["coverage"]))
    stage["verdict"] = outcome.verdict.model_dump(mode="json")
    stage["evidence_status"] = outcome.evidence_status.model_dump(mode="json")
    # The record's own coverage and verdict come from its stage, counted over no resolution so a refused one is still
    # written; only the number of resources in scope is then the case's.
    neutral = copy.deepcopy(document)
    neutral["change"]["resolutions"] = {"count": 0, "files": []}
    neutral["evidence_refs"] = [
        ref for ref in neutral["evidence_refs"] if not ref["path"].startswith(RESOLUTIONS_FOLDER)
    ]
    neutral["change"]["read_at"] = document["stages"]["runtime"]["observed_at"]
    neutral["stages"]["runtime"]["coverage"]["subjects_in_scope"]["value"] = 0
    combined = record_outcome(CAR.model_validate(neutral, context={SKIP_INTEGRITY_CHECKS: True}))
    document["coverage"] = combined.coverage.model_dump(mode="json")
    document["coverage"]["subjects_in_scope"]["value"] = len(resolutions)
    document["verdict"] = combined.verdict.model_dump(mode="json")
    document["evidence_status"] = combined.evidence_status.model_dump(mode="json")
    dropped = case.get("drop_from_register")
    if dropped is not None:
        name = "unresolved-resources.json" if dropped == "unresolved" else "applied-root.json"
        document["evidence_refs"] = [ref for ref in document["evidence_refs"] if not ref["ref_id"].endswith(name)]
    for ref in document["evidence_refs"]:
        if ref["ref_id"].endswith("applied-root.json"):
            ref["size_bytes"] += case.get("register_size_off_by_for_applied", 0)
        if ref["ref_id"].endswith("unresolved-resources.json"):
            ref["size_bytes"] += case.get("register_size_off_by_for_unresolved", 0)
    dropped = case.get("drop_from_files")
    if dropped is not None:
        files = {
            path: data
            for path, data in files.items()
            if not path.endswith("unresolved-resources.json" if dropped == "unresolved" else "applied-root.json")
        }
    return document, files
