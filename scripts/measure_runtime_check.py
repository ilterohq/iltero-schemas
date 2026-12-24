"""Measure what writing and checking a runtime check's record costs, on a record made for the purpose.

Each phase runs in a child process of its own, so its peak memory is its own: ``write`` (the evaluation files,
written one evaluation at a time), ``cli_write`` (the same files from a list of evaluations held in memory, read three
times as the Iltero CLI does) and ``check`` (``runtime_file_problems``, the call a server makes for a run it opened).
Each prints one JSON line on standard output with its measurements and a sentence on standard error. The record is made
first, in the folder, by a child of its own (``prepare``).

Usage: python scripts/measure_runtime_check.py --evaluations 100000 --folder /path/to/an/empty/folder

Exit status 0 when the phases ran and a record that is legal was accepted, 1 when a legal record was refused, 2 for a
flag it does not know. On Windows, which has no ``resource`` module, the peak memory is null.
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import platform
import subprocess
import sys
import time
import tracemalloc
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

try:
    import resource
except ImportError:
    # Windows has no ``resource`` module: the peak memory is then reported as null.
    resource = None  # type: ignore[assignment]

from large_runtime_documents import (
    LONGEST_IDENTITY_LENGTH,
    USUAL_IDENTITY_LENGTH,
    Shape,
    applied_document,
    checks_and_resources,
)
from large_runtime_reading import read_generated
from large_runtime_records import RECORD_FILE, SHAPE_FILE, generate, generated_events

from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac import runtime_evaluation_reading
from iltero_schemas.models.iac.applied_identities import MAX_APPLIED_IDENTITIES_BYTES
from iltero_schemas.models.iac.runtime_evaluation_files import MAX_CHECKS
from iltero_schemas.models.iac.runtime_evaluation_writing import EvaluationFileWriter
from iltero_schemas.models.iac.runtime_events import EventsOfEvaluations
from iltero_schemas.models.iac.runtime_file_checks import runtime_file_problems
from iltero_schemas.models.iac.runtime_resolutions import READ_DOCUMENT_LIMITS
from iltero_schemas.models.iac.scanner_reports.prowler import MAX_FINDINGS

PHASES = ("write", "cli_write", "check")
OBSERVERS = ("none", "replay")
# The shapes that cost the most a record of their kind may cost, the first of them (none) being an ordinary one: a
# phase whose record is refused on purpose has one of the others.
WORST_CASE_SHAPES = (
    "none",
    "rows_selecting_every_resource",
    "applied_documents_at_their_limit",
    "dense_applied_documents",
    "long_address_documents_at_their_limit",
    "every_evaluation_its_own_shape",
)
# The resources each check is evaluated about in a record whose checks select every resource: one, so the record is
# refused for the evaluations it lacks after the most is read.
SELECTED_RESOURCES = 1
_BYTES_PER_MEBIBYTE = 1024 * 1024


def peak_memory_bytes() -> int | None:
    """The most memory this process has held, in bytes (the system counts it in bytes on macOS and in kibibytes on
    Linux, which this converts); None where the system cannot say (Windows)."""
    if resource is None:
        return None
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak if sys.platform == "darwin" else peak * 1024


class ReplayTally:
    """What the Iltero CLI's replay keeps of each evaluation: the subject names of each assertion, and what it reads of
    the event."""

    def __init__(self) -> None:
        self.names: dict[str, set[str]] = {}
        self.sources: set[tuple[str, str]] = set()

    def see(self, index: int, event: AssuranceEvent) -> None:
        self.names.setdefault(event.assertion.id, set()).add(event.subject.identities[-1].value)
        self.sources.add((event.provenance.assertion_source, event.provenance.run.id))


class _Timed:
    """Gives the events of a function and adds up the time spent making them."""

    def __init__(self, events: Callable[[], Iterator[AssuranceEvent]]) -> None:
        self._events = events
        self.seconds = 0.0

    def __call__(self) -> Iterator[AssuranceEvent]:
        iterator = self._events()
        while True:
            started = time.perf_counter()
            try:
                event = next(iterator)
            except StopIteration:
                self.seconds += time.perf_counter() - started
                return
            self.seconds += time.perf_counter() - started
            yield event


def _dense_document_bytes(shape: Shape) -> int:
    """The bytes of one document that lists ``MAX_RESOURCES`` resources, each of its own."""
    return len(applied_document(shape, iter(range(MAX_FINDINGS, MAX_FINDINGS + MAX_RESOURCES)), "other-01", 0))


PROBED_RESOURCES = 1000


def _bytes_of_a_long_resource(shape: Shape) -> int:
    """The bytes one resource of the document of another unit takes, with the longest address the contract allows."""
    document = applied_document(shape, iter(range(MAX_FINDINGS, MAX_FINDINGS + PROBED_RESOURCES)), "other-01", 0)
    return -(-len(document) // PROBED_RESOURCES)


def _shape_of(arguments: argparse.Namespace) -> Shape:
    checks, resources = checks_and_resources(arguments.evaluations, arguments.checks)
    documents, size = arguments.applied_documents, arguments.applied_document_bytes
    evaluated, dense, each, long_addresses, length, last = 0, False, 0, False, arguments.address_length, 0
    if arguments.worst_case == "applied_documents_at_their_limit":
        # As many documents of the most one may hold as the documents may hold together, the last one the rest.
        biggest = READ_DOCUMENT_LIMITS["resource_identities"].max_bytes
        documents = -(-MAX_APPLIED_IDENTITIES_BYTES // biggest)
        size = MAX_APPLIED_IDENTITIES_BYTES // documents
    elif arguments.worst_case == "long_address_documents_at_their_limit":
        # As many documents of the bytes the limit allows each, listing as many resources as fit with the longest
        # addresses the contract allows, every identifier of its own.
        dense, long_addresses = True, True
        total = arguments.total_applied_bytes or MAX_APPLIED_IDENTITIES_BYTES
        documents = -(-total // READ_DOCUMENT_LIMITS["resource_identities"].max_bytes)
        size = total // documents
        probe = Shape(
            evaluations=1,
            checks=1,
            resources=1,
            long_addresses=True,
            long_address_length=length,
            distinct_types=arguments.distinct_types,
        )
        each = min(size // _bytes_of_a_long_resource(probe), MAX_RESOURCES)
        if arguments.other_resources:
            # Resources of the other units given, as many documents as hold them.
            each = min(each, arguments.other_resources)
            documents = 1 + -(-arguments.other_resources // each)
            last = arguments.other_resources - (documents - 2) * each
    elif arguments.worst_case == "dense_applied_documents":
        # Documents that list the most resources each, of the most documents the bytes allow.
        dense = True
        probe = Shape(evaluations=1, checks=1, resources=1, dense_documents=True)
        size = _dense_document_bytes(probe)
        documents = arguments.dense_documents or MAX_APPLIED_IDENTITIES_BYTES // size
    elif arguments.worst_case == "rows_selecting_every_resource":
        checks, resources, evaluated = MAX_CHECKS, arguments.resources or MAX_FINDINGS, SELECTED_RESOURCES
    elif arguments.resources:
        resources = arguments.resources
        checks = arguments.evaluations // resources
    return Shape(
        evaluations=checks * (evaluated or resources),
        checks=checks,
        resources=resources,
        run=arguments.run,
        identity_length=arguments.identity_length,
        applied_documents=documents,
        applied_document_bytes=size,
        unresolved=arguments.unresolved,
        evaluated=evaluated,
        dense_documents=dense,
        dense_last_document_resources=last or arguments.dense_last_resources,
        dense_document_resources=each,
        long_address_length=length,
        long_addresses=long_addresses,
        distinct_types=arguments.distinct_types,
    )


def _folder_sizes(folder: Path) -> dict[str, int]:
    document = json.loads((folder / RECORD_FILE).read_text())
    sizes = {
        "evaluation_files": 0,
        "evaluation_file_bytes": 0,
        "resolution_file_bytes": 0,
        "applied_identities_bytes": 0,
    }
    for ref in document["evidence_refs"]:
        if ref["ref_id"].startswith("runtime/evaluations/"):
            sizes["evaluation_files"] += 1
            sizes["evaluation_file_bytes"] += ref["size_bytes"]
        elif ref["ref_id"].startswith("runtime/resolutions/"):
            sizes["resolution_file_bytes"] += ref["size_bytes"]
        elif ref["ref_id"].startswith("runtime/applied-identities-"):
            sizes["applied_identities_bytes"] += ref["size_bytes"]
    sizes["resolutions"] = document["change"]["resolutions"]["count"]
    return sizes


def _write_phase(folder: Path) -> tuple[float, float, list[str]]:
    """Write the evaluation files again, one evaluation at a time, and compare them with the record's."""
    events, facts = generated_events(folder)
    timed = _Timed(events)
    document = json.loads((folder / RECORD_FILE).read_text())
    listed = [each["digest"] for each in document["change"]["evaluations"]["files"]]
    out = folder / "written"
    out.mkdir(exist_ok=True)
    started = time.perf_counter()
    writer = EvaluationFileWriter(timed, facts)
    written = []
    for number, data in enumerate(writer.files(), 1):
        (out / f"{number:03d}.json").write_bytes(data)
        written.append("sha256:" + hashlib.sha256(data).hexdigest())
    seconds = time.perf_counter() - started
    return seconds, timed.seconds, [] if written == listed else ["the files written are not the record's"]


def _cli_write_phase(folder: Path) -> tuple[float, float, list[str]]:
    """The way the Iltero CLI writes: a list of every evaluation as a dictionary is held in memory, and three passes
    read each dictionary back as an event: the writer's own, one that measures the files, and one that writes them."""
    events, facts = generated_events(folder)
    made = time.perf_counter()
    held = [event.model_dump(mode="json") for event in events()]
    made_seconds = time.perf_counter() - made
    started = time.perf_counter()
    writer = EvaluationFileWriter(lambda: (AssuranceEvent.model_validate(each) for each in held), facts)
    sizes = [len(data) for data in writer.files()]
    out = folder / "written"
    out.mkdir(exist_ok=True)
    for number, data in enumerate(writer.files(), 1):
        (out / f"{number:03d}.json").write_bytes(data)
    seconds = time.perf_counter() - started
    return seconds, made_seconds, [] if sum(sizes) else ["no file was written"]


def _check_phase(folder: Path, arguments: argparse.Namespace) -> tuple[float, float, list[str]]:
    read = read_generated(folder, applied_documents_held=arguments.applied_held == "yes")
    if arguments.worst_case == "every_evaluation_its_own_shape":
        # No shape is remembered, so every evaluation is put together and checked in full: more than any record can
        # cost, since a report of at most MAX_FINDINGS findings gives at most a few thousand different shapes.
        vars(runtime_evaluation_reading)["EventsOfEvaluations"] = functools.partial(
            EventsOfEvaluations, most_shapes_remembered=0
        )
    observer = ReplayTally() if arguments.observer == "replay" else None
    started = time.perf_counter()
    found = runtime_file_problems(read.car, read.change, read.files, observer)
    seconds = time.perf_counter() - started
    problems = [f"{where}: {what}" for where, what in [*found.resolution_problems, *found.scanner_problems]]
    return seconds, 0.0, problems


def _run_child(arguments: argparse.Namespace) -> int:
    folder = Path(arguments.folder)
    phase = arguments.child
    if phase == "prepare":
        started = time.perf_counter()
        shape = _shape_of(arguments)
        generate(shape, folder)
        print(json.dumps({"phase": "prepare", "seconds": round(time.perf_counter() - started, 3)}))
        return 0
    baseline = peak_memory_bytes()
    if arguments.trace:
        tracemalloc.start()
    runners: dict[str, Callable[[], tuple[float, float, list[str]]]] = {
        "write": lambda: _write_phase(folder),
        "cli_write": lambda: _cli_write_phase(folder),
        "check": lambda: _check_phase(folder, arguments),
    }
    seconds, made, problems = runners[phase]()
    line = {
        "phase": phase,
        "seconds": round(seconds, 3),
        "events_made_seconds": round(made, 3),
        "peak_memory_bytes": peak_memory_bytes(),
        "baseline_memory_bytes": baseline,
        "problems": len(problems),
        "first_problem": problems[0] if problems else None,
    }
    if arguments.trace:
        line["traced_peak_bytes"] = tracemalloc.get_traced_memory()[1]
    print(json.dumps(line))
    return 0


def _spawn(arguments: argparse.Namespace, phase: str, flags: list[str]) -> dict[str, Any]:
    done = subprocess.run(
        [sys.executable, __file__, *flags, "--child", phase], capture_output=True, text=True, check=False
    )
    if done.returncode != 0:
        sys.stderr.write(done.stderr)
        raise SystemExit(done.returncode)
    return dict(json.loads(done.stdout.strip().splitlines()[-1]))


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Measure writing and checking the record of a runtime check.")
    parser.add_argument("--evaluations", type=int, required=True)
    parser.add_argument("--checks", type=int)
    parser.add_argument("--resources", type=int)
    parser.add_argument("--run", choices=("tracked", "local"), default="tracked")
    parser.add_argument(
        "--identity-length", choices=(USUAL_IDENTITY_LENGTH, LONGEST_IDENTITY_LENGTH), default=USUAL_IDENTITY_LENGTH
    )
    parser.add_argument("--applied-documents", type=int, default=1)
    parser.add_argument("--applied-document-bytes", type=int, default=0)
    parser.add_argument(
        "--dense-documents",
        type=int,
        default=0,
        help="the documents of dense_applied_documents (default: as many as fit)",
    )
    parser.add_argument(
        "--dense-last-resources",
        type=int,
        default=0,
        help="how many resources the last of the dense_applied_documents lists (default: as each of the others)",
    )
    parser.add_argument(
        "--total-applied-bytes",
        type=int,
        default=0,
        help="the bytes of all the documents of long_address_documents_at_their_limit (default: the limit)",
    )
    parser.add_argument(
        "--address-length",
        type=int,
        default=0,
        help="how long the addresses of long_address_documents_at_their_limit are (default: the longest allowed)",
    )
    parser.add_argument(
        "--other-resources",
        type=int,
        default=0,
        help="the resources the documents of the other units list together (default: as many as the bytes hold)",
    )
    parser.add_argument(
        "--distinct-types",
        action="store_true",
        help="the documents of the other units of long_address_documents_at_their_limit list unresolved entries of "
        "resource types of their own",
    )
    parser.add_argument("--unresolved", type=int, default=0)
    parser.add_argument("--worst-case", choices=WORST_CASE_SHAPES, default="none")
    parser.add_argument("--phases", default="write,check")
    parser.add_argument("--observer", choices=OBSERVERS, default="none")
    parser.add_argument("--applied-held", choices=("yes", "no"), default="yes")
    parser.add_argument("--folder", required=True)
    parser.add_argument("--trace", action="store_true")
    parser.add_argument("--child", choices=("prepare", *PHASES), help=argparse.SUPPRESS)
    return parser


def main(argv: list[str]) -> int:
    arguments = _parser().parse_args(argv)
    if arguments.child is not None:
        return _run_child(arguments)
    folder = Path(arguments.folder)
    if folder.exists() and any(folder.iterdir()):
        sys.stderr.write("the folder is not empty\n")
        return 2
    folder.mkdir(parents=True, exist_ok=True)
    flags = list(argv)
    phases = [name for name in arguments.phases.split(",") if name]
    _spawn(arguments, "prepare", flags)
    # The shape comes back from the folder, so a shape that is costly to work out is worked out in the child only.
    shape = Shape(**json.loads((folder / SHAPE_FILE).read_text()))
    sizes = _folder_sizes(folder)
    refused = False
    for phase in phases:
        found = _spawn(arguments, phase, flags)
        parent = peak_memory_bytes()
        child = found["peak_memory_bytes"]
        total = None if parent is None or child is None else parent + child
        line = {
            **found,
            **sizes,
            "evaluations": shape.evaluations,
            "checks": shape.checks,
            "resources": shape.resources,
            "worst_case": arguments.worst_case,
            "run": arguments.run,
            "observer": arguments.observer,
            "applied_held": arguments.applied_held,
            "parent_peak_memory_bytes": parent,
            "sum_peak_memory_bytes": total,
            "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
        }
        print(json.dumps(line, sort_keys=True), flush=True)
        held = "unknown" if child is None else f"{child // _BYTES_PER_MEBIBYTE} MiB"
        sys.stderr.write(f"{phase}: {found['seconds']} s, child peak {held}, {found['problems']} problems\n")
        refused = refused or (phase in ("write", "check") and found["problems"] > 0)
    return 1 if refused and arguments.worst_case == "none" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
