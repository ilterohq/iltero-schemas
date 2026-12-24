"""The files a record cites, checked against the files an audit package holds and the files given beside it.

A record names each file it cites in its evidence register (``CAR.evidence_refs``): the path counted from the
folder of the run the record is in, the file's sha256 digest and its size in bytes. The package keeps such a file at
``runs/<run id>/<path>``, or does not hold it: a package holds a cited file only when the server added it.
A reader may be given the files beside the package, keyed as a store keeps them (``layout.cited_file_store_key``,
``<run id>/<hex digest>/<path>``). ``cited_files`` gives the files the package holds or the reader was given that are
not the files the record names, the files neither holds, and where each file it could check came from.
A record is read with its integrity checks on (``CAR.model_validate`` without ``SKIP_INTEGRITY_CHECKS``), which keeps
every path it cites inside its own unit's folder. A record that fails them is read again with them skipped and its cited
files are never opened: ``cited_files`` is called only on a record that holds its integrity checks.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Final, Literal

from iltero_schemas.audit_package.archive import MAX_AUDIT_PACKAGE_ARCHIVE_BYTES
from iltero_schemas.audit_package.layout import RECORD_FILE_NAME, cited_file_store_key
from iltero_schemas.audit_package.read_package import ReadAuditPackage
from iltero_schemas.audit_package.reasons import CITED_FILE_DIFFERS, GIVEN_FILE_DIFFERS
from iltero_schemas.audit_package.runs import PackagedRun
from iltero_schemas.canonical import digest as digest_of_bytes
from iltero_schemas.models.common.audit_package import MAX_AUDIT_PACKAGE_FILES
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement.verify import VerifiedRunStatement

__all__ = [
    "CitedFileNotHeld",
    "CitedFileProblem",
    "CitedFileSource",
    "CitedFiles",
    "MAX_GIVEN_FILES",
    "MAX_GIVEN_FILES_BYTES",
    "NO_GIVEN_FILES",
    "cited_files",
    "given_files_not_cited",
    "run_store_files",
]

# The most files given beside one package: as many as the package itself could hold.
MAX_GIVEN_FILES: Final = MAX_AUDIT_PACKAGE_FILES
# The most bytes of all the files given beside one package: what the package itself could hold. A reader reads each file
# it is given to at most its size in the record's evidence register plus one byte. When two register entries share a
# digest and name different sizes, the larger size applies. Each key is asked for once in one ``cited_files`` call, so
# the units of one run that cite the same digest ask for it again in each call.
MAX_GIVEN_FILES_BYTES: Final = MAX_AUDIT_PACKAGE_ARCHIVE_BYTES
# What a reader gives when it is given no files beside the package.
NO_GIVEN_FILES: Mapping[str, bytes] = MappingProxyType({})

CitedFileSource = Literal["package", "given"]


@dataclass(frozen=True)
class CitedFileProblem:
    """A file the package holds that is not the file a record names: a code of ``reasons.CITED_FILE_PROBLEMS``, a
    sentence, and the path as the record names it."""

    reason: str
    problem: str
    path: str


@dataclass(frozen=True)
class CitedFileNotHeld:
    """A file a record cites that is neither in the package nor given beside it, as the record names it: its path, its
    sha256 digest and its size in bytes."""

    path: str
    digest: str
    size: int


@dataclass(frozen=True)
class CitedFiles:
    """What checking a record's cited files found: the files that are not the files the record names, the files neither
    in the package nor given, and the source of each file that matches, by the path the record names it by."""

    problems: tuple[CitedFileProblem, ...]
    not_held: tuple[CitedFileNotHeld, ...]
    sources: Mapping[str, CitedFileSource]

    @property
    def complete(self) -> bool:
        """Whether every cited file is held and is the file the record names: no problem and nothing missing."""
        return not self.problems and not self.not_held

    @property
    def listing(self) -> str:
        """The files neither in the package nor given, each as its path, digest and size, separated by commas: the value
        of the ``files`` placeholder of the display words ``audit_package.record_without_its_cited_files``."""
        return ", ".join(f"{file.path} {file.digest} {file.size}" for file in self.not_held)


def _read_given(given: Mapping[str, bytes], key: str) -> tuple[str, int] | None:
    """The digest and size of the file given at ``key``, or None when none is given (a ``KeyError``); other errors pass
    through. Nothing of its bytes is kept."""
    try:
        data = given[key]
    except KeyError:
        return None
    return digest_of_bytes(data), len(data)


def cited_files(car: CAR, packaged: PackagedRun, package: ReadAuditPackage, given: Mapping[str, bytes]) -> CitedFiles:
    """The files ``car`` cites, checked against the files ``package`` lists and the files ``given``. Each is looked for
    at its path counted from ``packaged.folder``. One the package holds with another digest or size than the record
    names is a problem (``cited_file_differs``), and the given copy is never read. One the package lacks is looked for
    in ``given`` at ``cited_file_store_key(run id, digest, path)``: given with another digest or size is a problem
    (``given_file_differs``), as for the package's own, and a record with a problem fails its integrity check;
    given as the record names it, it is held, with the source ``given``. A file given under the right digest at another
    path is not that file: it is not given. One neither holds is returned in
    ``not_held`` as the record names it, not as a problem: nothing says it exists. ``given`` may open a file only when
    asked: a ``KeyError`` means the file is not given, and other errors pass through; a reader gives at most the
    register's size plus one byte. Each key is asked for once, in the order of the record's evidence register."""
    listed = {file.name: file for file in package.statement.subject}
    problems: list[CitedFileProblem] = []
    not_held: list[CitedFileNotHeld] = []
    sources: dict[str, CitedFileSource] = {}
    read: dict[str, tuple[str, int] | None] = {}
    for ref in {ref.path: ref for ref in car.evidence_refs}.values():
        held = listed.get(f"{packaged.folder}/{ref.path}")
        if held is not None:
            if held.prefixed_digest == ref.digest and held.size == ref.size_bytes:
                sources[ref.path] = "package"
            else:
                problems.append(
                    CitedFileProblem(
                        CITED_FILE_DIFFERS,
                        (
                            f"The file {ref.path} in the package is not the file the record names, "
                            f"which has the digest {ref.digest} and is {ref.size_bytes} bytes."
                        ),
                        ref.path,
                    )
                )
            continue
        key = cited_file_store_key(packaged.run_id, ref.digest, ref.path)
        if key not in read:
            read[key] = _read_given(given, key)
        found = read[key]
        if found is None:
            not_held.append(CitedFileNotHeld(ref.path, ref.digest, ref.size_bytes))
        elif found == (ref.digest, ref.size_bytes):
            sources[ref.path] = "given"
        else:
            problems.append(
                CitedFileProblem(
                    GIVEN_FILE_DIFFERS,
                    (
                        f"The file {ref.path} given beside the package is not the file the record names, "
                        f"which has the digest {ref.digest} and is {ref.size_bytes} bytes."
                    ),
                    ref.path,
                )
            )
    return CitedFiles(tuple(problems), tuple(not_held), MappingProxyType(sources))


def given_files_not_cited(cited: Mapping[str, Collection[tuple[str, str]]], given: Collection[str]) -> tuple[str, ...]:
    """The keys of ``given`` that no record of the package cites, sorted. ``cited`` gives, by run id, the digest and
    path of each file the run's records cite. When the files given come from a store export, which also holds the run's
    stage records, ``run_store_files`` gives the digests and paths of a run. For a run whose statement is missing or
    refused, pass only the files the run's records cite. A file given and not cited is no problem: it is only not
    used, and a file at the right digest but another path is one of them."""
    wanted = {cited_file_store_key(run_id, digest, path) for run_id, files in cited.items() for digest, path in files}
    return tuple(sorted(key for key in given if key not in wanted))


def run_store_files(cars: Iterable[CAR], statement: VerifiedRunStatement[Any]) -> frozenset[tuple[str, str]]:
    """The files the store of one run is expected to hold, each as its digest and path: every file the records ``cars``
    cite at its path, and every record digest the verified run statement ``statement`` names at ``car.json``: the
    records accepted at any stage of any unit (the one that counts and the earlier ones), the conflicting uploads, the
    refused records, the records not checked, and the refused uploads and the upload that exceeded the upload budget.
    The last two are what the Iltero CLI tried to send as a record, and the store keeps them as ``car.json`` too.

    A document never accepted is not a record. When the server refused it and received bytes, it is keyed by the
    digest received at the path of the register entry of the record in ``cars`` for the same unit that names it
    (``evidence_ref``); when no such record is among ``cars``, or the document is a required one that no entry names, it
    is left out, because its path is not known. It is the run's value of the ``cited`` argument of
    ``given_files_not_cited``. It does not give the evidence files that the earlier copies of a record cite: they are
    not known. For a run whose statement is missing or refused, pass only the cited files."""
    records = list(cars)
    predicate = statement.statement.predicate
    gaps = predicate.gaps
    named: set[str] = set()
    for unit in predicate.units:
        for stage in unit.stages:
            named.update(accepted.digest for accepted in stage.accepted_records)
            named.update(stage.conflicting_uploads)
    named.update(entry.digest for entry in gaps.refused_records)
    named.update(entry.digest for entry in gaps.refused_uploads)
    named.update(entry.digest for entry in gaps.records_not_checked)
    if gaps.upload_budget_exceeded is not None:
        named.add(gaps.upload_budget_exceeded.received_digest)
    files = {(digest, RECORD_FILE_NAME) for digest in named}
    files.update((ref.digest, ref.path) for car in records for ref in car.evidence_refs)
    for entry in gaps.documents_never_accepted:
        if entry.received_digest is None or entry.evidence_ref is None:
            continue
        files.update(
            (entry.received_digest, ref.path)
            for car in records
            if car.unit == entry.unit
            for ref in car.evidence_refs
            if ref.ref_id == entry.evidence_ref
        )
    return frozenset(files)
