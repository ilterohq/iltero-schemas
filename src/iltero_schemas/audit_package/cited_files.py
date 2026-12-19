"""The files a record cites, checked against the files an audit package holds and the files given beside it.

A record names each file it cites in its evidence register (``CAR.evidence_refs``): the path counted from the
folder of the run the record is in, the file's sha256 digest and its size in bytes. The package keeps such a file at
``runs/<run id>/<path>``, or does not hold it: a package holds a cited file only when the server added it.
A reader may be given the files beside the package, keyed as a store keeps them (``layout.cited_file_store_key``,
``<run id>/<hex digest>``). ``cited_files`` gives the files the package holds or the reader was given that are not the
files the record names, the files neither holds, and where each file it could check came from.
A record is read with its integrity checks on (``CAR.model_validate`` without ``SKIP_INTEGRITY_CHECKS``), which keeps
every path it cites inside its own unit's folder.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from iltero_schemas.audit_package.archive import MAX_AUDIT_PACKAGE_ARCHIVE_BYTES
from iltero_schemas.audit_package.layout import cited_file_store_key
from iltero_schemas.audit_package.reasons import CITED_FILE_DIFFERS, GIVEN_FILE_DIFFERS
from iltero_schemas.audit_package.runs import PackagedRun
from iltero_schemas.audit_package.verify import VerifiedAuditPackageStatement
from iltero_schemas.canonical import digest as digest_of_bytes
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement.verify import Key

__all__ = [
    "CitedFileNotHeld",
    "CitedFileProblem",
    "CitedFileSource",
    "CitedFiles",
    "MAX_GIVEN_FILES_BYTES",
    "NO_GIVEN_FILES",
    "cited_files",
    "given_files_not_cited",
]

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


def cited_files(
    car: CAR, packaged: PackagedRun, verified: VerifiedAuditPackageStatement[Key], given: Mapping[str, bytes]
) -> CitedFiles:
    """The files ``car`` cites, checked against the files ``verified`` lists and the files ``given``. Each is looked for
    at its path counted from ``packaged.folder``. One the package holds with another digest or size than the record
    names is a problem (``cited_file_differs``), and the given copy is never read. One the package lacks is looked for
    in ``given`` at ``cited_file_store_key(run id, digest)``: given with another digest or size is a problem
    (``given_file_differs``), as for the package's own, and a record with a problem fails its integrity check;
    given as the record names it, it is held, with the source ``given``. One neither holds is returned in
    ``not_held`` as the record names it, not as a problem: nothing says it exists. ``given`` may open a file only when
    asked: a ``KeyError`` means the file is not given, and other errors pass through; a reader gives at most the
    register's size plus one byte. Each key is asked for once, in the order of the record's evidence register."""
    listed = {file.name: file for file in verified.statement.subject}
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
                        CITED_FILE_DIFFERS, "a file the record cites is not the file the record names", ref.path
                    )
                )
            continue
        key = cited_file_store_key(packaged.run_id, ref.digest)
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
                    GIVEN_FILE_DIFFERS, "a file given beside the package is not the file the record names", ref.path
                )
            )
    return CitedFiles(tuple(problems), tuple(not_held), MappingProxyType(sources))


def given_files_not_cited(cited: Mapping[str, Collection[str]], given: Collection[str]) -> tuple[str, ...]:
    """The keys of ``given`` that no record of the package cites, sorted. ``cited`` gives, by run id, the digests of the
    files the run's records cite. A file given and not cited is no problem: it is only not used."""
    wanted = {cited_file_store_key(run_id, digest) for run_id, digests in cited.items() for digest in digests}
    return tuple(sorted(key for key in given if key not in wanted))
