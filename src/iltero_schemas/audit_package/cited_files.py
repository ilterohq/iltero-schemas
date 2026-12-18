"""The files a record cites, checked against the files an audit package holds.

A record names each file it cites in its evidence register (``CAR.evidence_refs``): the path counted from the
folder of the run the record is in, the file's sha256 digest and its size in bytes. The package keeps such a file at
``runs/<run id>/<path>``, or does not hold it: a package holds a cited file only when the server added it.
``cited_files`` gives the files the package holds that are not the files the record names, and the files the package
does not hold.
A record is read with its integrity checks on (``CAR.model_validate`` without ``SKIP_INTEGRITY_CHECKS``), which keeps
every path it cites inside its own unit's folder.
"""

from __future__ import annotations

from dataclasses import dataclass

from iltero_schemas.audit_package.reasons import CITED_FILE_DIFFERS
from iltero_schemas.audit_package.runs import PackagedRun
from iltero_schemas.audit_package.verify import VerifiedAuditPackageStatement
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement.verify import Key

__all__ = ["CitedFileProblem", "CitedFiles", "NotPackagedFile", "cited_files"]


@dataclass(frozen=True)
class CitedFileProblem:
    """A file the package holds that is not the file a record names: a code of ``reasons.CITED_FILE_PROBLEMS``, a
    sentence, and the path as the record names it."""

    reason: str
    problem: str
    path: str


@dataclass(frozen=True)
class NotPackagedFile:
    """A file a record cites that the package does not hold, as the record names it: its path, its sha256 digest and its
    size in bytes."""

    path: str
    digest: str
    size: int


@dataclass(frozen=True)
class CitedFiles:
    """What checking a record's cited files found: the files the package holds that differ from the record's, and the
    files it does not hold."""

    problems: tuple[CitedFileProblem, ...]
    not_packaged: tuple[NotPackagedFile, ...]

    @property
    def listing(self) -> str:
        """The files the package does not hold, each as its path, digest and size, separated by commas: the value of
        the ``files`` placeholder of the display words ``audit_package.record_without_its_cited_files``."""
        return ", ".join(f"{file.path} {file.digest} {file.size}" for file in self.not_packaged)


def cited_files(car: CAR, packaged: PackagedRun, verified: VerifiedAuditPackageStatement[Key]) -> CitedFiles:
    """The files ``car`` cites, checked against the files ``verified`` lists. Each is looked for at its path counted
    from ``packaged.folder``. One the package holds with another digest or size than the record names is a problem: the
    record's integrity failed, and a reader gives it no trust level, as for a problem of the run. One the package does
    not hold is returned as the record names it, not as a problem: nothing says it exists, and a reader can check it
    only with the file itself. Each file is given once, in the order of the record's evidence register."""
    listed = {file.name: file for file in verified.statement.subject}
    problems: list[CitedFileProblem] = []
    not_packaged: list[NotPackagedFile] = []
    for ref in {ref.path: ref for ref in car.evidence_refs}.values():
        held = listed.get(f"{packaged.folder}/{ref.path}")
        if held is None:
            not_packaged.append(NotPackagedFile(ref.path, ref.digest, ref.size_bytes))
        elif held.prefixed_digest != ref.digest or held.size != ref.size_bytes:
            problems.append(
                CitedFileProblem(
                    CITED_FILE_DIFFERS, "a file the record cites is not the file the record names", ref.path
                )
            )
    return CitedFiles(tuple(problems), tuple(not_packaged))
