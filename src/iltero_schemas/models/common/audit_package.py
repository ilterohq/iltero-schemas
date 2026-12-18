"""The audit package statement: the list of files a server signs for an audit of one period.

An audit package is an archive of files the server gathered: the statement of each run that ended in the period,
the records they list, and any other file the server added. This statement is the one file that lists them all. It is
an in-toto Statement (version 1): its subjects are the files, each named by its path inside the archive with its
sha256 digest and its size in bytes (``PackageFile``), and its predicate (``AuditPackagePredicate``) names the package,
the server, the organization, the period and when the server issued it. The statement is kept as
``STATEMENT_FILE_NAME``, the archive's first file, and is the one file it does not list.

The predicate type ``https://iltero.com/statements/audit-package/v1`` names the document; it is never fetched. The
contract defines only the files under ``runs/`` (``iltero_schemas.audit_package.layout``). A file anywhere else is one
the server added, in a format this contract does not define; it is listed, so it is signed, and a reader checks only its
digest and size.

The statement is read strictly: every field is required, nothing else is accepted, and the list of files is bounded
(``MAX_AUDIT_PACKAGE_FILES``, ``MAX_AUDIT_PACKAGE_UNPACKED_BYTES``). Its envelope, signature and verification are in
``iltero_schemas.audit_package``.
"""

from __future__ import annotations

import re
from typing import Annotated, Final, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.archive_names import (
    MONTH_LABEL_PATTERN,
    RUN_LISTS_FOLDER,
    RUNS_FOLDER,
    USTAR_NAME_BYTES,
    USTAR_PREFIX_BYTES,
    fits_ustar_name,
    is_inside_another,
)
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.device_names import is_windows_device_name
from iltero_schemas.models.common.fields import (
    PATH_COMPONENT_PATTERN,
    Timestamp,
    Uuid,
    nanoseconds_between,
)
from iltero_schemas.models.common.in_toto import StatementType, SubjectDigest
from iltero_schemas.models.common.replacement import Replacement, ServerName

__all__ = [
    "AUDIT_PACKAGE_PREDICATE_TYPE",
    "AuditPackagePredicate",
    "AuditPackagePredicateType",
    "AuditPackageReissueReason",
    "AuditPackageReplacement",
    "AuditPackageStatement",
    "FileSize",
    "ListedPath",
    "MAX_AUDIT_PACKAGE_FILES",
    "MAX_AUDIT_PACKAGE_PATH_BYTES",
    "MAX_AUDIT_PACKAGE_UNPACKED_BYTES",
    "MIN_RUN_PATH_PARTS",
    "PackageFile",
    "RUN_LIST_PATH_PARTS",
    "STATEMENT_FILE_NAME",
]

AuditPackagePredicateType = Literal["https://iltero.com/statements/audit-package/v1"]
AUDIT_PACKAGE_PREDICATE_TYPE: Final[AuditPackagePredicateType] = "https://iltero.com/statements/audit-package/v1"
# Why a server re-issued an audit package: the key that signed the statement it replaces was revoked, or the server
# built the package for the same period again.
AuditPackageReissueReason = Literal["signing_key_revoked", "rebuilt"]
AuditPackageReplacement = Replacement[AuditPackageReissueReason]

# The name an audit package's statement is kept under: the archive's first file, and the one file it does not list.
STATEMENT_FILE_NAME: Final = "audit-package-statement.json"
# The most files a package lists, the most bytes they come to once unpacked, and the longest path of a listed file in
# bytes: a full prefix, the "/" and a full name. A server refuses a package past the first two before it signs.
MAX_AUDIT_PACKAGE_FILES: Final = 60_000
MAX_AUDIT_PACKAGE_UNPACKED_BYTES: Final = 2 * 1024**3
MAX_AUDIT_PACKAGE_PATH_BYTES: Final = USTAR_PREFIX_BYTES + 1 + USTAR_NAME_BYTES

# The parts of a path inside a run's folder: ``runs``, the run's id and the file or folder under it.
MIN_RUN_PATH_PARTS: Final = 3
_COMPONENT = re.compile(PATH_COMPONENT_PATTERN)
# The parts of the path of a run list: ``run-lists`` and a file named by its month, ``YYYY-MM.json``.
RUN_LIST_PATH_PARTS: Final = 2
_RUN_LIST_FILE = re.compile(rf"{MONTH_LABEL_PATTERN}\.json")


def _listed_path(path: str) -> str:
    """A listed path: relative, of plain names (the ASCII names of a record's own paths) none of them ``.`` or ``..``,
    one that fits a ustar name, and none a name Windows reserves for a device, ending in a dot, or the runs folder in
    another letter case."""
    parts = path.split("/")
    if any(part in (".", "..") or not _COMPONENT.fullmatch(part) for part in parts):
        raise ValueError("a listed path is a relative path of plain names, with no '..' and no leading '/'")
    if not fits_ustar_name(path):
        raise ValueError(
            f"a listed path is at most {USTAR_NAME_BYTES} bytes, or split at a '/' into at most {USTAR_PREFIX_BYTES} "
            f"bytes before it and at most {USTAR_NAME_BYTES} after it"
        )
    if any(is_windows_device_name(part) or part.endswith(".") for part in parts):
        raise ValueError("a listed path holds a name Windows reserves for a device, or a part that ends in a dot")
    if parts[0] != RUNS_FOLDER and parts[0].casefold() == RUNS_FOLDER:
        raise ValueError("a listed path names the runs folder in another letter case")
    if parts[0] == RUNS_FOLDER and len(parts) < MIN_RUN_PATH_PARTS:
        raise ValueError(
            "a listed path inside the runs folder lies in a run's folder: after runs it names the run's id and a file"
        )
    if parts[0] != RUN_LISTS_FOLDER and parts[0].casefold() == RUN_LISTS_FOLDER:
        raise ValueError("a listed path names the run lists folder in another letter case")
    if parts[0] == RUN_LISTS_FOLDER and not (len(parts) == RUN_LIST_PATH_PARTS and _RUN_LIST_FILE.fullmatch(parts[1])):
        raise ValueError("a listed path inside the run lists folder names a month: run-lists/YYYY-MM.json")
    return path


ListedPath = Annotated[str, Field(min_length=1), AfterValidator(_listed_path)]


class FileSize(StrictModel):
    """The annotations of a listed file: its size in bytes."""

    size: Annotated[int, Field(ge=0, le=MAX_AUDIT_PACKAGE_UNPACKED_BYTES)]
    """The file's size in bytes, at most 2 GiB."""


class PackageFile(StrictModel):
    """One file of the package, as an in-toto subject: its path inside the archive, the sha256 digest of its bytes, and
    its size in bytes."""

    name: ListedPath
    """The file's path inside the archive: a relative path of plain names separated by /, such as runs/<run
    id>/run-statement.json."""
    digest: SubjectDigest
    """The sha256 digest of the file's bytes."""
    annotations: FileSize
    """The extra facts listed about the file: its size in bytes."""

    @property
    def size(self) -> int:
        """The file's size in bytes."""
        return self.annotations.size

    @property
    def prefixed_digest(self) -> str:
        """The file's digest in the form every digest takes, ``sha256:<hex>``."""
        return f"sha256:{self.digest.sha256}"


class AuditPackagePredicate(StrictModel):
    """What the server states about the package: its id, the server that built it (by its host name, as its keys name
    it), the organization it was built for, the period it covers, when the server issued it by its own clock, and the
    statement it replaces (null for one that replaces none)."""

    package_id: Uuid
    """The id of the audit package."""
    server: ServerName
    """The host name of the server that built and signed the package, as its keys name it."""
    organization_id: Uuid
    """The id of the organization the package was built for."""
    period_start: Timestamp
    """The start of the period the package covers."""
    period_end: Timestamp
    """The end of the period the package covers, later than the period's start."""
    issued_at: Timestamp
    """When the server issued the package, by its own clock, no earlier than the period's end."""
    replaces: AuditPackageReplacement | None
    """The statement the package replaces, by its digest and signing key id, and why: ``signing_key_revoked`` or
    ``rebuilt``; null for a package that replaces none."""

    @model_validator(mode="after")
    def _period_runs_forward(self) -> AuditPackagePredicate:
        if nanoseconds_between(self.period_start, self.period_end) <= 0:
            raise ValueError("an audit package's period ends after it starts")
        if nanoseconds_between(self.period_end, self.issued_at) < 0:
            raise ValueError("an audit package is issued after its period ends")
        return self


class AuditPackageStatement(StrictModel):
    """The in-toto Statement a server signs for an audit package.

    Its subjects are every file of the archive but the statement, each once, sorted by path.
    """

    type: StatementType = Field(alias="_type")
    """Always ``https://in-toto.io/Statement/v1``, the in-toto statement type of version 1."""
    subject: list[PackageFile]
    """The files of the archive other than the statement, each once, sorted by path; at most 60,000, coming to at most 2
    GiB."""
    predicate_type: AuditPackagePredicateType = Field(alias="predicateType")
    """Always ``https://iltero.com/statements/audit-package/v1``, which names the audit package statement; it is never
    fetched."""
    predicate: AuditPackagePredicate
    """What the server states about the package: its id, the server, the organization, the period, the issue time and
    the statement it replaces."""

    @model_validator(mode="after")
    def _consistent(self) -> AuditPackageStatement:
        if len(self.subject) > MAX_AUDIT_PACKAGE_FILES:
            raise ValueError(f"an audit package lists at most {MAX_AUDIT_PACKAGE_FILES} files")
        names = [file.name for file in self.subject]
        if not sorted_unique(names):
            raise ValueError("an audit package lists each file once, sorted by path")
        if sum(file.size for file in self.subject) > MAX_AUDIT_PACKAGE_UNPACKED_BYTES:
            raise ValueError(f"an audit package's files come to at most {MAX_AUDIT_PACKAGE_UNPACKED_BYTES} bytes")
        folded = [name.casefold() for name in names]
        if len(set(folded)) != len(folded):
            raise ValueError("two listed paths differ only by letter case")
        paths = frozenset(folded)
        if any(is_inside_another(name, paths) for name in folded):
            raise ValueError("a listed path is the folder of another listed path")
        if STATEMENT_FILE_NAME in {name.split("/", 1)[0] for name in folded}:
            raise ValueError("an audit package does not list its own statement")
        return self
