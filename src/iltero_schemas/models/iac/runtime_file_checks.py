"""Every check of a runtime check's record that reads the files it lists, made in one pass over those files.

A runtime check's record lists applied identities documents, an unresolved resources document, resolution files and
evaluation files. Two checks read them: that the resources the record names are what resolving its reading again gives
(``runtime_resolution_reading.runtime_resolution_problems``), and that its evaluations follow from the report it kept
(``runtime_scanner_problems.runtime_scanner_problems``). ``runtime_file_problems`` makes both and asks for each file
exactly once, in this order: each applied identities document, the unresolved resources document, each resolution
file, each evaluation file. It also gives each evaluation to an observer the reader supplies, such as one that counts
them, in the same pass, and returns the resolutions it read, so a reader that needs them reads nothing again.

Each file's digest is checked before the file is used (``numbered_files.read_numbered_file``), and the pairs and their
order are exactly those the two functions give apart.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

from iltero_schemas.models.iac.runtime_resolution_reading import (
    ResolutionsRead,
    read_resolution_files,
    resolution_problems_of,
)
from iltero_schemas.models.iac.runtime_resolutions import read_kept_documents
from iltero_schemas.models.iac.runtime_scanner_problems import scanner_problems_of

if TYPE_CHECKING:
    from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.runtime_evaluation_reading import EvaluationObserver

__all__ = ["RuntimeFileProblems", "runtime_file_problems"]


@dataclass(frozen=True)
class RuntimeFileProblems:
    """What checking a runtime check's files gave: where the record's resources are not what resolving its reading
    again gives (``resolution_problems``), where its evaluations do not follow from the report it kept
    (``scanner_problems``), both as (where, what) pairs, the resolutions its resolution files gave
    (``resolutions_read``), and how far its evaluation files could be read (``evaluations_read``: ``complete``,
    ``some_not_given`` or ``refused``)."""

    resolution_problems: list[tuple[str, str]]
    scanner_problems: list[tuple[str, str]]
    resolutions_read: ResolutionsRead
    evaluations_read: Literal["complete", "some_not_given", "refused"]


def runtime_file_problems(
    car: CAR, change: IacRuntimeCheck, files: KeptFiles, observer: EvaluationObserver | None = None
) -> RuntimeFileProblems:
    """Every problem of a runtime check's record that its files show, in one pass over them (see the module
    docstring). Each evaluation of each evaluation file that is read is given to ``observer`` once, in the order of
    the files, whatever the files and the record say. What the observer keeps holds for the record only when
    ``evaluations_read`` is ``complete`` and both ``resolution_problems`` and ``scanner_problems`` are empty. Call
    only on a record whose structure holds."""
    kept = read_kept_documents(car, change, files)
    resolved = read_resolution_files(car, change, files, kept.applied)
    resolution_problems = resolution_problems_of(car, change, files, kept, resolved)
    scanner = scanner_problems_of(car, change, files, kept, resolved, observer)
    return RuntimeFileProblems(resolution_problems, scanner.problems, resolved, scanner.files_read)
