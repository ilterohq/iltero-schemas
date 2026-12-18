"""What the project's own exceptions files a record names give of its ``exceptions`` property.

It lives apart from the activity declarations so the module that builds it can import it without importing them.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, NamedTuple

if TYPE_CHECKING:
    from iltero_schemas.models.common.verification_states import VerificationState

__all__ = ["ProjectExceptionResults"]


class ProjectExceptionResults(NamedTuple):
    """What the project's own exceptions files a record names give of its ``exceptions`` property
    (``Activity.project_exception_results``): every way the files do not give what the record names, as (where, what)
    pairs, and the results that hold."""

    problems: list[tuple[str, str]]
    holding: Mapping[tuple[VerificationState, str], None]
