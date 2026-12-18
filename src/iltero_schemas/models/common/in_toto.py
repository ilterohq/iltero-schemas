"""The parts of an in-toto Statement (version 1) that every statement the contract signs shares.

An in-toto Statement names its type (``STATEMENT_TYPE``), lists its subjects, each a file named with its digest
(``SubjectDigest``), and carries a predicate whose type says what is stated about them. Each kind of statement defines
its own subjects and predicate.
"""

from __future__ import annotations

from typing import Annotated, Final, Literal

from pydantic import Field

from iltero_schemas.models.common.base import StrictModel

__all__ = ["STATEMENT_TYPE", "Sha256Hex", "StatementType", "SubjectDigest"]

StatementType = Literal["https://in-toto.io/Statement/v1"]
STATEMENT_TYPE: Final[StatementType] = "https://in-toto.io/Statement/v1"
# A sha256 digest as in-toto writes it: 64 lowercase hex digits, with no algorithm prefix.
Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]


class SubjectDigest(StrictModel):
    """A subject's digest, as in-toto names it: by algorithm, here sha256 only, in lowercase hex."""

    sha256: Sha256Hex
    """The SHA-256 digest of the subject, written as 64 lowercase hexadecimal digits with no algorithm prefix."""
