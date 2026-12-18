"""What a re-issued signed statement says it replaces: the one shape a run statement and an audit package share.

``Replacement`` names the digest of the statement it replaces (the sha256 digest of its payload), the id of the key that
signed it, and why the server re-issued it. Each kind of statement has its own reasons, so the shape is parameterised
by the reason: ``Replacement[RunStatementReissueReason]`` and ``Replacement[AuditPackageReissueReason]``.
"""

from __future__ import annotations

from typing import Annotated, Generic, TypeVar

from pydantic import Field

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Digest
from iltero_schemas.trust.keys import KEY_ID_PATTERN, MAX_SERVER_NAME_LENGTH, SERVER_NAME_PATTERN

__all__ = ["KeyId", "Reason", "Replacement", "ServerName"]

# A server, by its host name, as the keys that sign for it name it (``trust.keys.SERVER_NAME_PATTERN``).
ServerName = Annotated[str, Field(pattern=SERVER_NAME_PATTERN, max_length=MAX_SERVER_NAME_LENGTH)]
# A signing key, by its id (``trust.keys.KEY_ID_PATTERN``).
KeyId = Annotated[str, Field(pattern=KEY_ID_PATTERN)]

Reason = TypeVar("Reason", bound=str)


class Replacement(StrictModel, Generic[Reason]):
    """The statement a re-issued one replaces: its digest, the id of the key that signed it, and why the server
    re-issued it, as one of the reasons of the kind of statement."""

    digest: Digest
    """The digest of the replaced statement: the sha256 digest of its payload."""
    key_id: KeyId
    """The id of the key that signed the replaced statement."""
    reason: Reason
    """Why the server re-issued the statement, as one of the reasons defined for its kind of statement."""
