"""What a scanner's report of the deployed resources covers, whichever scanner wrote it."""

from __future__ import annotations

from typing import Protocol

from iltero_schemas.models.common.cloud_accounts import AccountsRead
from iltero_schemas.models.common.fields import Timestamp

__all__ = ["DeployedResourcesReading"]


class DeployedResourcesReading(Protocol):
    """What a stage reads from one scanner's report of the deployed resources."""

    @property
    def read_at(self) -> Timestamp | None:
        """The time the report names for its findings; None when it holds no finding."""

    @property
    def covers(self) -> AccountsRead:
        """The cloud accounts and regions the findings of mapped checks are about, not what the scanner
        was asked to read."""

    @property
    def resource_identifiers(self) -> list[str]:
        """The identifiers of the resources the findings of mapped checks are about; sorted, each once."""
