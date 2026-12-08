"""The applied identities documents a runtime check's run was served, as the run statement signs them.

An applied identities document is a resource identities document a tracked change's post-deploy stage sent
(``ResourceIdentities``): the cloud identifier each resource of the configuration was bound to. A runtime check resolves
what it reads from the cloud against the documents it was served (``models.iac.identity_resolution``). The server signs,
for each unit, which document it served (by its digest, the digest of the document's canonical JSON), the run that bound
it, when it recorded it, and the addresses it withheld because another stack claims them. A record of the check copies
the entries it was resolved against, and a reader compares the copy with the statement.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import MAX_RESOURCES, Address, Digest, Timestamp, UnitName, Uuid
from iltero_schemas.models.common.units_file import MAX_UNITS


class AppliedIdentities(StrictModel):
    """The applied identities document of one unit that the server served a runtime check: its digest, the run that
    applied the change it was read after (``bound_by_run``), when the server recorded the document (``bound_at``), and
    the addresses of the unit's resources the server withheld, sorted, each once."""

    unit: UnitName
    digest: Digest
    bound_by_run: Uuid
    bound_at: Timestamp
    withheld_addresses: Annotated[list[Address], Field(max_length=MAX_RESOURCES)]

    @model_validator(mode="after")
    def _sorted_once(self) -> AppliedIdentities:
        if not sorted_unique(self.withheld_addresses):
            raise ValueError("the withheld addresses are sorted and named once")
        return self


# At most one document for each unit of the environment.
AppliedIdentitiesList = Annotated[list[AppliedIdentities], Field(max_length=MAX_UNITS)]


def check_applied_identities(entries: Sequence[AppliedIdentities]) -> None:
    """Raise ``ValueError`` unless ``entries`` name each unit once, sorted by unit."""
    if not sorted_unique([entry.unit for entry in entries]):
        raise ValueError("the applied identities documents are sorted by unit, one for each unit")
