"""``Pseudonym``: an Iltero user as a record names them."""

from __future__ import annotations

from typing import Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Uuid


class Pseudonym(StrictModel):
    """An Iltero user, by the pseudonym Iltero issued them for the organization: the same for one user in every
    exception of that organization, and unrelated to the same person's pseudonym in another. Iltero keeps which user it
    stands for."""

    provider: Literal["iltero_pseudonym"]
    id: Uuid
