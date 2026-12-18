"""``IlteroUser``: an Iltero user as a record names them."""

from __future__ import annotations

from typing import Literal

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Uuid

__all__ = ["IlteroUser", "IlteroUserIdProvider"]

# The namespace of Iltero user ids: a random UUID, one per organization and user, not derived from their Iltero account
# or any other id of theirs. An approval made in Iltero names its approver's account in it too
# (``accounts.AccountProvider``).
IlteroUserIdProvider = Literal["iltero_user_id"]


class IlteroUser(StrictModel):
    """An Iltero user, by their Iltero user id in the organization: the same for one user everywhere that organization's
    records name them, and unrelated to the same person's Iltero user id in another organization. Iltero keeps which
    person an Iltero user id stands for; the record does not."""

    provider: IlteroUserIdProvider
    """Always ``iltero_user_id``: the id is an Iltero user id."""
    id: Uuid
    """The user's Iltero user id, a random UUID (universally unique identifier) that is the same for one user across
    one organization's records."""
