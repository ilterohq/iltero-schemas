"""The values a run statement's settings give to what the server does with an exception or an approval whose approver
is tied to the run: the person who started it, or an author of the change."""

from __future__ import annotations

from typing import Literal

__all__ = ["ChangeAuthorApprovals", "ExceptionsApprovedByTheRunStarter"]

# What a run's settings say to do with a served exception whose approver is the run's starter, or whom the server could
# not tell from the run's starter: ``recorded``, the server serves it and the verification report flags one the record
# relies on; ``refused``, the server serves no exception whose ``approver_and_run_starter`` is ``same_user`` or
# ``could_not_tell``, so it also drops an approver the server could not link to the run's starter. The requester is not
# judged: the person who asks for an exception is often the one who runs the change.
ExceptionsApprovedByTheRunStarter = Literal["recorded", "refused"]
# What a run's settings say to do with an approval by an author of the change: ``not_counted``, the server leaves it out
# of the approvals it serves; ``counted_by_policy``, the environment's policy permits it and the server serves it as
# ``author_permitted_by_policy``.
ChangeAuthorApprovals = Literal["not_counted", "counted_by_policy"]
