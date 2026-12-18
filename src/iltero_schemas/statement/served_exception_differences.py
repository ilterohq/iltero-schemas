"""How a stage's kept copy of the exceptions the server served differs from the settings of the run statement, for
``differences.compare_record``.

The run's settings say what to do with an exception approved by the person who started the run
(``RunSettings.exceptions_approved_by_the_run_starter``). Under ``refused`` the server serves no exception whose
approver is the run's starter (``same_user``) or whom it could not tell from the run's starter (``could_not_tell``),
so a kept copy that holds one differs from the settings, whether or not the record relies on it. A copy that does not
hold is already a failed kept-file check, and a stage that kept none is compared with nothing here.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from iltero_schemas.models.common.served_exception_problems import kept_served_exceptions
from iltero_schemas.models.common.served_exceptions import SameAsRunStarter
from iltero_schemas.statement.reasons import EXCEPTION_THE_SETTINGS_REFUSE_SERVED

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import StageRecord
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.run_statement import RunSettings

__all__ = ["APPROVERS_THE_SETTINGS_REFUSE", "served_exception_differences"]

# The approvers the server serves no exception of when the settings refuse an exception approved by the run's starter.
APPROVERS_THE_SETTINGS_REFUSE: Final[frozenset[SameAsRunStarter]] = frozenset({"same_user", "could_not_tell"})


def served_exception_differences(stage: StageRecord, settings: RunSettings, files: KeptFiles) -> list[tuple[str, str]]:
    """The difference, as a code of ``reasons`` and a sentence, when the settings refuse an exception approved by the
    run's starter and the copy ``stage`` kept of its served exceptions holds one, relied on or not."""
    if settings.exceptions_approved_by_the_run_starter != "refused":
        return []
    served = kept_served_exceptions(stage, files)
    if served is None or not any(
        exception.approver_and_run_starter in APPROVERS_THE_SETTINGS_REFUSE for exception in served.spec.exceptions
    ):
        return []
    sentence = (
        "the run's settings refuse an exception approved by the person who started the run, or by someone the server "
        f"could not tell apart from them, but the {stage.stage.value} stage's kept copy of its served exceptions holds "
        "one"
    )
    return [(EXCEPTION_THE_SETTINGS_REFUSE_SERVED, sentence)]
