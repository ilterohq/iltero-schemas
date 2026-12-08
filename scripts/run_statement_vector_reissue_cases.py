"""The run statement vector cases of re-issued statements, for ``run_statement_vector_cases.py`` and
``sign_run_statement_vectors.py``: re-issues that verify and each that is refused, read with the record vector
``iac/tracked_run_deployed.json``, and the cases of ``reissue_differences``.

The keys follow one another as a server rotates them: ``dev-run-statements`` signs the run's statement and is retired
when ``dev-run-statements-successor``'s status begins, then revoked (the trust set ``development_key_revoked``); the
successor re-issues the statement, and is in turn retired when ``dev-run-statements-second-successor``'s status begins,
then revoked (``development_key_and_its_successor_revoked``), and the second successor re-issues the re-issue. The
trust set ``development_key_revoked_and_its_successor_retired`` retires the successor without revoking it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from run_statement_vector_builders import (
    DEPLOYED,
    OTHER_DIGEST,
    Case,
    Edit,
    Signer,
    differs,
    final_is,
    payload_of,
    refused,
    sets,
)

from iltero_schemas.canonical import digest
from iltero_schemas.vectors.vector_run_statements import (
    ANOTHER_ORGANIZATION_ID,
    AUDIT_PACKAGE_KEY_ID,
    OPERATOR_RUN_STATEMENT_KEY_ID,
    RETENTION_DAYS,
    RUN_STATEMENT_KEY_ID,
    SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID,
    SUCCESSOR_RUN_STATEMENT_KEY_ID,
    days_after,
)

# When each successor key's status begins: the day ``dev-run-statements`` is retired, after the run of
# ``iac/tracked_run_deployed.json`` ended, and the day the successor is retired.
SUCCESSOR_VALID_FROM = "2026-11-26T00:00:00Z"
SECOND_SUCCESSOR_VALID_FROM = "2026-11-28T00:00:00Z"
# When each re-issue was made, after the key it replaces was revoked, by the server's clock.
REISSUED_AT = "2026-11-27T12:00:00Z"
REISSUED_AGAIN_AT = "2026-11-29T12:00:00Z"
# Times a refused re-issue names: before the run ended, after the run ended but before the successor's status began,
# and after the successor's status began but before the key it replaces was revoked.
BEFORE_THE_RUN_ENDED = "2026-11-25T06:00:00Z"
BEFORE_THE_SUCCESSOR_WAS_VALID = "2026-11-25T12:00:00Z"
BEFORE_THE_REVOCATION = "2026-11-26T12:00:00Z"
# A run end after ``dev-run-statements`` was retired, and a re-issue made after the successor was retired, in the trust
# set that retires it, and one made before the re-issue it replaces.
AFTER_THE_FIRST_KEY_WAS_RETIRED = "2026-11-26T12:00:00.000Z"
AFTER_THE_SUCCESSOR_WAS_RETIRED = "2026-11-28T12:00:00Z"
BEFORE_THE_FIRST_REISSUE = "2026-11-27T06:00:00Z"
DEPLOYED_RECORD = {"record": DEPLOYED}


def reissued(replaced_digest: str, key_id: str, at: str) -> dict[str, Any]:
    """The JSON Pointers a re-issue made at ``at`` sets, replacing the statement ``replaced_digest`` that ``key_id``
    signed."""
    replaces = {"digest": replaced_digest, "key_id": key_id, "reason": "signing_key_revoked"}
    return {"/replaces": replaces, "/reissued_at": at}


def _both(first: Edit, second: Edit) -> Edit:
    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        first(predicate, subjects)
        second(predicate, subjects)

    return edit


class ReissueCases:
    """The re-issued statements of the deployed record: the first re-issue, by the successor, of the statement
    ``signer`` signed, and the second, by the second successor, of the first."""

    def __init__(self, signer: Signer, successor: Signer, second_successor: Signer) -> None:
        self.successor, self.second_successor = successor, second_successor
        self.original = payload_of(DEPLOYED_RECORD)
        self.original_envelope = signer.envelope(self.original)
        self.first = payload_of(
            DEPLOYED_RECORD, sets(reissued(digest(self.original), RUN_STATEMENT_KEY_ID, REISSUED_AT))
        )
        self.first_envelope = successor.envelope(self.first, key_id=SUCCESSOR_RUN_STATEMENT_KEY_ID)
        again = reissued(digest(self.first), SUCCESSOR_RUN_STATEMENT_KEY_ID, REISSUED_AGAIN_AT)
        self.second_envelope = second_successor.envelope(
            payload_of(DEPLOYED_RECORD, sets(again)), key_id=SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID
        )

    def by_successor(self, edit: Edit, *, checked: bool = True) -> dict[str, Any]:
        """The deployed record's statement changed by ``edit``, signed by the successor."""
        payload = payload_of(DEPLOYED_RECORD, edit, checked=checked)
        return self.successor.envelope(payload, key_id=SUCCESSOR_RUN_STATEMENT_KEY_ID)

    def reissue(self, key_id: str = RUN_STATEMENT_KEY_ID, at: str = REISSUED_AT) -> dict[str, Any]:
        """A re-issue by the successor of the original statement, as signed by ``key_id``, made at ``at``."""
        return self.by_successor(sets(reissued(digest(self.original), key_id, at)))

    def verification_cases(self) -> tuple[list[Case], list[Case]]:
        """The cases of ``run_statements_invalid/iac`` and ``run_statements_valid/iac``."""
        revoked = "development_key_revoked"
        # The run ends after the key it replaces was retired; its records are kept as long after that end.
        late = {
            "/run/ended_at": AFTER_THE_FIRST_KEY_WAS_RETIRED,
            "/retention/ends_at": days_after(AFTER_THE_FIRST_KEY_WAS_RETIRED, RETENTION_DAYS),
        }
        without_its_time = {**reissued(digest(self.original), RUN_STATEMENT_KEY_ID, REISSUED_AT), "/reissued_at": None}
        invalid: list[Case] = [
            (
                "statement_not_reissued_signed_with_a_key_not_valid_at_the_run_end",
                DEPLOYED_RECORD,
                self.successor.envelope(self.original, key_id=SUCCESSOR_RUN_STATEMENT_KEY_ID),
                revoked,
                refused("key_not_valid_at_the_run_end"),
            ),
            (
                "statement_replacing_another_without_its_reissue_time",
                DEPLOYED_RECORD,
                self.by_successor(sets(without_its_time), checked=False),
                revoked,
                refused(
                    "payload_not_a_run_statement",
                    "a run statement names its re-issue time exactly when it replaces another",
                ),
            ),
            (
                "statement_reissued_before_its_run_ended",
                DEPLOYED_RECORD,
                self.reissue(at=BEFORE_THE_RUN_ENDED),
                revoked,
                refused("issued_before_the_run_ended"),
            ),
            (
                "statement_reissued_before_its_key_status_began",
                DEPLOYED_RECORD,
                self.reissue(at=BEFORE_THE_SUCCESSOR_WAS_VALID),
                revoked,
                refused("key_not_valid_at_the_reissue"),
            ),
            (
                "statement_reissued_by_the_key_it_replaces",
                DEPLOYED_RECORD,
                self.reissue(SUCCESSOR_RUN_STATEMENT_KEY_ID),
                revoked,
                refused("reissued_by_the_replaced_key"),
            ),
            (
                "statement_reissued_for_a_key_not_trusted",
                DEPLOYED_RECORD,
                self.reissue("dev-key-not-listed"),
                revoked,
                refused("replaced_key_not_trusted"),
            ),
            (
                "statement_reissued_for_a_key_of_another_purpose",
                DEPLOYED_RECORD,
                self.reissue(AUDIT_PACKAGE_KEY_ID),
                revoked,
                refused("replaced_key_of_another_purpose"),
            ),
            (
                "statement_reissued_for_a_key_of_another_server",
                DEPLOYED_RECORD,
                self.reissue(OPERATOR_RUN_STATEMENT_KEY_ID),
                revoked,
                refused("replaced_key_of_another_server"),
            ),
            (
                "statement_reissued_for_a_key_not_revoked",
                DEPLOYED_RECORD,
                self.first_envelope,
                "development",
                refused("replaced_key_not_revoked"),
            ),
            (
                "statement_reissued_before_the_key_it_replaces_was_revoked",
                DEPLOYED_RECORD,
                self.reissue(at=BEFORE_THE_REVOCATION),
                revoked,
                refused("reissued_before_the_revocation"),
            ),
            (
                "reissued_statement_signed_with_a_revoked_key",
                DEPLOYED_RECORD,
                self.first_envelope,
                "development_key_and_its_successor_revoked",
                refused("key_revoked"),
            ),
            (
                "statement_reissued_after_its_key_was_retired",
                DEPLOYED_RECORD,
                self.reissue(at=AFTER_THE_SUCCESSOR_WAS_RETIRED),
                "development_key_revoked_and_its_successor_retired",
                refused("key_not_valid_at_the_reissue"),
            ),
            (
                "statement_reissued_for_a_key_retired_before_its_run_ended",
                DEPLOYED_RECORD,
                self.by_successor(sets({**reissued(digest(self.original), RUN_STATEMENT_KEY_ID, REISSUED_AT), **late})),
                revoked,
                refused("replaced_key_retired_before_the_run_ended"),
            ),
        ]
        valid: list[Case] = [
            ("statement_reissued_after_its_key_was_revoked", DEPLOYED_RECORD, self.first_envelope, revoked, differs()),
            (
                "statement_reissued_again_after_the_key_that_reissued_it_was_revoked",
                DEPLOYED_RECORD,
                self.second_envelope,
                "development_key_and_its_successor_revoked",
                differs(),
            ),
        ]
        return invalid, valid

    def difference_cases(self) -> list[dict[str, Any]]:
        """The cases of ``run_statement_reissues``: a replaced statement and its re-issue, and the codes
        ``reissue_differences`` gives, in order."""
        first = reissued(digest(self.original), RUN_STATEMENT_KEY_ID, REISSUED_AT)
        listed: list[tuple[str, Mapping[str, Any], dict[str, Any], list[str]]] = [
            ("reissue_of_the_same_statement", self.original_envelope, self.first_envelope, []),
            ("reissue_of_a_reissue", self.first_envelope, self.second_envelope, []),
            (
                "reissue_naming_other_subjects",
                self.original_envelope,
                self.by_successor(_both(final_is(OTHER_DIGEST), sets(first))),
                ["subjects_differ", "predicate_differs"],
            ),
            (
                "reissue_stating_another_environment",
                self.original_envelope,
                self.by_successor(sets({**first, "/run/environment": "staging"})),
                ["predicate_differs"],
            ),
            (
                "reissue_stating_another_organization",
                self.original_envelope,
                self.by_successor(sets({**first, "/run/organization_id": ANOTHER_ORGANIZATION_ID})),
                ["predicate_differs"],
            ),
            (
                "reissue_naming_another_replaced_digest",
                self.original_envelope,
                self.by_successor(sets(reissued(OTHER_DIGEST, RUN_STATEMENT_KEY_ID, REISSUED_AT))),
                ["replaced_digest_differs"],
            ),
            (
                "reissue_naming_another_replaced_key",
                self.original_envelope,
                self.by_successor(sets(reissued(digest(self.original), OPERATOR_RUN_STATEMENT_KEY_ID, REISSUED_AT))),
                ["replaced_key_differs"],
            ),
            (
                "reissue_made_before_the_reissue_it_replaces",
                self.first_envelope,
                self.second_successor.envelope(
                    payload_of(
                        DEPLOYED_RECORD,
                        sets(reissued(digest(self.first), SUCCESSOR_RUN_STATEMENT_KEY_ID, BEFORE_THE_FIRST_REISSUE)),
                    ),
                    key_id=SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID,
                ),
                ["reissued_before_the_statement_it_replaces"],
            ),
        ]
        return [
            {"name": name, "replaced": dict(replaced), "reissued": reissue, "differences": found}
            for name, replaced, reissue, found in listed
        ]
