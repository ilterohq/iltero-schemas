"""The signed run list vectors, for ``sign_run_statement_vectors.py``: the sample chain and its re-issue under
``run_lists/``, the run lists that verify (``run_lists_valid/cases.json``), each that is refused for its signature, key
or payload (``run_lists_invalid/signed_cases.json``), and the cases of ``run_list_reissue_differences``
(``run_list_reissues/cases.json``).

``RunListVectors`` holds the keys that sign: the first key signs the chain, the successor re-issues the run list of
``REISSUED_MONTH`` once the first key is revoked, the operator's key signs a run list of another server, and the run
statement key signs what a run list key must not.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from es256 import verify_es256
from run_list_vector_builders import (
    Statements,
    chain_documents,
    edited,
    predicate_set,
    sign_run_list,
)
from run_statement_vector_builders import OTHER_DIGEST, UNLISTED_KEY_ID, Signer

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.run_list import RunListStatement
from iltero_schemas.run_list import (
    RunListError,
    envelope,
    read_envelope,
    read_run_list_statement,
    run_list_content_digest,
    run_list_reissue_differences,
    verify_run_list,
)
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.vector_run_lists import (
    BEFORE_THE_REVOCATION,
    CHAIN_MONTHS,
    OPERATOR_RUN_LIST_KEY_ID,
    REISSUED_AT,
    REISSUED_MONTH,
    RUN_LIST_KEY_ID,
    SUCCESSOR_RUN_LIST_KEY_ID,
)
from iltero_schemas.vectors.vector_run_statements import RUN_STATEMENT_KEY_ID

TrustSets = Mapping[str, Mapping[str, SigningKey]]
# The re-issue after the first key was revoked is checked under this trust set.
REVOKED = "run_list_key_revoked"


def payload_digest(signed: Mapping[str, Any]) -> str:
    """The digest of the payload of the envelope ``signed``."""
    return digest(read_envelope(json.dumps(signed).encode()).payload)


def refusal(signed: Mapping[str, Any], trust_sets: TrustSets, trust_set: str) -> str:
    """The reason code ``verify_run_list`` refuses ``signed`` with under the trust set ``trust_set``."""
    try:
        verify_run_list(json.dumps(signed).encode(), trust_sets[trust_set], verify_es256)
    except RunListError as error:
        return error.reason
    return "none"


class RunListVectors:
    """The sample chain of run lists, signed, and the keys that sign others."""

    def __init__(
        self, run_list: Signer, successor: Signer, operator: Signer, run_statement: Signer, statements: Statements
    ) -> None:
        self.signers = {
            RUN_LIST_KEY_ID: run_list,
            SUCCESSOR_RUN_LIST_KEY_ID: successor,
            OPERATOR_RUN_LIST_KEY_ID: operator,
            RUN_STATEMENT_KEY_ID: run_statement,
        }
        self.statements = statements
        self.documents = chain_documents(statements)
        self.chain = {month: self.sign(document) for month, document in self.documents.items()}
        self.original = self.chain[REISSUED_MONTH]

    def sign(
        self, document: Mapping[str, Any], key_id: str = RUN_LIST_KEY_ID, *, checked: bool = True
    ) -> dict[str, Any]:
        """The envelope of ``document``, signed by the signer of ``key_id``."""
        return sign_run_list(self.signers[key_id], document, key_id=key_id, checked=checked)

    def reissue_of(self, month: str = REISSUED_MONTH, **fields: Any) -> dict[str, Any]:
        """The statement of the re-issue of the run list of ``month`` that ``SUCCESSOR_RUN_LIST_KEY_ID`` signs once the
        first key is revoked: the same content, issued at ``REISSUED_AT``, naming the run list it replaces; ``fields``
        change the predicate."""
        replaces = {
            "digest": payload_digest(self.chain[month]),
            "key_id": RUN_LIST_KEY_ID,
            "reason": "signing_key_revoked",
        }
        return edited(
            self.documents[month], predicate_set(**{"replaces": replaces, "issued_at": REISSUED_AT, **fields})
        )

    def reissued_naming(self, key_id: str) -> dict[str, Any]:
        """The re-issue of the run list of ``REISSUED_MONTH`` that names ``key_id`` as the key of the run list it
        replaces."""
        document = self.reissue_of()
        document["predicate"]["replaces"]["key_id"] = key_id
        return self.sign(document, SUCCESSOR_RUN_LIST_KEY_ID)

    def reissued(self) -> dict[str, Any]:
        """The envelope of the re-issue of the run list of ``REISSUED_MONTH``."""
        return self.sign(self.reissue_of(), SUCCESSOR_RUN_LIST_KEY_ID)

    def files(self) -> dict[str, dict[str, Any]]:
        """The envelopes under ``run_lists/``, by file name: the chain by month, and the re-issue."""
        return {
            **{f"{month}.json": signed for month, signed in self.chain.items()},
            "reissued_signing_key_revoked.json": self.reissued(),
        }

    def valid_cases(self, trust_sets: TrustSets) -> list[dict[str, Any]]:
        """The run lists that verify, each as the file it is and the trust set it verifies under, with what it
        states."""
        reissued = self.reissued()
        listed: list[tuple[str, str, Mapping[str, Any], str]] = [
            *(
                (f"run_list_of_{month}", f"run_lists/{month}.json", self.chain[month], "development")
                for month in CHAIN_MONTHS
            ),
            (
                "run_list_signed_with_a_key_retired_after_the_issue",
                f"run_lists/{REISSUED_MONTH}.json",
                self.original,
                "run_list_key_retired_after_the_issue",
            ),
            ("reissued_run_list", "run_lists/reissued_signing_key_revoked.json", reissued, REVOKED),
        ]
        cases = []
        for name, file, signed, trust_set in listed:
            verified = verify_run_list(json.dumps(signed).encode(), trust_sets[trust_set], verify_es256)
            predicate = verified.statement.predicate
            cases.append(
                {
                    "name": name,
                    "file": file,
                    "trust_set": trust_set,
                    "period_start": predicate.period_start,
                    "listing": predicate.listing,
                    "run_count": predicate.run_count,
                    "content_digest": run_list_content_digest(verified.statement),
                }
            )
        return cases

    def invalid_cases(self, trust_sets: TrustSets) -> list[dict[str, Any]]:
        """The run lists ``verify_run_list`` refuses, each with the trust set it is checked under and its reason."""
        document = self.documents[REISSUED_MONTH]
        other = Signer(UNLISTED_KEY_ID)
        garbage = canonical_bytes({"not": "a run list"})
        bad_payload = json.dumps(document, indent=1).encode()
        tampered = json.loads(json.dumps(self.original))
        tampered["signatures"][0]["sig"] = other.envelope(garbage)["signatures"][0]["sig"]
        listed: list[tuple[str, dict[str, Any], str, str]] = [
            ("run_list_signed_with_a_key_not_held", self.original, "run_list_key_not_held", "key_not_trusted"),
            (
                "run_list_signed_with_a_run_statement_key",
                self.sign(document, RUN_STATEMENT_KEY_ID),
                "development",
                "key_of_another_purpose",
            ),
            ("run_list_signed_with_a_revoked_key", self.original, REVOKED, "key_revoked"),
            ("run_list_whose_signature_does_not_verify", tampered, "development", "signature_invalid"),
            (
                "run_list_signed_with_the_key_of_another_server",
                self.original,
                "run_list_key_of_another_server",
                "key_of_another_server",
            ),
            (
                "run_list_issued_before_its_key_status_began",
                self.original,
                "run_list_key_valid_from_after_the_issue",
                "key_not_valid_at_the_issue",
            ),
            (
                "run_list_issued_after_its_key_was_retired",
                self.original,
                "run_list_key_retired_before_the_issue",
                "key_not_valid_at_the_issue",
            ),
            (
                "payload_that_is_not_a_run_list",
                self.sign({"not": "a run list"}, checked=False),
                "development",
                "payload_not_a_run_list",
            ),
            (
                "payload_that_is_not_canonical",
                json.loads(
                    envelope(
                        bad_payload,
                        key_id=RUN_LIST_KEY_ID,
                        signature=self.signers[RUN_LIST_KEY_ID].signature(bad_payload),
                    )
                ),
                "development",
                "payload_not_canonical",
            ),
            (
                "reissue_signed_with_the_key_it_replaces",
                self.reissued_naming(SUCCESSOR_RUN_LIST_KEY_ID),
                REVOKED,
                "reissued_by_the_replaced_key",
            ),
            (
                "reissue_of_a_key_not_trusted",
                self.reissued_naming("dev-key-not-listed"),
                REVOKED,
                "replaced_key_not_trusted",
            ),
            (
                "reissue_of_a_run_statement_key",
                self.reissued_naming(RUN_STATEMENT_KEY_ID),
                REVOKED,
                "replaced_key_of_another_purpose",
            ),
            (
                "reissue_of_a_key_of_another_server",
                self.reissued(),
                "run_list_replaced_key_of_another_server",
                "replaced_key_of_another_server",
            ),
            ("reissue_of_a_key_not_revoked", self.reissued(), "development", "replaced_key_not_revoked"),
            (
                "reissue_of_a_key_retired_before_the_period_ended",
                self.reissued(),
                "run_list_replaced_key_retired_before_the_period_ended",
                "replaced_key_retired_before_the_period_ended",
            ),
            (
                "reissue_before_the_key_it_replaces_was_revoked",
                self.sign(self.reissue_of(issued_at=BEFORE_THE_REVOCATION), SUCCESSOR_RUN_LIST_KEY_ID),
                REVOKED,
                "reissued_before_the_revocation",
            ),
        ]
        cases = []
        for name, signed, trust_set, reason in listed:
            found = refusal(signed, trust_sets, trust_set)
            if found != reason:
                raise ValueError(f"the case {name} gives {found}")
            cases.append({"name": name, "envelope": signed, "trust_set": trust_set, "refused": reason})
        return cases

    def reissue_cases(self) -> list[dict[str, Any]]:
        """The cases of ``run_list_reissues``: a re-issue of the run list of ``REISSUED_MONTH`` and the codes
        ``run_list_reissue_differences`` gives, in order, with their sentences."""
        replaced = self.original
        original_digest = payload_digest(replaced)

        def other_content(document: dict[str, Any]) -> None:
            document["predicate"]["ledger_head"]["sequence"] += 1

        def statement_of(doc: Mapping[str, Any]) -> Any:
            return RunListStatement.model_validate(doc)

        def named(**replaces: str) -> Callable[[dict[str, Any]], None]:
            def edit(doc: dict[str, Any]) -> None:
                doc["predicate"]["replaces"].update(replaces)

            return edit

        base = self.reissue_of()
        listed: list[tuple[str, dict[str, Any], list[str]]] = [
            ("reissue_for_a_revoked_key", base, []),
            (
                "reissue_naming_another_replaced_digest",
                edited(base, named(digest=OTHER_DIGEST)),
                ["replaced_digest_differs"],
            ),
            (
                "reissue_naming_another_replaced_key",
                edited(base, named(key_id=SUCCESSOR_RUN_LIST_KEY_ID)),
                ["replaced_key_differs"],
            ),
            ("reissue_with_another_ledger_head", edited(base, other_content), ["content_differs"]),
            (
                "reissue_with_another_run",
                edited(
                    base,
                    lambda doc: doc["predicate"]["runs"][0].update(
                        production=not doc["predicate"]["runs"][0]["production"]
                    ),
                ),
                ["content_differs"],
            ),
            (
                "reissue_issued_at_the_same_time",
                edited(base, predicate_set(issued_at=self.documents[REISSUED_MONTH]["predicate"]["issued_at"])),
                ["not_issued_after_the_run_list_it_replaces"],
            ),
            (
                "reissue_issued_earlier",
                edited(base, predicate_set(issued_at="2026-11-03T00:30:00Z")),
                ["not_issued_after_the_run_list_it_replaces"],
            ),
        ]
        cases = []
        for name, reissued_document, codes in listed:
            reissued = read_run_list_statement(
                canonical_bytes(statement_of(reissued_document).model_dump(mode="json", by_alias=True))
            )
            found = run_list_reissue_differences(json.dumps(replaced).encode(), reissued)
            if [difference.reason for difference in found] != codes:
                raise ValueError(f"the case {name} gives {[difference.reason for difference in found]}")
            cases.append(
                {
                    "name": name,
                    "replaced": replaced,
                    "reissued": self.sign(reissued_document, SUCCESSOR_RUN_LIST_KEY_ID),
                    "differences": codes,
                    "problems": [difference.problem for difference in found],
                }
            )
        if original_digest != base["predicate"]["replaces"]["digest"]:
            raise ValueError("the re-issue does not name the run list it replaces")
        return cases
