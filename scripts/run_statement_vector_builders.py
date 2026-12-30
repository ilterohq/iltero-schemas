"""Builders of the run statement vector cases, for ``run_statement_vector_cases.py``: the development key a
statement is signed with, the payload of a record vector's statement changed by an edit, and what a case gives."""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from vector_keys import VectorKey

from iltero_schemas.canonical import canonical_bytes, digest_of
from iltero_schemas.models.common.accepted_record import NOT_COUNTED_FOR_THIS_ACTIVITY, ScannerResultsCounted
from iltero_schemas.models.common.change_type import IAC_CHANGE_ACTIVITY
from iltero_schemas.models.common.evaluation_batches import (
    policy_results_when_decided_again,
    scanner_results_when_counted,
)
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.models.common.run_end import ENDING_OF_REASON, AttemptState, NotReadBecause, RunEndingReason
from iltero_schemas.models.common.run_statement import RUN_STATEMENT_PREDICATE_TYPE, RunClosePredicate
from iltero_schemas.models.common.run_statement_subjects import StatementSubject
from iltero_schemas.statement import (
    dsse_signing_input,
    envelope,
    record_path_fields,
    run_statement_payload,
)
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.run_statement_case_files import RUN_STATEMENT_CASE_FILES
from iltero_schemas.vectors.vector_accepted_records import stand_in_record
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_by_digest, case_record
from iltero_schemas.vectors.vector_run_statements import (
    PACKAGED_RECORD,
    UNPACKAGED_RECORD,
    vector_run_statement_predicate,
)
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID

OTHER_DIGEST = "sha256:" + "0" * 63 + "1"
# A Grype and a Trivy database as a run's settings name them. The Trivy manifest digest is the one captured at
# ``docker.io``, which the mirror holds too.
GRYPE_LISTING = "https://grype.anchore.io/databases/v6/latest.json"
GRYPE_DATABASE = {
    "tool": "grype",
    "database": "vulnerability_database",
    "declared_by": "iltero",
    "registry": GRYPE_LISTING,
    "published_at": GRYPE_LISTING,
    "digest": "sha256:" + "2" * 64,
    "size_bytes": 1024,
    "manifest_digest": None,
    "schema_version": "v6.1.4",
    "built": "2026-11-25T04:12:31Z",
}
TRIVY_DATABASE = {
    **GRYPE_DATABASE,
    "tool": "trivy",
    "declared_by": "organization",
    "registry": "mirror.gcr.io/aquasec/trivy-db",
    "published_at": "docker.io/aquasec/trivy-db",
    "manifest_digest": "sha256:a1aef27236264230c723d42427b7a39adc70525fe5d2e69aabe6349309b1fdb7",
    "schema_version": "2",
}
DEPLOYED = "iac/tracked_run_deployed.json"
IMAGE = "image/tracked_run_deploy_rolled_out.json"
# A development key no trust set lists: what it signs verifies under no key.
UNLISTED_KEY_ID = "dev-unlisted"
# A change to a statement before it is signed: to its predicate and its subjects.
Edit = Callable[[dict[str, Any], list[dict[str, Any]]], None]
# A case: its name, the record it names (and the record's changes), the envelope (None for the statement of that
# record, signed as it is), the trust set, and what reading it gives.
Case = tuple[str, Mapping[str, Any], dict[str, Any] | None, str, dict[str, Any]]


class Signer:
    """The vectors' development key named ``key_id``, which signs statements."""

    def __init__(self, key_id: str) -> None:
        self._key = VectorKey(key_id)
        self.public_der = self._key.public_der

    def signature(self, payload: bytes) -> bytes:
        """The raw ``r‖s`` signature of ``payload``'s signing input, in its low-S form."""
        return self._key.sign(dsse_signing_input(payload))

    def envelope(self, payload: bytes, *, key_id: str = SERVER_KEY_ID) -> dict[str, Any]:
        """The envelope of ``payload``, exactly as given, signed with this key under ``key_id``."""
        document: dict[str, Any] = json.loads(envelope(payload, key_id=key_id, signature=self.signature(payload)))
        return document


def accepted_record(case: Mapping[str, Any], *, counts: bool) -> dict[str, Any]:
    """The entry of the record the case ``case`` names, as the server that decided its policy results again and counted
    its scanner results, and got the same ones, states it."""
    car = case_record(case)
    digest = digest_of(car.model_dump(mode="json", by_alias=True))
    return stand_in_record(
        digest,
        counts=counts,
        decided_again=policy_results_when_decided_again(car),
        scanner_results=scanner_results_when_counted(car),
    )


def sets(pointers: Mapping[str, Any]) -> Edit:
    """An edit that sets each JSON Pointer of ``pointers`` in the predicate, or in the subjects for one that starts
    ``/subject/``."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        for pointer, value in pointers.items():
            if pointer.startswith("/subject/"):
                set_pointer(subjects, pointer.removeprefix("/subject"), value)
            else:
                set_pointer(predicate, pointer, value)

    return edit


def payload_of(
    case: Mapping[str, Any],
    edit: Edit | None = None,
    *,
    checked: bool = True,
    kept: Mapping[str, bytes] | None = None,
) -> bytes:
    """The payload of the statement of the record ``case`` names, changed by ``edit`` first; with ``checked`` false,
    the canonical JSON of the statement as changed, whether or not it is one. ``kept`` gives the files the record kept,
    by digest, when they are not those of the record vector it names (``kept_files_by_digest``)."""
    car = case_record(case)
    record_digest = digest_of(car.model_dump(mode="json", by_alias=True))
    files = kept if kept is not None else kept_files_by_digest(case["record"])
    if "kept_input_set" in case:
        files = {**files, **case_kept_by_digest(case)}
    predicate = vector_run_statement_predicate(car, record_digest, files)
    subjects = [{"name": car.unit, "digest": {"sha256": record_digest.removeprefix("sha256:")}}]
    if edit is not None:
        edit(predicate, subjects)
    predicate["settings_digest"] = digest_of(predicate["settings"])
    if not checked:
        statement = {"_type": STATEMENT_TYPE, "subject": subjects, "predicateType": RUN_STATEMENT_PREDICATE_TYPE}
        return canonical_bytes({**statement, "predicate": predicate})
    return run_statement_payload(
        [StatementSubject.model_validate(subject) for subject in subjects], RunClosePredicate.model_validate(predicate)
    ).payload


def refused(reason: str, payload_rule: str | None = None) -> dict[str, Any]:
    """What a case refused with ``reason`` gives; for a payload that is not a run statement, the rule it breaks, as the
    model's first refusal says it."""
    return {"refused": reason} if payload_rule is None else {"refused": reason, "payload_rule": payload_rule}


def differs(
    *reasons: str,
    listed_as: str = "subject",
    replaced_by: str | None = None,
    notes: tuple[str, ...] = (),
    not_compared: tuple[tuple[str, str], ...] = (),
) -> dict[str, Any]:
    """What a case that verifies gives when compared with its record."""
    return {
        "differences": list(reasons),
        "listed_as": listed_as,
        "replaced_by": replaced_by,
        "notes": list(notes),
        "not_compared": [{"stage": stage, "part": part} for stage, part in not_compared],
    }


def ended_for(
    reason: RunEndingReason, state: AttemptState | None = None, not_read_because: NotReadBecause | None = None
) -> Edit:
    """The run ended for ``reason``, as its ending follows, and the server read the run's latest attempt as ``state``
    (no reading for None): the highest attempt any stage names, or the first when it has none, read when the run
    ended; a ``not_read`` reading names neither, and names ``not_read_because`` instead."""

    if state == "not_read" and not_read_because is None:
        raise ValueError("a not_read reading names why it was not read")

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        run = predicate["run"]
        attempts = [stage["ci_job"]["ci_run_attempt"] for unit in predicate["units"] for stage in unit["stages"]]
        read = state not in (None, "not_read")
        run.update(ending=ENDING_OF_REASON[reason], ending_reason=reason)
        run["latest_attempt_as_read"] = (
            None
            if state is None
            else {
                "state": state,
                "not_read_because": not_read_because,
                "attempt": max(attempts, default=1) if read else None,
                "read_at": run["ended_at"] if read else None,
            }
        )

    return edit


def no_record_accepted(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
    """No stage accepts a record, so the unit has no subject and every expected stage was never accepted."""
    subjects.clear()
    for stage in predicate["units"][0]["stages"]:
        stage["accepted_records"] = []
    predicate["gaps"]["stages_never_accepted"] = [
        {"unit": predicate["units"][0]["unit"], "stage": stage} for stage in predicate["settings"]["expected_stages"]
    ]


def scanner_results_of_a_record_with_none(predicate: dict[str, Any]) -> ScannerResultsCounted:
    """What a statement of the run in ``predicate`` says of the scanner results of a record that holds none."""
    return (
        "no_scanner_results" if predicate["run"]["activity"] == IAC_CHANGE_ACTIVITY else NOT_COUNTED_FOR_THIS_ACTIVITY
    )


def final_is(digest: str, *, also: list[dict[str, Any]] | None = None) -> Edit:
    """The unit's latest stage counts ``digest``, beside the records of ``also``, and its subject names it."""

    def edit(predicate: dict[str, Any], subjects: list[dict[str, Any]]) -> None:
        counting = stand_in_record(
            digest,
            counts=True,
            decided_again="no_result_to_decide_again",
            scanner_results=scanner_results_of_a_record_with_none(predicate),
        )
        predicate["units"][0]["stages"][-1]["accepted_records"] = [*(also or []), counting]
        subjects[0]["digest"]["sha256"] = digest.removeprefix("sha256:")

    return edit


def unpackaged_paths() -> dict[str, str]:
    """The path each path field of the packaged record vector held in the record it was packaged from."""
    unpackaged = case_record({"record": UNPACKAGED_RECORD})
    packaged = case_record({"record": PACKAGED_RECORD})
    before = record_path_fields(unpackaged)
    after = record_path_fields(packaged)
    if set(before) != set(after):
        raise ValueError("the packaged record vector has other path fields than the record it was packaged from")
    # Each register is listed in order of its own paths, so an entry sits at another place in each record: it is found
    # by its name.
    original = {ref.ref_id: ref.path for ref in unpackaged.evidence_refs}
    named = {f"/evidence_refs/{index}/path": ref.ref_id for index, ref in enumerate(packaged.evidence_refs)}
    return {pointer: original[named[pointer]] if pointer in named else before[pointer] for pointer in after}


def packaged_case(signer: Signer) -> dict[str, Any]:
    """The packaged record vector against the statement of the record it was packaged from, with the paths it held."""
    return {
        "record": PACKAGED_RECORD,
        "unpackaged_paths": unpackaged_paths(),
        "envelope": signer.envelope(payload_of({"record": UNPACKAGED_RECORD})),
        "trust_set": "development",
    }


def invalid_files(change_type: str, groups: Mapping[str, list[dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
    """The invalid cases of ``change_type`` by file, from the folder: ``groups`` gives the cases the case builders of
    each file wrote, by the file's name without its extension. Every file ``RUN_STATEMENT_CASE_FILES`` names for the
    change type has a group, and no group names another file, so no file is left unwritten or unread."""
    listed = RUN_STATEMENT_CASE_FILES["run_statements_invalid"][change_type]
    if set(groups) != {file.removesuffix(".json") for file in listed}:
        raise ValueError(f"the invalid {change_type} cases name files other than the ones the vectors read")
    return {f"run_statements_invalid/{change_type}/{name}": cases for name, cases in groups.items()}
