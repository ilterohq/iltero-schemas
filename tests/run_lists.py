"""Builders of run lists for tests: the documents of the sample chain (``vectors/run_lists``) as JSON values to change,
a run list as the verifier gives it, and a run list signed with a key a test holds."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Callable
from typing import Any

from iltero_schemas.audit_package import ReadAuditPackage, packaged_runs, verify_audit_package_statement
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.run_list import RunListStatement
from iltero_schemas.run_list import (
    ComparedRunList,
    PackagePopulation,
    RunListError,
    VerifiedRunList,
    envelope,
    package_population,
    statement_payload,
    verify_run_list,
)
from iltero_schemas.signing.envelope import dsse_signing_input
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.vector_run_lists import RUN_LISTS
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID
from iltero_schemas.vectors.vector_trust_sets import (
    AUDIT_PACKAGE_TRUST_SETS,
    RUN_LIST_TRUST_SETS,
    RUN_STATEMENT_TRUST_SETS,
    vector_trust_sets,
)
from tests.server_runs import verify_es256
from tests.statements import Signer

Edit = Callable[[dict[str, Any]], None]
KEYS = run_statement_vector_keys()
# The runs of the sample chain's run list of 2026-10, by their place in it (sorted by run id).
SAMPLE, SPANNING, UNDECIDED, OPEN = range(4)
SAMPLE_ID = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
EDGE_ID = "7f3eac62-7d94-4ab8-8215-b3e9f4a60d37"
SPANNING_ID = "5e2d9b51-6c83-4fa7-b104-a2d8e3f59c26"
OTHER_DIGEST = "sha256:" + "0" * 63 + "1"


def document(month: str) -> dict[str, Any]:
    """The statement of the sample chain's run list of ``month`` (``YYYY-MM``), as a JSON value to change."""
    envelope_document = json.loads((RUN_LISTS / f"{month}.json").read_bytes())
    statement: dict[str, Any] = json.loads(base64.b64decode(envelope_document["payload"]))
    return statement


def changed(month: str, *edits: Edit) -> dict[str, Any]:
    """The run list of ``month`` changed by ``edits``."""
    value = copy.deepcopy(document(month))
    for edit in edits:
        edit(value)
    return value


def predicate(**fields: Any) -> Edit:
    """An edit that sets the predicate fields ``fields``."""

    def edit(value: dict[str, Any]) -> None:
        value["predicate"].update(fields)

    return edit


def run(index: int, **fields: Any) -> Edit:
    """An edit that sets ``fields`` on the run at ``index`` of the run list."""

    def edit(value: dict[str, Any]) -> None:
        value["predicate"]["runs"][index].update(fields)

    return edit


def end(index: int, **fields: Any) -> Edit:
    """An edit that sets ``fields`` on the end of the run at ``index``."""

    def edit(value: dict[str, Any]) -> None:
        value["predicate"]["runs"][index]["end"].update(fields)

    return edit


def without_run(run_id: str) -> Edit:
    """An edit that takes the run ``run_id`` out of the run list, with its subject."""

    def edit(value: dict[str, Any]) -> None:
        runs = [each for each in value["predicate"]["runs"] if each["run_id"] != run_id]
        value["predicate"].update(runs=runs, run_count=len(runs))
        value["subject"] = [each for each in value["subject"] if each["name"] != run_id]

    return edit


def head(sequence: int, keyed_hash: str = "a" * 64) -> Edit:
    """An edit that sets the evidence ledger head."""
    return predicate(ledger_head={"sequence": sequence, "keyed_hash": keyed_hash})


def statement(value: dict[str, Any]) -> RunListStatement:
    """The run list ``value`` makes."""
    return RunListStatement.model_validate(value)


def verified(value: dict[str, Any], key_id: str = SERVER_KEY_ID) -> VerifiedRunList:
    """The run list ``value`` as the verifier gives it, signed by the vector key ``key_id`` without a signature being
    made: for the checks that read verified run lists."""
    made = statement(value)
    payload = statement_payload(made)
    return VerifiedRunList(made, payload, digest(payload), KEYS[key_id])


def compared(value: dict[str, Any], key_id: str = SERVER_KEY_ID) -> ComparedRunList:
    """The run list ``value`` as read to be compared with its re-issue."""
    made = verified(value, key_id)
    return ComparedRunList(made.statement, made.payload, made.digest, made.key)


def signed(value: dict[str, Any], signer: Signer, key_id: str = "dev-run-list-test") -> bytes:
    """The envelope of the run list ``value``, signed by ``signer`` under ``key_id``."""
    payload = statement_payload(statement(value))
    return envelope(payload, key_id=key_id, signature=signer.raw_signature(dsse_signing_input(payload)))


def verified_package(case: dict[str, Any]) -> tuple[Any, list[Any]]:
    """The audit package of a case of ``audit_packages_with_run_lists`` as the verifier gives it, and its run
    folders."""
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    package = ReadAuditPackage(verify_audit_package_statement(json.dumps(case["package"]).encode(), keys, verify_es256))
    return package, packaged_runs(package)


def population_of(case: dict[str, Any]) -> PackagePopulation:
    """What ``package_population`` gives for a case of ``audit_packages_with_run_lists``: the package and its files as
    the case holds them, under the development trust sets, read as a reader reads an audit package."""
    statement_keys = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)["development"]
    list_keys = vector_trust_sets(RUN_LIST_TRUST_SETS)["development"]
    package, runs = verified_package(case)
    statements = {
        each.run_id: verify_run_statement(
            json.dumps(case["files"][each.statement_path]).encode(), statement_keys, verify_es256
        )
        for each in runs
        if each.statement_path is not None
    }
    packaged: dict[str, VerifiedRunList | RunListError] = {}
    for path in sorted(path for path in case["files"] if path.startswith("run-lists/")):
        try:
            packaged[path] = verify_run_list(json.dumps(case["files"][path]).encode(), list_keys, verify_es256)
        except RunListError as error:
            packaged[path] = error
    given = [verify_run_list(json.dumps(each).encode(), list_keys, verify_es256) for each in case["given_run_lists"]]
    return package_population(package, runs, statements, packaged, given)
