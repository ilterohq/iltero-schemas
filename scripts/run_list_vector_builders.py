"""Builders of the run list vectors, for ``sign_run_statement_vectors.py``: the sample chain of run lists, one for each
month of ``CHAIN_MONTHS``, and the signing of a run list or of any document that is to be one.

The chain is built from the run statements the same script signs: the run of ``iac/tracked_run_post_verify.json`` is
listed with its run statement in the month it ended, and an image deploy of December with its own. Every other run
is made up for the chain and lists the reason it has no run statement, one for each public reason. The runs and what
they show are in ``RUNS``; each month's list names them as they stood at the month's end.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Mapping
from typing import Any

from run_statement_vector_builders import Signer, payload_of, sets

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.in_toto import STATEMENT_TYPE
from iltero_schemas.models.common.run_list import (
    MAX_LISTED_RUNS,
    RUN_LIST_PREDICATE_TYPE,
    RunListStatement,
    next_month_start,
)
from iltero_schemas.run_list import envelope, run_list_content_digest, statement_payload
from iltero_schemas.statement import read_envelope, read_run_statement, statement_content_digest
from iltero_schemas.vectors.vector_run_lists import CHAIN_MONTHS, RUN_LIST_KEY_ID
from iltero_schemas.vectors.vector_run_statements import VECTOR_ORGANIZATION_ID
from iltero_schemas.vectors.vector_signing_keys import DEVELOPMENT_SERVER

SERVER = DEVELOPMENT_SERVER
ORGANIZATION = VECTOR_ORGANIZATION_ID
SAMPLE_RUN_RECORD = "iac/tracked_run_post_verify.json"
IMAGE_RUN_RECORD = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan_whose_database_is_too_old.json"
# Made-up runs of the chain: opened before the first run list; open from its first month until the third; opened
# in the last second of a month and ended at the first instant of the next; opened at the first instant of a month;
# not decided when its month was cut; open at the end of the month before the month with too many runs, and ended
# in the month after it.
BEFORE_THE_FIRST_LIST = "3d1c8a40-5b72-4e96-a0f3-91c7d2e48b15"
SPANS_THREE_LISTS = "5e2d9b51-6c83-4fa7-b104-a2d8e3f59c26"
ENDS_AT_A_MONTH_START = "7f3eac62-7d94-4ab8-8215-b3e9f4a60d37"
OPENS_AT_A_MONTH_START = "8a4fbd73-8ea5-4bc9-9326-c4fa05b71e48"
NOT_DECIDED_AT_THE_CUT = "9b50ce84-9fb6-4cda-a437-d50b16c82f59"
SPANS_THE_MONTH_WITH_TOO_MANY = "ac61df95-a0c7-4deb-b548-e61c27d93a60"
# A change of a staging environment, and an image build, which has no environment: their run lists name the environment
# and its production flag as `staging` and false, and as null and null.
OF_STAGING = "bd72e0a6-b1d8-4efa-c659-f72d38ea4b71"
IMAGE_BUILD = "ce83f1b7-c2e9-4f0b-d76a-083e49fb5c82"
# What each month's run list says: when the server read the run statements and issued the run list, which is later; the
# month of the run not decided waits the longest a cut waits.
READ_AFTER_THE_MONTH = "01:00:00Z"
ISSUED_AFTER_THE_MONTH = "02:00:00Z"
LEDGER_SEQUENCE_STEP = 1000
# More runs than a run list names.
TOO_MANY_RUNS = MAX_LISTED_RUNS + 1
UNDECIDED_MONTH_READ_AT = "2026-11-03T00:00:00Z"
UNDECIDED_MONTH_ISSUED_AT = "2026-11-03T01:00:00Z"


def month_start(month: str) -> str:
    """The first instant of the month ``YYYY-MM``."""
    return f"{month}-01T00:00:00Z"


def ledger_head(sequence: int) -> dict[str, Any]:
    """The evidence ledger head of ``sequence``: a stand-in keyed hash, the sha256 of a sentence about it."""
    return {"sequence": sequence, "keyed_hash": hashlib.sha256(f"ledger head {sequence}".encode()).hexdigest()}


def ended(
    ended_at: str, ending: str, reason: str, *, content_digest: str | None = None, why: str | None = None
) -> dict[str, Any]:
    """How a listed run ended: with its run statement's content digest or the reason it has none."""
    return {
        "ended_at": ended_at,
        "ending": ending,
        "ending_reason": reason,
        "statement_content_digest": content_digest,
        "no_statement_reason": why,
    }


def listed(
    run_id: str,
    opened_at: str,
    end: dict[str, Any] | None,
    *,
    activity: str = "iac_change",
    environment: str | None = "production",
    production: bool | None = True,
) -> dict[str, Any]:
    """A run as a run list names it."""
    return {
        "run_id": run_id,
        "activity": activity,
        "environment": environment,
        "production": production,
        "opened_at": opened_at,
        "end": end,
    }


def listed_statement(signed: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    """The run the run statement envelope ``signed`` states as a run list names it once it ended, with the run
    statement's content digest, and the digest of the statement's payload."""
    payload = read_envelope(json.dumps(signed).encode()).payload
    statement = read_run_statement(payload)
    run = statement.predicate.run
    entry = listed(
        run.id,
        run.opened_at,
        ended(run.ended_at, run.ending, run.ending_reason, content_digest=statement_content_digest(statement)),
        activity=run.activity,
        environment=run.environment,
        production=run.production,
    )
    return entry, digest(payload)


class Statements:
    """The two run statements the chain lists: the envelopes as signed, the digest of each payload by run id, and the
    run each states, listed as ended and, for the run that is open at the end of its first month, as open."""

    def __init__(self, sample: Mapping[str, Any], image: Mapping[str, Any]) -> None:
        self.envelopes = {"sample": dict(sample), "image": dict(image)}
        self.payload_digests: dict[str, str] = {}
        self.entries: dict[str, dict[str, Any]] = {}
        for name, signed in self.envelopes.items():
            entry, payload_digest = listed_statement(signed)
            self.payload_digests[entry["run_id"]] = payload_digest
            self.entries[name] = entry
            self.entries[f"{name}_open"] = {**entry, "end": None}

    @property
    def sample_run_id(self) -> str:
        """The id of the run of the sample record."""
        return str(self.entries["sample"]["run_id"])


def chain_runs(statements: Statements) -> dict[str, list[dict[str, Any]]]:
    """The runs each month's run list names, by month ``YYYY-MM``, as they stood at the month's end."""
    withheld = "contract_cannot_state_the_run"
    return {
        "2026-08": [
            listed(
                BEFORE_THE_FIRST_LIST,
                "2026-07-20T09:00:00Z",
                ended("2026-08-03T10:00:00Z", "closed", "completed", why=withheld),
            ),
            listed(SPANS_THREE_LISTS, "2026-08-25T12:00:00Z", None),
            listed(ENDS_AT_A_MONTH_START, "2026-08-31T23:59:59Z", None),
        ],
        "2026-09": [
            listed(SPANS_THREE_LISTS, "2026-08-25T12:00:00Z", None),
            listed(
                ENDS_AT_A_MONTH_START,
                "2026-08-31T23:59:59Z",
                ended("2026-09-01T00:00:00Z", "closed", "completed", why="integrity_check_failed"),
            ),
            listed(
                OPENS_AT_A_MONTH_START,
                "2026-09-01T00:00:00Z",
                ended("2026-09-02T08:00:00Z", "abandoned", "idle", why="no_valid_signing_key"),
            ),
            statements.entries["sample_open"],
        ],
        "2026-10": [
            listed(
                SPANS_THREE_LISTS,
                "2026-08-25T12:00:00Z",
                ended("2026-10-05T15:00:00Z", "abandoned", "too_old", why="signing_failed"),
            ),
            statements.entries["sample"],
            listed(
                NOT_DECIDED_AT_THE_CUT,
                "2026-10-20T10:00:00Z",
                ended("2026-10-31T23:00:00Z", "abandoned", "idle", why="statement_not_decided_at_the_cut"),
            ),
            listed(SPANS_THE_MONTH_WITH_TOO_MANY, "2026-10-25T09:00:00Z", None),
            listed(
                OF_STAGING,
                "2026-10-08T09:00:00Z",
                ended("2026-10-12T10:00:00Z", "closed", "completed", why="integrity_check_failed"),
                environment="staging",
                production=False,
            ),
            listed(
                IMAGE_BUILD,
                "2026-10-14T09:00:00Z",
                ended("2026-10-14T09:30:00Z", "closed", "completed", why=withheld),
                activity="image_build",
                environment=None,
                production=None,
            ),
        ],
        "2026-11": [],
        "2026-12": [
            listed(
                SPANS_THE_MONTH_WITH_TOO_MANY,
                "2026-10-25T09:00:00Z",
                ended("2026-12-02T10:00:00Z", "closed", "completed", why=withheld),
            ),
            statements.entries["image"],
        ],
        "2027-01": [],
    }


def run_list_document(
    month: str,
    runs: list[dict[str, Any]],
    *,
    previous: Mapping[str, Any] | None,
    payload_digests: Mapping[str, str],
    run_count: int | None = None,
    **fields: Any,
) -> dict[str, Any]:
    """The statement of the run list of ``month`` (``YYYY-MM``) that names ``runs``, sorted by run id, each with a run
    statement as a subject; ``previous`` is the run list reference of the month before (None for the first). ``fields``
    change the predicate; ``run_count`` is the number of runs (``len(runs)`` unless given, which a run list that names
    none for having too many does)."""
    start = month_start(month)
    index = CHAIN_MONTHS.index(month) if month in CHAIN_MONTHS else 0
    end = next_month_start(start)
    undecided = any(
        run["end"] is not None and run["end"]["no_statement_reason"] == "statement_not_decided_at_the_cut"
        for run in runs
    )
    read_at, issued_at = (
        (UNDECIDED_MONTH_READ_AT, UNDECIDED_MONTH_ISSUED_AT)
        if undecided
        else (f"{end[:10]}T{READ_AFTER_THE_MONTH}", f"{end[:10]}T{ISSUED_AFTER_THE_MONTH}")
    )
    ordered = sorted(runs, key=lambda run: str(run["run_id"]))
    predicate: dict[str, Any] = {
        "server": SERVER,
        "organization_id": ORGANIZATION,
        "first_period_start": month_start(CHAIN_MONTHS[0]),
        "period_start": start,
        "period_end": end,
        "statements_read_at": read_at,
        "issued_at": issued_at,
        "previous": None if previous is None else dict(previous),
        "ledger_head": ledger_head(LEDGER_SEQUENCE_STEP * (index + 1)),
        "listing": "runs_listed" if run_count is None else "too_many_runs_to_list",
        "run_count": len(ordered) if run_count is None else run_count,
        "runs": ordered,
        "replaces": None,
    }
    predicate.update(fields)
    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {"name": run["run_id"], "digest": {"sha256": payload_digests[run["run_id"]].removeprefix("sha256:")}}
            for run in predicate["runs"]
            if run["end"] is not None and run["end"]["statement_content_digest"] is not None
        ],
        "predicateType": RUN_LIST_PREDICATE_TYPE,
        "predicate": predicate,
    }


def chain_documents(statements: Statements) -> dict[str, dict[str, Any]]:
    """The statement of each month's run list of the sample chain, by month ``YYYY-MM``, each naming the one before it
    by its content digest."""
    documents: dict[str, dict[str, Any]] = {}
    previous: dict[str, str] | None = None
    for month, runs in chain_runs(statements).items():
        count = TOO_MANY_RUNS if month == "2026-11" else None
        document = run_list_document(
            month, runs, previous=previous, payload_digests=statements.payload_digests, run_count=count
        )
        documents[month] = document
        previous = {
            "period_start": month_start(month),
            "content_digest": run_list_content_digest(RunListStatement.model_validate(document)),
        }
    return documents


def sign_run_list(
    signer: Signer, document: Mapping[str, Any], *, key_id: str = RUN_LIST_KEY_ID, checked: bool = True
) -> dict[str, Any]:
    """The envelope of the run list ``document``, signed by ``signer`` under ``key_id``. With ``checked`` false the
    payload is the canonical JSON of ``document`` whether or not it is a run list; otherwise it is the payload of the
    run list it makes."""
    payload = (
        statement_payload(RunListStatement.model_validate(document)) if checked else canonical_bytes(dict(document))
    )
    signed: dict[str, Any] = json.loads(envelope(payload, key_id=key_id, signature=signer.signature(payload)))
    return signed


def edited(document: Mapping[str, Any], edit: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    """A copy of ``document`` changed by ``edit``."""
    copy: dict[str, Any] = json.loads(json.dumps(document))
    edit(copy)
    return copy


def predicate_set(**fields: Any) -> Callable[[dict[str, Any]], None]:
    """An edit that sets the predicate fields ``fields``."""

    def edit(document: dict[str, Any]) -> None:
        document["predicate"].update(fields)

    return edit


def reference_of(document: Mapping[str, Any]) -> dict[str, str]:
    """The run list reference a run statement names for the run list ``document``: its month and content digest."""
    return {
        "period_start": document["predicate"]["period_start"],
        "content_digest": run_list_content_digest(RunListStatement.model_validate(document)),
    }


def statements_naming_run_lists(signer: Signer, statements: Mapping[str, Any]) -> dict[str, Any]:
    """``statements`` with the run statements of the chain's two runs signed again, each naming the newest run list the
    server had cut when the run ended, as the server does: the run of ``SAMPLE_RUN_RECORD``, which ended in 2026-10,
    names the run list of 2026-09, and the image deploy of ``IMAGE_RUN_RECORD``, which ended in 2026-12, the run list of
    2026-11. A run list names a run statement only once it is signed, and neither of those run lists names either of the
    two, so each is built before the run statement that names it."""
    sample = signer.envelope(
        payload_of(
            {"record": SAMPLE_RUN_RECORD},
            sets(
                {
                    "/latest_run_list": reference_of(
                        chain_documents(Statements(statements[SAMPLE_RUN_RECORD], statements[IMAGE_RUN_RECORD]))[
                            "2026-09"
                        ]
                    )
                }
            ),
        )
    )
    documents = chain_documents(Statements(sample, statements[IMAGE_RUN_RECORD]))
    image = signer.envelope(
        payload_of({"record": IMAGE_RUN_RECORD}, sets({"/latest_run_list": reference_of(documents["2026-11"])}))
    )
    return {**statements, SAMPLE_RUN_RECORD: sample, IMAGE_RUN_RECORD: image}
