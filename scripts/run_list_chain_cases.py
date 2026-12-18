"""The run list chain vectors, for ``sign_run_statement_vectors.py`` (``run_list_chains/cases.json``): sets of run
lists, with run statements and records, and the problems each set gives, in order: those of
``run_list_chain_problems``, then ``listed_statement_problems``, then ``listed_record_problems``, and the notes. Each
case changes the run lists of the sample chain, which ``RunListVectors`` signs; every code of the chain, statement and
record problems is given by a case.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from es256 import verify_es256
from run_list_vector_builders import edited, ledger_head, listed_statement, predicate_set, run_list_document
from run_list_vector_cases import REVOKED, RunListVectors, TrustSets
from run_statement_vector_builders import OTHER_DIGEST, Signer, payload_of, sets

from iltero_schemas.models.common.run_list import RunListStatement
from iltero_schemas.run_list import (
    listed_record_problems,
    listed_statement_problems,
    read_run_list_for_comparison,
    run_list_chain_problems,
    run_list_content_digest,
    verify_run_list,
)
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.vector_run_lists import OPERATOR_RUN_LIST_KEY_ID
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import (
    ANOTHER_ORGANIZATION_ID,
    RETENTION_DAYS,
    VECTOR_ORGANIZATION_ID,
    days_after,
)
from iltero_schemas.vectors.vector_signing_keys import DEVELOPMENT_SERVER

SAMPLE_RECORD = "iac/tracked_run_post_verify.json"
SAMPLE_CASE = {"record": SAMPLE_RECORD}
Edit = Callable[[dict[str, Any]], None]


def without_run(run_id: str) -> Edit:
    """An edit that takes the run ``run_id`` out of a run list, with its subject."""

    def edit(document: dict[str, Any]) -> None:
        predicate = document["predicate"]
        predicate["runs"] = [run for run in predicate["runs"] if run["run_id"] != run_id]
        predicate["run_count"] = len(predicate["runs"])
        document["subject"] = [subject for subject in document["subject"] if subject["name"] != run_id]

    return edit


def changing_run(run_id: str, **fields: Any) -> Edit:
    """An edit that sets ``fields`` on the run ``run_id`` of a run list."""

    def edit(document: dict[str, Any]) -> None:
        next(run for run in document["predicate"]["runs"] if run["run_id"] == run_id).update(fields)

    return edit


def not_decided(run_id: str) -> Edit:
    """An edit that lists the ended run ``run_id`` as one whose run statement was not decided when the month was cut."""

    def edit(document: dict[str, Any]) -> None:
        run = next(run for run in document["predicate"]["runs"] if run["run_id"] == run_id)
        run["end"].update(statement_content_digest=None, no_statement_reason="statement_not_decided_at_the_cut")
        document["subject"] = [subject for subject in document["subject"] if subject["name"] != run_id]

    return edit


def with_statement_digest(run_id: str, content_digest: str) -> Edit:
    """An edit that lists the ended run ``run_id`` with the run statement content digest ``content_digest``."""

    def edit(document: dict[str, Any]) -> None:
        run = next(run for run in document["predicate"]["runs"] if run["run_id"] == run_id)
        run["end"]["statement_content_digest"] = content_digest

    return edit


def other_subject_digest(document: dict[str, Any]) -> None:
    """An edit that gives the run list's first subject another digest."""
    document["subject"][0]["digest"]["sha256"] = "0" * 64


def _both(*edits: Edit) -> Edit:
    def edit(document: dict[str, Any]) -> None:
        for each in edits:
            each(document)

    return edit


class ChainCases:
    """The chain cases over the sample run lists ``vectors`` signed."""

    def __init__(
        self,
        vectors: RunListVectors,
        statement_signer: Signer,
        statement_trust_sets: TrustSets,
        reissues: tuple[dict[str, Any], dict[str, Any], dict[str, Any]],
    ) -> None:
        self.vectors = vectors
        self.reissues = reissues
        self.statement_signer = statement_signer
        self.statement_trust_sets = statement_trust_sets
        self.sample = vectors.statements.envelopes["sample"]
        self.image = vectors.statements.envelopes["image"]
        self.sample_id = vectors.statements.sample_run_id

    def month(self, month: str, *edits: Edit, key_id: str | None = None) -> dict[str, Any]:
        """The run list of ``month`` changed by ``edits`` and signed, by the first run list key unless ``key_id``."""
        document = edited(self.vectors.documents[month], _both(*edits))
        return self.vectors.sign(document) if key_id is None else self.vectors.sign(document, key_id)

    def sample_statement(self, edit: Any = None, **checked: Any) -> dict[str, Any]:
        """The statement of the sample record, changed by ``edit``, signed."""
        return self.statement_signer.envelope(payload_of(SAMPLE_CASE, edit, **checked))

    def deployed_case(self) -> dict[str, Any]:
        """A run list of the month the run of ``iac/tracked_run_deployed.json`` ended in, which lists the run with the
        content digest of its run statement, with that statement and each of its two re-issues, signed with other
        keys: all three match the one listing."""
        original, first, second = self.reissues
        entry, payload_digest = listed_statement(original)
        document = run_list_document(
            "2026-11",
            [entry],
            previous=None,
            payload_digests={entry["run_id"]: payload_digest},
            first_period_start="2026-11-01T00:00:00Z",
        )
        return self.case(
            "run_statement_reissued_twice_matched_by_its_content",
            [self.vectors.sign(document)],
            [],
            statements=[
                {"envelope": original, "trust_set": "development"},
                {"envelope": first, "trust_set": "development_key_revoked"},
                {"envelope": second, "trust_set": "development_key_and_its_successor_revoked"},
            ],
        )

    def case(
        self,
        name: str,
        run_lists: list[dict[str, Any]],
        problems: list[str],
        *,
        compared: list[dict[str, Any]] | None = None,
        statements: list[dict[str, Any]] | None = None,
        records: list[str] | None = None,
        notes: list[str] | None = None,
        trust_set: str = "development",
        organization_id: str = VECTOR_ORGANIZATION_ID,
        server: str = DEVELOPMENT_SERVER,
    ) -> dict[str, Any]:
        """A case: the run lists, the lists signed with a key that may be revoked to compare with their re-issue, the
        run statements (each with the trust set it verifies under, ``development`` unless given) and the records it
        names, the codes of the problems and the notes it must give."""
        return {
            "name": name,
            "trust_set": trust_set,
            "organization_id": organization_id,
            "server": server,
            "run_lists": run_lists,
            "compared": compared or [],
            "run_statements": [
                statement if "trust_set" in statement else {"envelope": statement, "trust_set": "development"}
                for statement in statements or []
            ],
            "records": records or [],
            "problems": problems,
            "notes": notes or [],
        }

    def cases(self) -> list[dict[str, Any]]:
        """Every case, with the problems it was written to give."""
        v = self.vectors
        c = v.chain
        month = self.month
        sample_id = self.sample_id
        statements = [self.sample, self.image]
        first_of_september = month("2026-09", predicate_set(first_period_start="2026-09-01T00:00:00Z", previous=None))
        another_server = predicate_set(server="iltero.operator.example")
        reissued = v.reissued()
        reissued_changed = v.sign(v.reissue_of(ledger_head=ledger_head(3500)), "dev-run-lists-successor")
        return [
            self.case(
                "six_run_lists_with_their_run_statements_and_records",
                list(c.values()),
                [],
                statements=statements,
                records=[SAMPLE_RECORD],
            ),
            self.case("run_lists_across_a_month_with_too_many_runs", [c["2026-10"], c["2026-11"], c["2026-12"]], []),
            self.case(
                "reissued_run_list_keeping_what_it_replaces", [reissued], [], compared=[c["2026-10"]], trust_set=REVOKED
            ),
            self.deployed_case(),
            self.case(
                "run_list_of_another_organization",
                [c["2026-08"], c["2026-09"], month("2026-10", predicate_set(organization_id=ANOTHER_ORGANIZATION_ID))],
                ["run_list_of_another_organization"],
            ),
            self.case(
                "run_lists_of_another_organization_than_the_one_they_are_checked_for",
                [c["2026-09"], c["2026-10"]],
                ["run_list_of_another_organization", "run_list_of_another_organization"],
                statements=[self.sample],
                organization_id=ANOTHER_ORGANIZATION_ID,
            ),
            self.case(
                "run_list_of_another_server",
                [c["2026-08"], c["2026-09"], month("2026-10", another_server, key_id=OPERATOR_RUN_LIST_KEY_ID)],
                ["run_list_of_another_server"],
            ),
            self.case(
                "two_run_lists_for_one_month",
                [c["2026-09"], c["2026-10"], month("2026-10", predicate_set(ledger_head=ledger_head(2500)))],
                ["two_run_lists_for_one_month"],
            ),
            self.case(
                "reissued_run_list_that_differs_from_the_run_list_it_replaces",
                [reissued_changed],
                ["reissued_run_list_differs"],
                compared=[c["2026-10"]],
                trust_set=REVOKED,
            ),
            self.case(
                "run_list_naming_another_previous_run_list",
                [c["2026-08"], month("2026-09", predicate_set(ledger_head=ledger_head(2001))), c["2026-10"]],
                ["previous_run_list_differs"],
            ),
            self.case("month_between_two_run_lists_not_held", [c["2026-08"], c["2026-10"]], ["run_list_not_held"]),
            self.case("run_lists_with_two_first_months", [c["2026-08"], first_of_september], ["chain_restarted"]),
            self.case(
                "evidence_ledger_head_going_back",
                [c["2026-09"], month("2026-10", predicate_set(ledger_head=ledger_head(1500)))],
                ["ledger_head_goes_back"],
            ),
            self.case(
                "evidence_ledger_heads_naming_one_sequence_twice",
                [
                    c["2026-09"],
                    month("2026-10", predicate_set(ledger_head=ledger_head(2000) | {"keyed_hash": "0" * 64})),
                ],
                ["ledger_head_differs"],
            ),
            self.case(
                "run_open_at_a_months_end_missing_from_the_next_month",
                [c["2026-08"], month("2026-09", without_run("7f3eac62-7d94-4ab8-8215-b3e9f4a60d37"))],
                ["open_run_not_in_next_list"],
            ),
            self.case(
                "run_opened_before_a_month_missing_from_the_month_before",
                [month("2026-08", without_run("7f3eac62-7d94-4ab8-8215-b3e9f4a60d37")), c["2026-09"]],
                ["previous_run_list_differs", "run_not_in_previous_list"],
            ),
            self.case(
                "run_listed_with_another_production_flag_in_the_next_month",
                [
                    c["2026-08"],
                    month("2026-09", changing_run("5e2d9b51-6c83-4fa7-b104-a2d8e3f59c26", production=False)),
                ],
                ["listed_run_differs"],
            ),
            self.case(
                "run_statement_missing_from_the_run_list_of_its_month",
                [month("2026-10", without_run(sample_id))],
                ["run_statement_not_listed"],
                statements=[self.sample],
            ),
            self.case(
                "run_list_naming_another_run_statement",
                [month("2026-10", with_statement_digest(sample_id, OTHER_DIGEST))],
                ["listed_statement_differs"],
                statements=[self.sample],
            ),
            self.case(
                "run_list_listing_a_run_with_another_production_flag_than_its_run_statement",
                [month("2026-10", changing_run(sample_id, production=False))],
                ["listed_run_differs_from_its_statement"],
                statements=[self.sample],
            ),
            self.case(
                "run_statement_of_another_organization_than_the_run_list",
                [month("2026-10", predicate_set(organization_id=ANOTHER_ORGANIZATION_ID))],
                ["run_statement_of_another_organization"],
                statements=[self.sample],
                organization_id=ANOTHER_ORGANIZATION_ID,
            ),
            self.case(
                "run_statement_of_another_server_than_the_run_list",
                [month("2026-10", another_server, key_id=OPERATOR_RUN_LIST_KEY_ID)],
                ["run_statement_of_another_server"],
                statements=[self.sample],
                server="iltero.operator.example",
            ),
            self.case(
                "run_statement_naming_another_run_list_than_the_one_held",
                [c["2026-09"], c["2026-10"]],
                ["statement_names_another_run_list", "listed_statement_differs"],
                statements=[
                    self.sample_statement(
                        sets(
                            {
                                "/latest_run_list": {
                                    "period_start": "2026-09-01T00:00:00Z",
                                    "content_digest": OTHER_DIGEST,
                                }
                            }
                        )
                    )
                ],
            ),
            self.case(
                "run_statement_naming_no_run_list_though_one_was_cut_before_its_run_ended",
                [c["2026-09"], c["2026-10"]],
                ["statement_names_an_older_run_list", "listed_statement_differs"],
                statements=[self.sample_statement()],
            ),
            self.case(
                "run_list_naming_another_payload_of_a_run_statement_that_was_never_re_issued",
                [month("2026-10", other_subject_digest)],
                ["listed_statement_differs"],
                statements=[self.sample],
            ),
            self.case(
                "run_statement_of_a_run_that_ended_before_the_first_run_list",
                [c["2026-08"]],
                ["run_statement_before_the_first_run_list"],
                statements=[
                    self.sample_statement(
                        sets(
                            {
                                "/run/opened_at": "2026-07-29T00:00:00Z",
                                "/run/ended_at": "2026-07-30T00:00:00Z",
                                "/retention/ends_at": days_after("2026-07-30T00:00:00Z", RETENTION_DAYS),
                            }
                        )
                    )
                ],
            ),
            self.case(
                "run_statement_signed_after_the_run_list_listed_it_as_not_decided",
                [month("2026-10", not_decided(sample_id))],
                [],
                statements=[self.sample],
                notes=["statement_decided_after_the_cut"],
            ),
            self.case(
                "record_whose_run_is_missing_from_the_run_list_of_its_month",
                [month("2026-09", without_run(sample_id))],
                ["record_run_not_listed"],
                records=[SAMPLE_RECORD],
            ),
            self.case(
                "run_listed_in_another_environment_than_its_record",
                [month("2026-09", changing_run(sample_id, environment="staging"))],
                ["listed_run_differs_from_its_record"],
                records=[SAMPLE_RECORD],
            ),
        ]

    def outcome(self, case: Mapping[str, Any], trust_sets: TrustSets) -> dict[str, list[str]]:
        """The codes of the problems and notes ``case`` gives, as the contract finds them."""
        keys = trust_sets[case["trust_set"]]
        lists = [verify_run_list(json.dumps(each).encode(), keys, verify_es256) for each in case["run_lists"]]
        compared = [
            read_run_list_for_comparison(json.dumps(each).encode(), keys, verify_es256) for each in case["compared"]
        ]
        statements = [
            verify_run_statement(
                json.dumps(each["envelope"]).encode(), self.statement_trust_sets[each["trust_set"]], verify_es256
            )
            for each in case["run_statements"]
        ]
        records = [case_record({"record": name}) for name in case["records"]]
        checked_for = {"organization_id": case["organization_id"], "server": case["server"]}
        found = listed_statement_problems(lists, statements, **checked_for)
        problems = [
            *run_list_chain_problems(lists, compared),
            *found.problems,
            *listed_record_problems(lists, records, **checked_for),
        ]
        # Each check reports a run list of another organization or server, so a problem given twice is one.
        unique = list(dict.fromkeys((problem.reason, problem.problem) for problem in problems))
        return {"problems": [reason for reason, _ in unique], "notes": [note.reason for note in found.notes]}


def checked(cases: ChainCases, trust_sets: TrustSets) -> list[dict[str, Any]]:
    """The cases of ``cases``, after checking that each gives the problems and notes it was written to give."""
    listed = cases.cases()
    wrong = [
        f"{case['name']} gives {found}"
        for case in listed
        if (found := cases.outcome(case, trust_sets)) != {"problems": case["problems"], "notes": case["notes"]}
    ]
    if wrong:
        raise ValueError("\n".join(wrong))
    return listed


def content_digests(documents: Mapping[str, Mapping[str, Any]]) -> dict[str, str]:
    """The content digest of each run list of ``documents``, by month."""
    return {
        month: run_list_content_digest(RunListStatement.model_validate(document))
        for month, document in documents.items()
    }
