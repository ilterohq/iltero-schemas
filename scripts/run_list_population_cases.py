"""The audit packages with run lists, for ``sign_run_statement_vectors.py``
(``audit_packages_with_run_lists/cases.json``): each case is the signed statement of an audit package of one period,
the files of it that matter to its runs (the run statements under ``runs/`` and the run lists under ``run-lists/``, as
envelopes), the run lists a reader was given beside it, and what ``package_population`` gives for them: its problems
and notes, the months it checked and those it did not, the runs that have no run statement and the runs still open
after the period.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import asdict
from typing import Any

from audit_package_vector_builders import PACKAGE_ID, listed_files
from es256 import verify_es256
from run_list_chain_cases import ChainCases, without_run
from run_list_vector_builders import SERVER
from run_list_vector_cases import RunListVectors, TrustSets
from run_statement_vector_builders import Signer

from iltero_schemas.audit_package import (
    ReadAuditPackage,
    audit_package_payload,
    envelope,
    packaged_runs,
    record_path,
    run_statement_path,
    verify_audit_package_statement,
)
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.audit_package import AuditPackagePredicate
from iltero_schemas.run_list import RunListError, package_population, verify_run_list
from iltero_schemas.run_list.population import PackagePopulation
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.vector_run_statements import (
    ANOTHER_ORGANIZATION_ID,
    AUDIT_PACKAGE_KEY_ID,
    VECTOR_ORGANIZATION_ID,
)

OCTOBER = "run-lists/2026-10.json"
# A run no run list names, and a run the October run list lists with no run statement because signing failed; the
# package holds a folder with a record for each, and no run statement.
UNLISTED_RUN_WITH_NO_STATEMENT = "7f2a9c14-3b5d-4e86-a1c7-9d0e2b4f6a83"
LISTED_RUN_WITH_NO_STATEMENT = "5e2d9b51-6c83-4fa7-b104-a2d8e3f59c26"
# What a package holds of a run's record when only the run's folder matters: the record is not read.
RECORD_FOLDER_ONLY: dict[str, Any] = {"unit": "root"}
# The package of one month, issued after the run list of that month, the package of two, and one of ten days inside a
# month.
ONE_MONTH = ("2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z", "2026-11-05T00:00:00Z")
TWO_MONTHS = ("2026-10-01T00:00:00Z", "2026-12-01T00:00:00Z", "2026-12-05T00:00:00Z")
# The package of one month, issued before the run list of that month it holds.
ISSUED_BEFORE_ITS_RUN_LIST = ("2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z", "2026-11-02T00:00:00Z")
WITHIN_A_MONTH = ("2026-10-10T00:00:00Z", "2026-10-20T00:00:00Z", "2026-11-05T00:00:00Z")


def population_of(
    case: Mapping[str, Any],
    run_list_trust_sets: TrustSets,
    statement_trust_sets: TrustSets,
    package_trust_sets: TrustSets,
) -> PackagePopulation:
    """What ``package_population`` gives for ``case``, as a reader reads the package's files."""
    verified = ReadAuditPackage(
        verify_audit_package_statement(
            json.dumps(case["package"]).encode(), package_trust_sets["development"], verify_es256
        )
    )
    runs = packaged_runs(verified)
    statements = {
        run.run_id: verify_run_statement(
            json.dumps(case["files"][run.statement_path]).encode(), statement_trust_sets["development"], verify_es256
        )
        for run in runs
        if run.statement_path is not None
    }
    keys = run_list_trust_sets["development"]
    packaged_lists: dict[str, Any] = {}
    for path in sorted(case["files"]):
        if path.startswith("run-lists/"):
            try:
                packaged_lists[path] = verify_run_list(json.dumps(case["files"][path]).encode(), keys, verify_es256)
            except RunListError as error:
                packaged_lists[path] = error
    given = [verify_run_list(json.dumps(each).encode(), keys, verify_es256) for each in case["given_run_lists"]]
    return package_population(verified, runs, statements, packaged_lists, given)


def summary(population: PackagePopulation) -> dict[str, Any]:
    """What a population says, as a case records it."""
    return {
        "problems": [problem.reason for problem in population.problems],
        "problem_sentences": [problem.problem for problem in population.problems],
        "notes": [note.reason for note in population.notes],
        "months_checked": population.months_checked,
        "months_not_checked": [asdict(month) for month in population.months_not_checked],
        "runs_without_a_statement": [asdict(run) for run in population.runs_without_a_statement],
        "runs_open_after_the_period": None
        if population.runs_open_after_the_period is None
        else asdict(population.runs_open_after_the_period),
    }


class PopulationCases:
    """The population cases over the sample chain of run lists."""

    def __init__(self, vectors: RunListVectors, chain: ChainCases, audit_package_signer: Signer) -> None:
        self.vectors, self.chain, self.signer = vectors, chain, audit_package_signer
        self.sample = vectors.statements.envelopes["sample"]
        self.sample_path = run_statement_path(vectors.statements.sample_run_id)

    def package(self, files: Mapping[str, Mapping[str, Any]], period: tuple[str, str, str]) -> dict[str, Any]:
        """The envelope of the audit package statement of ``period`` (its start, its end and when it was issued) that
        lists ``files``, each as canonical JSON."""
        predicate = AuditPackagePredicate.model_validate(
            {
                "package_id": PACKAGE_ID,
                "server": SERVER,
                "organization_id": VECTOR_ORGANIZATION_ID,
                "period_start": period[0],
                "period_end": period[1],
                "issued_at": period[2],
                "replaces": None,
            }
        )
        payload = audit_package_payload(
            listed_files({path: canonical_bytes(dict(signed)) for path, signed in files.items()}), predicate
        ).payload
        signed: dict[str, Any] = json.loads(
            envelope(payload, key_id=AUDIT_PACKAGE_KEY_ID, signature=self.signer.signature(payload))
        )
        return signed

    def case(
        self,
        name: str,
        files: dict[str, dict[str, Any]],
        period: tuple[str, str, str] = ONE_MONTH,
        given: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """A case: the package of ``period`` that lists ``files`` and the run lists given beside it. What it gives is
        added by ``cases``."""
        return {"name": name, "package": self.package(files, period), "files": files, "given_run_lists": given or []}

    def cases(self) -> list[dict[str, Any]]:
        """Every case, each with what ``package_population`` gives (``summary``)."""
        c = self.vectors.chain
        month = self.chain.month
        sample_id = self.vectors.statements.sample_run_id
        another_month = {OCTOBER: c["2026-09"], self.sample_path: self.sample}
        october = {OCTOBER: c["2026-10"]}
        without_sample = month("2026-10", without_run(sample_id))
        another_organization = month(
            "2026-10", lambda d: d["predicate"].update(organization_id=ANOTHER_ORGANIZATION_ID)
        )
        refused = self.vectors.sign(self.vectors.documents["2026-10"], "dev-run-statements")
        return [
            self.case("package_of_one_month_with_its_run_list", {**october, self.sample_path: self.sample}),
            self.case("package_without_a_run_the_run_list_lists_as_ended_with_a_statement", october),
            self.case(
                "package_with_a_run_the_run_list_does_not_list",
                {OCTOBER: without_sample, self.sample_path: self.sample},
            ),
            self.case(
                "package_of_two_months_with_one_run_list", {**october, self.sample_path: self.sample}, TWO_MONTHS
            ),
            self.case(
                "package_of_two_months_with_one_run_list_and_a_run_with_no_run_statement",
                {
                    **october,
                    self.sample_path: self.sample,
                    record_path(UNLISTED_RUN_WITH_NO_STATEMENT, "root"): RECORD_FOLDER_ONLY,
                },
                TWO_MONTHS,
            ),
            self.case(
                "package_of_one_month_with_a_run_folder_for_a_run_no_run_list_lists",
                {
                    **october,
                    self.sample_path: self.sample,
                    record_path(UNLISTED_RUN_WITH_NO_STATEMENT, "root"): RECORD_FOLDER_ONLY,
                },
            ),
            self.case(
                "package_with_a_run_folder_for_a_run_the_run_list_lists_with_no_run_statement",
                {
                    **october,
                    self.sample_path: self.sample,
                    record_path(LISTED_RUN_WITH_NO_STATEMENT, "root"): RECORD_FOLDER_ONLY,
                },
            ),
            self.case(
                "package_of_two_months_with_a_run_list_of_a_month_with_too_many_runs",
                {**october, "run-lists/2026-11.json": c["2026-11"], self.sample_path: self.sample},
                TWO_MONTHS,
            ),
            self.case("package_of_ten_days_inside_a_month", october, WITHIN_A_MONTH),
            self.case(
                "package_holding_a_run_list_issued_after_it",
                {**october, self.sample_path: self.sample},
                ISSUED_BEFORE_ITS_RUN_LIST,
            ),
            self.case(
                "package_and_a_given_run_list_of_another_organization",
                {self.sample_path: self.sample},
                given=[another_organization],
            ),
            self.case("package_with_a_refused_run_list_file", {OCTOBER: refused, self.sample_path: self.sample}),
            self.case("package_with_a_run_list_in_the_file_of_another_month", another_month),
            self.case(
                "package_with_a_run_list_of_another_organization",
                {OCTOBER: another_organization, self.sample_path: self.sample},
            ),
            self.case(
                "package_leaving_out_a_run_list_the_reader_holds", {self.sample_path: self.sample}, given=[c["2026-10"]]
            ),
            self.case(
                "package_and_a_given_run_list_with_different_content",
                {**october, self.sample_path: self.sample},
                given=[month("2026-10", lambda d: d["predicate"]["ledger_head"].update(sequence=3500))],
            ),
        ]

    def checked(
        self, run_list_trust_sets: TrustSets, statement_trust_sets: TrustSets, package_trust_sets: TrustSets
    ) -> list[dict[str, Any]]:
        """The cases, each with what it gives, after checking that its problems are the ones ``EXPECTED`` names."""
        cases = []
        wrong = []
        for case in self.cases():
            found = summary(population_of(case, run_list_trust_sets, statement_trust_sets, package_trust_sets))
            if found["problems"] != EXPECTED[case["name"]]:
                wrong.append(f"{case['name']} gives {found['problems']}")
            cases.append({**case, **found})
        if wrong:
            raise ValueError("\n".join(wrong))
        return cases


# The problems each case was written to give.
EXPECTED: dict[str, list[str]] = {
    "package_of_one_month_with_its_run_list": [],
    "package_without_a_run_the_run_list_lists_as_ended_with_a_statement": ["listed_run_not_packaged"],
    "package_with_a_run_the_run_list_does_not_list": ["packaged_run_not_listed"],
    "package_of_two_months_with_one_run_list": [],
    "package_of_two_months_with_one_run_list_and_a_run_with_no_run_statement": [],
    "package_of_one_month_with_a_run_folder_for_a_run_no_run_list_lists": [],
    "package_with_a_run_folder_for_a_run_the_run_list_lists_with_no_run_statement": [],
    "package_of_two_months_with_a_run_list_of_a_month_with_too_many_runs": [],
    "package_of_ten_days_inside_a_month": [],
    "package_holding_a_run_list_issued_after_it": ["run_list_issued_after_the_package"],
    "package_and_a_given_run_list_of_another_organization": ["run_list_of_another_organization"],
    "package_with_a_refused_run_list_file": ["run_list_file_refused"],
    "package_with_a_run_list_in_the_file_of_another_month": ["run_list_not_its_month"],
    "package_with_a_run_list_of_another_organization": ["run_list_of_another_organization"],
    "package_leaving_out_a_run_list_the_reader_holds": ["run_list_left_out_of_package"],
    "package_and_a_given_run_list_with_different_content": ["two_run_lists_for_one_month"],
}
