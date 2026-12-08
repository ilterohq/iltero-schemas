"""The files of the run list vectors, for ``sign_run_statement_vectors.py``: every file it writes for them, by its path
from the vectors folder, as the JSON document it holds. Each case is checked against the contract before it is
returned, so a file that disagrees with it is never written."""

from __future__ import annotations

from typing import Any

from run_list_chain_cases import ChainCases, checked
from run_list_population_cases import PopulationCases
from run_list_vector_builders import IMAGE_RUN_RECORD, SAMPLE_RUN_RECORD, Statements
from run_list_vector_cases import RunListVectors, TrustSets
from run_statement_vector_builders import Signer
from run_statement_vector_reissue_cases import ReissueCases

from iltero_schemas.vectors.vector_run_lists import CHAIN_MONTHS


def run_list_vector_files(
    signers: dict[str, Signer],
    statements: dict[str, dict[str, Any]],
    reissues: ReissueCases,
    run_list_trust_sets: TrustSets,
    statement_trust_sets: TrustSets,
    package_trust_sets: TrustSets,
) -> dict[str, Any]:
    """The documents of the run list vectors by path. ``signers`` holds ``run_list``, ``successor``, ``operator``,
    ``run_statement`` and ``audit_package``; ``statements`` the run statements, by their path from
    ``vectors/run_statements``."""
    held = Statements(statements[SAMPLE_RUN_RECORD], statements[IMAGE_RUN_RECORD])
    vectors = RunListVectors(
        signers["run_list"], signers["successor"], signers["operator"], signers["run_statement"], held
    )
    chain = ChainCases(
        vectors,
        signers["run_statement"],
        statement_trust_sets,
        (reissues.original_envelope, reissues.first_envelope, reissues.second_envelope),
    )
    population = PopulationCases(vectors, chain, signers["audit_package"])
    files: dict[str, Any] = {f"run_lists/{name}": signed for name, signed in vectors.files().items()}
    files["run_lists_valid/cases.json"] = vectors.valid_cases(run_list_trust_sets)
    files["run_lists_invalid/signed_cases.json"] = vectors.invalid_cases(run_list_trust_sets)
    files["run_list_reissues/cases.json"] = vectors.reissue_cases()
    files["run_list_chains/cases.json"] = checked(chain, run_list_trust_sets)
    files["audit_packages_with_run_lists/cases.json"] = population.checked(
        run_list_trust_sets, statement_trust_sets, package_trust_sets
    )
    if len(CHAIN_MONTHS) != len(vectors.chain):
        raise ValueError("the sample chain does not hold a run list for each of its months")
    return files
