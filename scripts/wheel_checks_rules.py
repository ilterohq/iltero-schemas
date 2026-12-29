"""The checks of ``check_wheel_verifies.py`` over the rules a reader applies to a value: canonical bytes and digests,
assertion documents it refuses, what a redaction would still hide, and the findings and exceptions of a vulnerability
scan."""

from __future__ import annotations

from typing import Any

from pydantic import TypeAdapter
from wheel_check_support import NOTES, cases, read_vector, refused_with, require

from iltero_schemas.ast import AssertionSyntaxError, parse
from iltero_schemas.canonical import (
    addresses_named_in_plan,
    canonical_assertion_set_bytes,
    canonical_bytes,
    canonical_change_bytes,
    canonical_keyed_plan_bytes,
    canonical_redacted_plan_bytes,
    change_digest,
    digest,
    keyed_addresses_named_in_plan,
    keyed_given_file_digest,
    keyed_plan_digest,
    redacted_plan_digest_of_kept,
    required_assertion_digest,
)
from iltero_schemas.models.common.redaction import RedactionPolicyDocument
from iltero_schemas.models.image.vulnerability_findings_input import VulnerabilityFindings
from iltero_schemas.redaction.common.git_names import evaluation_input_git_names
from iltero_schemas.redaction.common.policy import policy_from_document
from iltero_schemas.redaction.common.problems import redaction_problems
from iltero_schemas.redaction.iac.evaluation_inputs import (
    evaluation_input_reading,
    evaluation_input_redaction_problems,
)
from iltero_schemas.redaction.iac.sent_documents import document_reading
from iltero_schemas.vectors.evaluation_input_redaction_cases import input_of_case, written_shown_settings
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.run_digest_key import vector_run_digest_key
from iltero_schemas.vectors.vulnerability_exception_cases import case_outcome
from iltero_schemas.vectors.vulnerability_findings_cases import case_part


def _given_file_digest(case: dict[str, str]) -> str:
    return keyed_given_file_digest(case["plain_digest"], vector_run_digest_key())


def _plan_address_digests(case: dict[str, Any]) -> list[str]:
    return keyed_addresses_named_in_plan(case["tool"], case["plan"], vector_run_digest_key())


def check_canonical() -> None:
    """Canonical bytes and digests of values, plans, given files, assertion sets and changes."""
    for path, case in cases("canonical"):
        encoded = canonical_bytes(case["value"])
        require(encoded.decode("utf-8") == case["canonical"] and digest(encoded) == case["digest"], path)
    for path, case in cases("canonical", "refused_cases.json"):
        refused_with(path, case["message"], canonical_bytes, case["value"])
    for path, case in cases("canonical", "plan_digest_cases.json", change_types=("iac",), key="cases"):
        require(canonical_keyed_plan_bytes(case["tool"], case["plan"]).decode("utf-8") == case["keyed_canonical"], path)
        require(
            canonical_redacted_plan_bytes(case["tool"], case["plan"]).decode("utf-8") == case["redacted_canonical"],
            path,
        )
        require(keyed_plan_digest(case["tool"], case["plan"], vector_run_digest_key()) == case["keyed_digest"], path)
        require(redacted_plan_digest_of_kept(case["tool"], case["plan"]) == case["redacted_digest"], path)
    for path, case in cases("canonical", "plan_address_cases.json", change_types=("iac",), key="cases"):
        if "refused" in case:
            refused_with(path, case["refused"], _plan_address_digests, case)
        else:
            require(addresses_named_in_plan(case["tool"], case["plan"]) == case["addresses"], path)
            require(_plan_address_digests(case) == case["keyed_digests"], path)
    for path, case in cases("canonical", "given_file_digest_cases.json", key="cases"):
        if "refused" in case:
            refused_with(path, case["refused"], _given_file_digest, case, exact=False)
        else:
            require(_given_file_digest(case) == case["keyed_digest"], path)
    for path, case in cases("canonical", "assertion_set_cases.json", key="cases"):
        triples = [tuple(triple) for triple in case["assertions"]]
        require(canonical_assertion_set_bytes(triples).decode("utf-8") == case["canonical"], path)
        require(required_assertion_digest(tuple(triple) for triple in case["assertions"]) == case["digest"], path)
    for path, case in cases("canonical", "change_digest_cases.json", key="cases"):
        parts = (case["change_type"], case["unit"], case["environment_key"], case["checked_content"])
        require(canonical_change_bytes(*parts).decode("utf-8") == case["canonical"], path)
        require(change_digest(*parts) == case["digest"], path)


def check_assertions_invalid() -> None:
    """Each assertion document a reader refuses, at the path and with the sentence the vector names."""
    expected = read_vector("assertions_invalid", "expected.json")
    held = (VECTORS / "assertions_invalid").iterdir()
    named = {node.name.removesuffix(".yaml") for node in held if node.name.endswith(".yaml")}
    require(named == set(expected), "assertions_invalid")
    for name, case in expected.items():
        path = f"assertions_invalid/{name}.yaml"
        text = (VECTORS / "assertions_invalid" / f"{name}.yaml").read_text(encoding="utf-8")
        try:
            parse(text)
        except AssertionSyntaxError as refused:
            issue = refused.issues[0]
            require(issue.path == case["path"] and case["message"] in issue.message, path)
        else:
            require(False, path)


def check_redaction_problems() -> None:
    """What a redaction policy would still hide in an already redacted document and in an evaluation input, rule by
    rule."""
    for path, case in cases("redaction_problems", key="cases"):
        marks, anchors, names, shown_settings = document_reading(case["document_name"], case["tool"], case["document"])
        policy = policy_from_document(RedactionPolicyDocument.model_validate(case["policy"]))
        found = redaction_problems(
            policy, case["document"], marks=marks, anchors=anchors, names=names, shown_settings=shown_settings
        )
        shown = [{"path": list(each.path), "at": each.at, "rule": each.rule} for each in found.problems]
        require(shown == case["problems"] and found.count == case["count"], path)
    for path, case in cases("evaluation_input_redaction", key="cases"):
        document = input_of_case(case)
        reading = evaluation_input_reading(document)
        require([list(anchor) for anchor in reading.anchors] == case["anchors"], path)
        require(written_shown_settings(reading.shown_settings) == case["shown_settings"], path)
        require([list(place) for place in evaluation_input_git_names(document)] == case["git_names"], path)
        found = evaluation_input_redaction_problems(RedactionPolicyDocument.model_validate(case["policy"]), document)
        shown = [{"path": list(each.path), "at": each.at, "rule": each.rule} for each in found.problems]
        require(shown == case["problems"] and found.count == case["count"], path)


def check_vulnerability_scans() -> None:
    """The findings part each scan gives, and the failures its exceptions cover."""
    for path, case in cases("vulnerability_findings", key="cases"):
        require(case_part(case) == case["expected"], path)
        require(TypeAdapter(VulnerabilityFindings).validate_python(case["expected"]) is not None, path)
    for path, case in cases("vulnerability_exceptions"):
        require(case_outcome(case) == case["expected"], path)
    NOTES.append(
        "not reproduced, they need the policy evaluator, which the wheel does not hold: "
        "vulnerability_findings/evaluations.json"
    )
