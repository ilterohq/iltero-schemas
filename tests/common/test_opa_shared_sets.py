"""Adding to one set never changes another set, in the same evaluation or a later one of the same evaluator process.

Open Policy Agent releases 0.56.0 through 1.23.1 fail this (GHSA-3286-9922-cjp3): a rule that adds to a set (a
``contains`` rule) could add to a set that others share. Compiled assertions have no such rule; a hand-written policy
can.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.opa.output import PolicyAnswer, answers_from_output
from tests.conftest import VECTORS, run_opa

# One rule gives each name a set, and another adds to the set of one name. Only a resource with an approved tag or an
# exemption passes. The first rule's set is what a set operation found, empty for every input here.
FOUND_SET = """package shared_sets

approved[name] := {tag | some tag in input.tags} & {"approved"} if some name in ["resource"]

approved.resource contains "approved" if input.exempt
"""
# The same, with a set the rule writes out for every name. The exemption is another resource's, so no input passes.
WRITTEN_OUT_SET = """package shared_sets

approved[name] := {"owner"} if some name in ["another_resource", "resource"]

approved.another_resource contains "approved" if input.exempt
"""
EVALUATE = """
default status := "fail"

status := "pass" if "resource" in [name | some name, tags in approved; "approved" in tags]

evaluate := [{"subject": null, "status": status, "reason": "", "observations": {}}]
"""
# The head of a rule that adds to a set: a name, the word, and what it adds.
CONTAINS_RULE = re.compile(r"[a-zA-Z_][^#:={]* contains ")
QUERY = "[[i, r] | some i, c in input.contexts; r := data.shared_sets.evaluate with input as c]"
EXEMPT = {"tags": [], "exempt": True}
NOT_EXEMPT = {"tags": [], "exempt": False}


def _statuses(opa: Path, capabilities: Path, policy: Path, contexts: list[dict[str, Any]]) -> list[str]:
    run = run_opa(
        opa,
        *("eval", "--capabilities", str(capabilities), "--data", str(policy), "--stdin-input"),
        *("--format", "json", "--strict-builtin-errors", "--fail", QUERY),
        stdin=json.dumps({"contexts": contexts}),
    )
    assert run.returncode == 0, run.stderr + run.stdout
    answers = answers_from_output(run.stdout.encode("utf-8"), len(contexts))
    assert all(isinstance(answer, PolicyAnswer) for answer in answers), answers
    return [answer.status for answer in answers if isinstance(answer, PolicyAnswer)]


@pytest.mark.parametrize(
    ("rules", "exempt_status"), [(FOUND_SET, "pass"), (WRITTEN_OUT_SET, "fail")], ids=["found_set", "written_out_set"]
)
def test_adding_to_one_set_never_changes_another_set_or_a_later_evaluation(
    opa: Path, capabilities: Path, tmp_path: Path, rules: str, exempt_status: str
) -> None:
    policy = tmp_path / "policy.rego"
    policy.write_text(rules + EVALUATE, encoding="utf-8")
    assert _statuses(opa, capabilities, policy, [NOT_EXEMPT]) == ["fail"]
    assert _statuses(opa, capabilities, policy, [EXEMPT, NOT_EXEMPT]) == [exempt_status, "fail"]


def test_no_compiled_assertion_adds_to_a_set_with_a_contains_rule() -> None:
    modules = sorted((VECTORS / "compiler").glob("*.rego"))
    assert modules
    for module in modules:
        code = module.read_text(encoding="utf-8").splitlines()
        assert not [line for line in code if CONTAINS_RULE.match(line)], module.name
