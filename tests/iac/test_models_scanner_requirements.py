"""A group of scanners a run requires can be met for every assertion its members are mapped to."""

from __future__ import annotations

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast.document import load_document
from iltero_schemas.models.common.assertion import TechnicalAssertion
from iltero_schemas.models.common.scanners import ScannerRequirement
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_requirements import MAPS_NOTHING, scanner_requirement_problems
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING

ADMIN_POLICY = "ILT.IAC.RESOURCE.AWS.IAM.NO_FULL_ADMIN_POLICY"
ASSERTIONS = [
    TechnicalAssertion.model_validate(load_document(path.read_text(encoding="utf-8")))
    for path in SHIPPED_DOCUMENTS.values()
]


def _problems(*groups: list[str]) -> list[tuple[str, str]]:
    requirements = [ScannerRequirement.model_validate({"any_of": group}) for group in groups]
    return scanner_requirement_problems(requirements, ASSERTIONS, [SHIPPED_MAPPING])


def test_a_group_with_a_member_that_reports_passes_can_be_met() -> None:
    assert _problems(["checkov"]) == []
    assert _problems(["checkov", "trivy"]) == []


def _with_only_trivy_for_the_admin_policy() -> ScannerCheckMapping:
    """The shipped mapping with a Trivy check in place of Checkov's for the one plan starter only scanners decide."""
    document = SHIPPED_MAPPING.model_dump(mode="json", by_alias=True)
    entry = next(each for each in document["spec"]["assertion_mappings"] if each["assertion"]["id"] == ADMIN_POLICY)
    trivy = {"tool": "trivy", "rule_ids": ["AWS-0057"], "tool_version_constraint": ">=0.72,<1"}
    entry["scanner_checks"] = [{**entry["scanner_checks"][0], **trivy}]
    return ScannerCheckMapping.model_validate(document)


def test_a_group_of_only_a_tool_that_reports_only_failures_can_never_give_a_pass_where_scanners_alone_decide() -> None:
    requirements = [ScannerRequirement.model_validate({"any_of": ["trivy"]})]
    mapping = _with_only_trivy_for_the_admin_policy()
    assert scanner_requirement_problems(requirements, ASSERTIONS, [mapping]) == [
        (
            "scanner_requirements.0",
            f"can never give {ADMIN_POLICY} a pass at the plan stage: every scanner of the group that is mapped to it "
            "names resources only when they fail",
        )
    ]


def test_a_tool_that_reports_only_failures_can_meet_a_group_where_the_assertion_has_its_own_condition() -> None:
    """The shipped mapping maps Trivy only to assertions Iltero checks itself, such as RDS.NOT_PUBLIC."""
    assert _problems(["trivy"]) == []
    mapped = {
        entry.assertion.id
        for entry in SHIPPED_MAPPING.spec.assertion_mappings
        for checks in entry.scanner_checks
        if checks.tool == "trivy"
    }
    assert "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC" in mapped and ADMIN_POLICY not in mapped


def test_a_group_none_of_whose_members_is_mapped_to_any_assertion_is_listed() -> None:
    assert scanner_requirement_problems(
        [ScannerRequirement.model_validate({"any_of": ["checkov"]})], ASSERTIONS, []
    ) == [("scanner_requirements.0", MAPS_NOTHING)]


def test_a_group_mapped_only_to_assertions_outside_the_run_requires_nothing_and_is_listed() -> None:
    others = [assertion for assertion in ASSERTIONS if not assertion.metadata.id.startswith("ILT.IAC.RESOURCE")]
    assert scanner_requirement_problems(
        [ScannerRequirement.model_validate({"any_of": ["checkov"]})], others, [SHIPPED_MAPPING]
    ) == [("scanner_requirements.0", MAPS_NOTHING)]
