from __future__ import annotations

from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.ast import parse_document, source_digest
from iltero_schemas.models.common.assertion import (
    ASSERTION_TYPE_FOR_TARGET,
    COMBINATIONS,
    REMEDIATION_MAX_LENGTH,
    VALID_COMBINATIONS,
    AssertionType,
    Stage,
    TargetKind,
    TechnicalAssertion,
    assert_assertion_id,
)
from tests.conftest import positional_id


def _document(**overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "apiVersion": "iltero.com/v1",
        "kind": "TechnicalAssertion",
        "metadata": {"id": "ACME.IAC.RESOURCE.AWS.RDS.ENCRYPTED", "version": "1.0.0", "title": "RDS encrypted"},
        "spec": {
            "change_type": "iac_change",
            "stage": "plan",
            "target": {
                "kind": "resource",
                "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}],
            },
            "assert": {"path": "resource.after.storage_encrypted", "equal": True},
        },
    }
    for key, value in overrides.items():
        section, _, field = key.partition("__")
        if field:
            document[section][field] = value
        else:
            document[section] = value
    if "metadata" not in overrides and "metadata__id" not in overrides and isinstance(document["spec"], dict):
        spec = document["spec"]
        if isinstance(spec.get("target"), dict) and "kind" in spec["target"] and spec["target"].get("resources") != []:
            document["metadata"]["id"] = positional_id(spec.get("change_type"), spec["target"], "ENCRYPTED")
    return document


def _error_locations(document: dict[str, Any]) -> list[str]:
    with pytest.raises(ValidationError) as raised:
        TechnicalAssertion.model_validate(document)
    return [".".join(str(p) for p in e["loc"]) for e in raised.value.errors()]


def test_a_minimal_document_validates_and_type_is_derived() -> None:
    model = TechnicalAssertion.model_validate(_document())
    assert model.spec.derived_type is AssertionType.STATE


def test_every_target_kind_has_a_derived_type() -> None:
    assert set(ASSERTION_TYPE_FOR_TARGET) == set(TargetKind)


@pytest.mark.parametrize("kind", [TargetKind.RESOURCE, TargetKind.ASSURANCE])
def test_a_post_verify_assertion_is_about_the_deployment(kind: TargetKind) -> None:
    target: dict[str, Any] = {"kind": kind.value}
    if kind is TargetKind.RESOURCE:
        target["resources"] = [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}]
    with pytest.raises(ValidationError, match=f"stage 'post_verify' is not valid for target kind '{kind.value}'"):
        TechnicalAssertion.model_validate(_document(spec__stage="post_verify", spec__target=target))


def test_an_assertions_type_is_derived_never_written() -> None:
    document = _document()
    document["spec"]["type"] = "state"
    assert _error_locations(document) == ["spec.type"]


@pytest.mark.parametrize("stage", list(Stage))
@pytest.mark.parametrize("kind", list(TargetKind))
def test_only_listed_stage_and_target_combinations_are_accepted(stage: Stage, kind: TargetKind) -> None:
    target: dict[str, Any] = {"kind": kind.value}
    if kind is TargetKind.RESOURCE:
        target["resources"] = [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}]
    document = _document(spec__stage=stage.value, spec__target=target)
    allowed = (ASSERTION_TYPE_FOR_TARGET[kind], stage, kind) in COMBINATIONS["iac_change"]
    if allowed:
        TechnicalAssertion.model_validate(document)
    else:
        assert _error_locations(document) == ["spec"]


def test_unknown_keys_are_refused_at_every_level() -> None:
    assert _error_locations({**_document(), "registry": {}}) == ["registry"]
    assert _error_locations(_document(metadata__owner="x")) == ["metadata.owner"]
    assert _error_locations(_document(spec__severity="high")) == ["spec.severity"]
    assert _error_locations(_document(spec__target={"kind": "change", "provider": "aws"})) == [
        "spec.target.change.provider"
    ]


def test_provider_and_resource_type_lengths_are_bounded() -> None:
    long_provider = {
        "kind": "resource",
        "resources": [{"tool": "terraform", "provider": "a" * 33, "resource_types": ["a"]}],
    }
    assert _error_locations(_document(spec__target=long_provider)) == ["spec.target.resource.resources.0.provider"]
    long_type = {
        "kind": "resource",
        "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["a" * 129]}],
    }
    assert _error_locations(_document(spec__target=long_type)) == ["spec.target.resource.resources.0.resource_types.0"]
    many = {
        "kind": "resource",
        "resources": [{"tool": "terraform", "provider": "aws", "resource_types": [f"t{i}" for i in range(65)]}],
    }
    assert _error_locations(_document(spec__target=many)) == ["spec.target.resource.resources.0.resource_types"]


@pytest.mark.parametrize("value", ["iltero.io/v2", "v1", ""])
def test_api_version_and_kind_are_fixed(value: str) -> None:
    assert _error_locations({**_document(), "apiVersion": value}) == ["apiVersion"]
    assert _error_locations({**_document(), "kind": value}) == ["kind"]


@pytest.mark.parametrize(
    ("assertion_id", "location"),
    [
        ("ILT", "metadata.id"),
        ("ilt.aws.x", "metadata.id"),
        ("ILT..X", "metadata.id"),
        ("1ILT.X", "metadata.id"),
        ("ILT.X-Y", "metadata.id"),
        ("A" * 129 + ".B", "metadata.id"),
        ("CON.AWS.X", "metadata"),
        ("COM1.X", "metadata"),
        ("NUL.X.Y", "metadata"),
        ("ILT.IAC.RESOURCE.AWS.AUX.X", "metadata"),
        ("ILT.IAC.RESOURCE.AWS.LPT9.X", "metadata"),
        ("ILT.COM9.X", "metadata"),
        ("PROJECT.X.PRN", "metadata"),
    ],
)
def test_id_grammar_and_device_names(assertion_id: str, location: str) -> None:
    assert _error_locations(_document(metadata__id=assertion_id)) == [location]


@pytest.mark.parametrize("version", ["1", "1.0", "v1.0.0", "01.0.0", "1.0.0-rc1", "", "1.0." + "9" * 30])
def test_version_is_a_semantic_version_core(version: str) -> None:
    assert _error_locations(_document(metadata__version=version)) == ["metadata.version"]


@pytest.mark.parametrize("title", ["", "   ", "line\nbreak", "x" * 201])
def test_title_is_a_bounded_single_line(title: str) -> None:
    assert _error_locations(_document(metadata__title=title))[0].startswith("metadata")


def test_remediation_is_optional() -> None:
    assert TechnicalAssertion.model_validate(_document()).metadata.remediation is None
    remediation = "Set storage_encrypted to true."
    document = _document(metadata__remediation=remediation)
    assert TechnicalAssertion.model_validate(document).metadata.remediation == remediation


@pytest.mark.parametrize(
    "remediation", ["", "   ", "line\nbreak", "zero\u200bwidth", "x" * (REMEDIATION_MAX_LENGTH + 1)]
)
def test_remediation_is_a_bounded_single_line(remediation: str) -> None:
    assert _error_locations(_document(metadata__remediation=remediation))[0].startswith("metadata")


def test_remediation_is_left_out_rather_than_null() -> None:
    assert _error_locations(_document(metadata__remediation=None)) == ["metadata"]


def test_remediation_is_not_part_of_the_ast() -> None:
    plain = parse_document(_document())
    with_remediation = parse_document(_document(metadata__remediation="Set storage_encrypted to true."))
    assert source_digest(plain) == source_digest(with_remediation)


def test_resource_target_needs_provider_and_unique_types() -> None:
    assert _error_locations(_document(spec__target={"kind": "resource", "resource_types": ["a"]}))
    assert _error_locations(
        _document(
            spec__target={
                "kind": "resource",
                "resources": [{"tool": "terraform", "provider": "aws", "resource_types": []}],
            }
        )
    )
    assert _error_locations(
        _document(
            spec__target={
                "kind": "resource",
                "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["a", "a"]}],
            }
        )
    )
    assert _error_locations(
        _document(
            spec__target={
                "kind": "resource",
                "resources": [{"tool": "terraform", "provider": "AWS", "resource_types": ["a"]}],
            }
        )
    )
    assert _error_locations(
        _document(
            spec__target={
                "kind": "resource",
                "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["Aws-x"]}],
            }
        )
    )


def test_a_resource_target_names_a_known_iac_tool() -> None:
    selector = {"provider": "aws", "resource_types": ["aws_db_instance"]}
    without = {"kind": "resource", "resources": [selector]}
    assert _error_locations(_document(spec__target=without)) == ["spec.target.resource.resources.0.tool"]
    unknown = {"kind": "resource", "resources": [{**selector, "tool": "pulumi"}]}
    assert _error_locations(_document(spec__target=unknown)) == ["spec.target.resource.resources.0.tool"]


@pytest.mark.parametrize("resource_type", ["AWS::S3::Bucket", "aws_db_instance\n"], ids=["another tool's", "newline"])
def test_resource_types_follow_the_rule_of_the_tool_the_target_names(resource_type: str) -> None:
    target = {
        "kind": "resource",
        "resources": [{"tool": "terraform", "provider": "aws", "resource_types": [resource_type]}],
    }
    assert _error_locations(_document(spec__target=target)) == ["spec.target.resource.resources.0"]


def test_target_kind_is_closed() -> None:
    assert _error_locations(_document(spec__target={"kind": "policy"})) == ["spec.target"]


def test_models_are_immutable() -> None:
    model = TechnicalAssertion.model_validate(_document())
    with pytest.raises(ValidationError):
        model.metadata.id = "X.Y"


def test_a_kind_selector_names_kinds_its_provider_lists() -> None:
    target = {"kind": "change", "resources": [{"provider": "aws", "categories": ["kms_key", "iam_policy"]}]}
    TechnicalAssertion.model_validate(_document(spec__stage="pre_deploy", spec__target=target))
    for selector, location in (
        ({"provider": "aws", "categories": ["warp_drive"]}, "spec.target.change.resources.0"),
        ({"provider": "acme", "categories": ["thing"]}, "spec.target.change.resources.0"),
        ({"provider": "aws", "categories": ["kms_key", "kms_key"]}, "spec.target.change.resources.0"),
    ):
        document = _document(spec__stage="pre_deploy", spec__target={"kind": "change", "resources": [selector]})
        assert _error_locations(document) == [location]


def test_a_resource_target_names_exactly_one_selector() -> None:
    selector = {"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}
    for resources in ([], [selector, selector]):
        target = {"kind": "resource", "resources": resources}
        assert _error_locations(_document(spec__target=target)) == ["spec.target.resource.resources"]


def test_an_assurance_target_names_no_resources() -> None:
    target = {"kind": "assurance", "resources": [{"provider": "aws", "categories": ["rds_instance"]}]}
    assert _error_locations(_document(spec__stage="runtime", spec__target=target)) == ["spec.target.assurance"]


def test_a_resource_target_names_its_tools_types_and_a_change_target_names_categories() -> None:
    categories = {"kind": "resource", "resources": [{"provider": "aws", "categories": ["rds_instance"]}]}
    assert "spec.target.resource.resources.0.categories" in _error_locations(_document(spec__target=categories))
    tool = {
        "kind": "change",
        "resources": [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_kms_key"]}],
    }
    document = _document(spec__stage="pre_deploy", spec__target=tool)
    assert "spec.target.change.resources.0.tool" in _error_locations(document)


def test_a_scoped_target_has_a_change_to_scope() -> None:
    target = {"kind": "deployment", "resources": [{"provider": "aws", "categories": ["rds_instance"]}]}
    TechnicalAssertion.model_validate(_document(spec__stage="post_deploy", spec__target=target))
    assert _error_locations(_document(spec__stage="post_verify", spec__target=target)) == ["spec"]


def test_a_provider_short_name_may_hold_a_hyphen() -> None:
    selector = {"tool": "terraform", "provider": "google-beta", "resource_types": ["google_compute_instance"]}
    TechnicalAssertion.model_validate(_document(spec__target={"kind": "resource", "resources": [selector]}))
    for provider in ("-aws", "Aws", "hashicorp/aws"):
        target = {"kind": "resource", "resources": [{**selector, "provider": provider}]}
        assert _error_locations(_document(spec__target=target)) == ["spec.target.resource.resources.0.provider"]


def test_an_assertion_says_which_change_type_it_is_about() -> None:
    document = _document()
    del document["spec"]["change_type"]
    with pytest.raises(
        ValidationError, match="change_type is missing: give iac_change or image_release, or null for an assertion"
    ):
        TechnicalAssertion.model_validate(document)
    with pytest.raises(ValidationError, match="Input should be 'iac_change' or 'image_release'"):
        TechnicalAssertion.model_validate(_document(spec__change_type="database_migration"))


def test_an_assertion_about_any_change_is_checked_against_what_every_change_type_allows() -> None:
    assert COMBINATIONS["iac_change"] | COMBINATIONS["image_release"] == VALID_COMBINATIONS
    assert TechnicalAssertion.model_validate(_document(spec__change_type=None)).spec.change_type is None


@pytest.mark.parametrize("stage", list(Stage))
@pytest.mark.parametrize("kind", list(TargetKind))
def test_an_image_release_assertion_targets_the_artifact_then_the_change_and_its_deployment(
    stage: Stage, kind: TargetKind
) -> None:
    target: dict[str, Any] = {"kind": kind.value}
    if kind is TargetKind.RESOURCE:
        target["resources"] = [{"tool": "terraform", "provider": "aws", "resource_types": ["aws_db_instance"]}]
    document = _document(spec__change_type="image_release", spec__stage=stage.value, spec__target=target)
    allowed = {
        (Stage.PLAN, TargetKind.ARTIFACT),
        (Stage.PRE_DEPLOY, TargetKind.CHANGE),
        (Stage.POST_DEPLOY, TargetKind.DEPLOYMENT),
        (Stage.POST_VERIFY, TargetKind.DEPLOYMENT),
    }
    if (stage, kind) in allowed:
        assert TechnicalAssertion.model_validate(document).spec.derived_type is AssertionType.PROCESS
    else:
        assert _error_locations(document) == ["spec"]


def test_an_artifact_target_names_no_resources() -> None:
    target = {"kind": "artifact", "resources": [{"provider": "aws", "categories": ["rds_instance"]}]}
    document = _document(spec__change_type="image_release", spec__stage="plan", spec__target=target)
    with pytest.raises(ValidationError, match="an artifact target names no resources"):
        TechnicalAssertion.model_validate(document)


def test_the_change_type_is_part_of_the_assertions_source_digest() -> None:
    about_any_change = parse_document(_document(spec__change_type=None))
    assert about_any_change.change_type is None
    assert source_digest(about_any_change) != source_digest(parse_document(_document()))


@pytest.mark.parametrize("change_type", ["image_release", None])
def test_only_an_infrastructure_assertion_scopes_its_target_by_resources(change_type: str | None) -> None:
    target = {"kind": "change", "resources": [{"provider": "aws", "categories": ["rds_instance"]}]}
    document = _document(spec__change_type=change_type, spec__stage="pre_deploy", spec__target=target)
    with pytest.raises(ValidationError, match="names resources only in an assertion about an iac_change"):
        TechnicalAssertion.model_validate(document)


def test_a_kind_selector_for_a_provider_with_no_kinds_names_the_providers_that_have_them() -> None:
    selector = {"provider": "acme", "categories": ["thing"]}
    document = _document(spec__stage="pre_deploy", spec__target={"kind": "change", "resources": [selector]})
    with pytest.raises(ValidationError, match="resource categories a selector can name: aws") as e:
        TechnicalAssertion.model_validate(document)
    assert "acme" not in str(e.value)


def test_an_assertion_id_is_upper_case_segments_joined_by_dots() -> None:
    assert assert_assertion_id("ACME.IAC.RESOURCE.AWS.RDS.ENCRYPTED") == "ACME.IAC.RESOURCE.AWS.RDS.ENCRYPTED"
    for value in ("acme.rds", "ACME", "ACME." + "X" * 200):
        with pytest.raises(ValueError, match="upper-case segments joined by dots") as refused:
            assert_assertion_id(value)
        assert value not in str(refused.value)
