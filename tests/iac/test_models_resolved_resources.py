"""The resources a runtime check's resolutions give, indexed once (``models.iac.resolved_resources``)."""

from __future__ import annotations

from iltero_schemas.models.common.assertion import ResourceTarget, ToolSelector
from iltero_schemas.models.iac.resolved_resources import ResolvedResources
from iltero_schemas.models.iac.runtime_resolutions import RuntimeResolution, selected_resolutions, typed_resolutions
from tests.conftest import ACCOUNT, REGION, arn

DATABASE = "aws_db_instance"
BUCKET = "aws_s3_bucket"
# The types of the resolutions below, in the order of the files: the two types alternate, with a third type last.
TYPES = [DATABASE, BUCKET, DATABASE, BUCKET, DATABASE, "aws_kms_key"]


def _resolution(number: int, resource_type: str) -> RuntimeResolution:
    return RuntimeResolution.model_validate(
        {
            "identity": {
                "provider": "aws",
                "scheme": "aws_arn",
                "value": arn("rds", REGION, ACCOUNT, f"db:resource-{number:07d}"),
            },
            "resolution": {
                "outcome": "matched_by_identifier",
                "tool": "terraform",
                "unit": "root",
                "address": f"{resource_type}.resource_{number}",
                "bound_by_run": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "bound_at": "2026-11-25T10:00:00.000Z",
            },
        }
    )


def _target(*resource_types: str) -> ResourceTarget:
    selector = ToolSelector(tool="terraform", provider="aws", resource_types=list(resource_types))
    return ResourceTarget(kind="resource", resources=[selector])


def _resources() -> ResolvedResources:
    return ResolvedResources([_resolution(number, each) for number, each in enumerate(TYPES)])


def test_the_resources_a_target_selects_come_in_the_order_of_the_files() -> None:
    resources = _resources()
    groups = resources.selected_groups(_target(DATABASE, BUCKET))
    assert len(groups) == 2
    assert list(resources.in_order(groups)) == [0, 1, 2, 3, 4]
    assert list(resources.in_order(resources.selected_groups(_target(BUCKET)))) == [1, 3]
    assert resources.selected_groups(_target("aws_lambda_function")) == []


def test_the_count_a_target_selects_is_the_sum_of_its_groups() -> None:
    resources = _resources()
    databases = resources.selected_groups(_target(DATABASE))
    buckets = resources.selected_groups(_target(BUCKET))
    assert resources.count_selected(databases) == 3
    assert resources.count_selected(buckets) == 2
    assert resources.count_selected([*databases, *buckets]) == 5
    assert resources.count_selected([]) == 0


def test_a_resource_is_found_by_its_cloud_identity() -> None:
    resources = _resources()
    found = resources.resolution_at(3)
    assert resources.place_of(found.identity.scheme, found.identity.value) == 3
    assert resources.place_of(found.identity.scheme, "not a name any resource has") is None
    assert resources.place_of("another_scheme", found.identity.value) is None
    assert len(resources) == len(TYPES)
    assert resources.group_at(0) == resources.group_at(2) != resources.group_at(1)


def test_the_resources_the_kept_helpers_select_are_those_the_index_walks() -> None:
    resolutions = [_resolution(number, each) for number, each in enumerate(TYPES)]
    resources = ResolvedResources(resolutions)
    typed = typed_resolutions(resolutions)
    for target in (
        _target(DATABASE),
        _target(BUCKET, DATABASE),
        _target("aws_kms_key"),
        _target("aws_lambda_function"),
    ):
        walked = [resources.resolution_at(place) for place in resources.in_order(resources.selected_groups(target))]
        assert selected_resolutions(target, typed) == walked
