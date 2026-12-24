"""Which resources of a plan configure which, read from the references of the plan's configuration."""

from __future__ import annotations

from typing import Any

from iltero_schemas.models.iac.plan_relations import plan_configures

BUCKET = "aws_s3_bucket.logs"
BLOCK = "aws_s3_bucket_public_access_block.logs"


def _plan(expressions: dict[str, Any]) -> dict[str, Any]:
    return {
        "resource_changes": [{"address": BUCKET, "mode": "managed"}, {"address": BLOCK, "mode": "managed"}],
        "configuration": {
            "root_module": {
                "resources": [
                    {"address": BUCKET, "mode": "managed", "expressions": {}},
                    {"address": BLOCK, "mode": "managed", "expressions": expressions},
                ]
            }
        },
    }


def test_a_resource_whose_argument_refers_to_another_configures_it() -> None:
    assert plan_configures(_plan({"bucket": {"references": [f"{BUCKET}.id", BUCKET]}})) == {BUCKET: [BLOCK]}


def test_a_nested_block_of_arguments_is_read_for_references() -> None:
    assert plan_configures(_plan({"rule": [{"bucket": {"references": [BUCKET]}}]})) == {BUCKET: [BLOCK]}


def test_a_fixed_value_naming_a_resource_in_a_map_written_with_a_key_references_creates_no_relation() -> None:
    literal = {"constant_value": {"references": [BUCKET]}}
    assert plan_configures(_plan({"tags": literal})) == {}
