from __future__ import annotations

import base64
import json
from typing import Any, cast

import pytest

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.canonical.common.run_digest_key import (
    GIVEN_FILE_DIGEST_RULE,
    KEYED_PLAN_DIGEST_RULE,
    PLAN_ADDRESS_DIGEST_RULE,
    RunDigestKey,
    keyed_digest,
)
from iltero_schemas.canonical.iac.plan_addresses import (
    PLAN_ADDRESS_READERS,
    addresses_named_in_plan,
    keyed_addresses_named_in_plan,
    keyed_plan_address_digest,
)
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH, MAX_RESOURCES
from iltero_schemas.models.iac.tool_names import IAC_TOOLS
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.run_digest_key import vector_run_digest_key

DOCUMENT: dict[str, Any] = json.loads(
    (VECTORS / "canonical" / "iac" / "plan_address_cases.json").read_text(encoding="utf-8")
)
CASES: list[dict[str, Any]] = DOCUMENT["cases"]
BY_NAME = {case["name"]: case for case in CASES}
KEY = RunDigestKey.from_text("irk_" + base64.urlsafe_b64encode(bytes(32)).decode("ascii").rstrip("="))


def _entry(address: str, mode: str = "managed", **more: object) -> dict[str, object]:
    return {"address": address, "mode": mode, **more}


def _named(plan: dict[str, Any]) -> list[str]:
    return addresses_named_in_plan("terraform", {"format_version": "1.2", **plan})


def test_every_tool_has_a_plan_address_reader() -> None:
    assert set(PLAN_ADDRESS_READERS) == set(IAC_TOOLS)


def test_a_change_of_each_kind_and_a_move_name_their_addresses_in_resource_changes() -> None:
    case = BY_NAME["changes_moves_import_forget"]
    assert _named(case["plan"]) == case["addresses"]
    assert "terraform_data.old_name" in case["addresses"] and "terraform_data.moved_out" in case["addresses"]


def test_a_resource_deleted_outside_the_tool_is_named_in_resource_drift() -> None:
    case = BY_NAME["lost_resources_full"]
    assert _named(case["plan"]) == case["addresses"]
    assert "local_file.lost_and_removed" in case["addresses"]
    assert "local_file.lost_and_removed" not in {r["address"] for r in case["plan"]["resource_changes"]}


def test_a_plan_without_a_refresh_names_the_lost_resources_in_resource_changes() -> None:
    case = BY_NAME["lost_resources_without_refresh"]
    assert "resource_drift" not in case["plan"]
    assert _named(case["plan"]) == case["addresses"]


def test_a_refresh_only_plan_names_only_what_changed_outside_the_tool() -> None:
    case = BY_NAME["refresh_only"]
    assert "resource_changes" not in case["plan"]
    assert _named(case["plan"]) == case["addresses"]
    assert "local_file.kept" not in case["addresses"]


def test_a_plan_made_with_target_names_only_what_it_touches() -> None:
    case = BY_NAME["target_only"]
    assert _named(case["plan"]) == case["addresses"] == ["terraform_data.a"]


def test_a_deposed_object_has_the_address_of_its_current_object_and_is_named_once() -> None:
    case = BY_NAME["deposed_object"]
    assert [entry["address"] for entry in case["plan"]["resource_changes"]] == ["terraform_data.a"] * 2
    assert _named(case["plan"]) == case["addresses"] == ["terraform_data.a"]


def test_data_sources_are_left_out() -> None:
    case = BY_NAME["data_sources_left_out"]
    assert _named(case["plan"]) == case["addresses"]


def test_deferred_changes_and_their_previous_addresses_are_left_out() -> None:
    case = BY_NAME["deferred_changes_left_out"]
    assert _named(case["plan"]) == case["addresses"]


def test_an_absent_section_is_empty() -> None:
    assert _named({}) == []
    assert _named(BY_NAME["absent_sections_are_empty"]["plan"]) == []


def test_an_address_is_named_once_and_the_list_is_sorted_as_text() -> None:
    plan = {
        "resource_changes": [_entry("b.x"), _entry("a.x", previous_address="b.x"), _entry("B.x")],
        "resource_drift": [_entry("a.x")],
    }
    assert _named(plan) == ["B.x", "a.x", "b.x"]


def test_a_plan_that_is_not_an_object_is_refused() -> None:
    with pytest.raises(ValueError, match="JSON object"):
        addresses_named_in_plan("terraform", cast(Any, []))


@pytest.mark.parametrize("section", ["resource_changes", "resource_drift"])
def test_a_section_that_is_not_a_list_is_refused(section: str) -> None:
    with pytest.raises(ValueError, match=f"{section} is not a list"):
        _named({section: {}})


def test_an_entry_that_is_not_an_object_is_refused() -> None:
    with pytest.raises(ValueError, match="is not an object"):
        _named({"resource_changes": ["a.x"]})


@pytest.mark.parametrize("entry", [{"address": "a.x"}, {"address": "a.x", "mode": 1}, {"address": "a.x", "mode": None}])
def test_an_entry_with_no_mode_as_text_is_refused(entry: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="no mode as text"):
        _named({"resource_changes": [entry]})


def test_an_entry_with_a_mode_the_reader_does_not_know_is_refused() -> None:
    with pytest.raises(ValueError, match="neither managed nor data"):
        _named({"resource_changes": [_entry("a.x", "ephemeral")]})


@pytest.mark.parametrize("address", [None, 1, ["a.x"], ""])
def test_a_managed_entry_with_no_address_as_text_is_refused(address: object) -> None:
    with pytest.raises(ValueError, match="an address that is not text"):
        _named({"resource_drift": [{"mode": "managed", "address": address}]})


def test_a_managed_entry_with_no_address_key_is_refused() -> None:
    with pytest.raises(ValueError, match="an address that is not text"):
        _named({"resource_drift": [{"mode": "managed"}]})


@pytest.mark.parametrize("previous", [None, 1, ["a.x"], ""])
def test_a_previous_address_that_is_not_text_is_refused(previous: object) -> None:
    with pytest.raises(ValueError, match="previous address that is not text"):
        _named({"resource_changes": [_entry("a.x", previous_address=previous)]})


def test_a_refusal_never_quotes_an_address() -> None:
    hidden = "aws_s3_bucket.logs_of_the_audit_team"
    with pytest.raises(ValueError) as refused:
        _named({"resource_changes": [_entry(hidden, previous_address=7)]})
    assert hidden not in str(refused.value)


def test_more_than_the_most_resources_a_plan_may_name_is_refused() -> None:
    plan = {"resource_changes": [_entry(f"terraform_data.r{i}") for i in range(MAX_RESOURCES + 1)]}
    with pytest.raises(ValueError, match="more than"):
        _named(plan)


def test_exactly_the_most_resources_a_plan_may_name_is_read() -> None:
    plan = {"resource_changes": [_entry(f"terraform_data.r{i}") for i in range(MAX_RESOURCES)]}
    assert len(_named(plan)) == MAX_RESOURCES


def test_previous_addresses_count_toward_the_limit() -> None:
    assert MAX_RESOURCES % 2 == 0, "the pairs below reach the limit exactly only when it is even"
    entries = [_entry(f"a.r{i}", previous_address=f"b.r{i}") for i in range(MAX_RESOURCES // 2)]
    assert len(_named({"resource_changes": entries})) == MAX_RESOURCES
    entries.append(_entry("a.last", previous_address="b.last"))
    with pytest.raises(ValueError, match="more than"):
        _named({"resource_changes": entries})


def test_an_address_named_twice_counts_once_toward_the_limit() -> None:
    entries = [_entry(f"a.r{i}") for i in range(MAX_RESOURCES)]
    entries.append(_entry("a.r1", previous_address="a.r0"))
    assert len(_named({"resource_changes": entries, "resource_drift": [_entry("a.r2")]})) == MAX_RESOURCES


@pytest.mark.parametrize("format_version", [None, 1.2, "2.0", "", "x1.2"])
def test_a_plan_whose_format_version_is_not_text_starting_with_1_is_refused(format_version: object) -> None:
    plan = {"format_version": format_version, "resource_changes": []}
    with pytest.raises(ValueError, match="format version"):
        addresses_named_in_plan("terraform", plan)


def test_a_plan_with_no_format_version_is_refused() -> None:
    with pytest.raises(ValueError, match="format version"):
        addresses_named_in_plan("terraform", {})


def test_an_address_longer_than_the_most_an_address_may_be_is_refused() -> None:
    long = "a.x[" + "k" * ADDRESS_MAX_LENGTH + "]"
    with pytest.raises(ValueError, match="longer than"):
        _named({"resource_changes": [_entry(long)]})
    with pytest.raises(ValueError, match="longer than"):
        _named({"resource_changes": [_entry("a.x", previous_address=long)]})


def test_an_address_of_the_most_characters_an_address_may_have_is_read() -> None:
    exact = "k" * ADDRESS_MAX_LENGTH
    assert _named({"resource_changes": [_entry(exact)]}) == [exact]


def test_the_vector_file_names_the_rule_the_limits_and_one_worked_address() -> None:
    assert DOCUMENT["rule"] == PLAN_ADDRESS_DIGEST_RULE
    assert DOCUMENT["maximum_addresses"] == MAX_RESOURCES and DOCUMENT["maximum_address_length"] == ADDRESS_MAX_LENGTH
    single = DOCUMENT["single_address"]
    message = {"rule": PLAN_ADDRESS_DIGEST_RULE, "tool": single["tool"], "address": single["address"]}
    assert single["canonical_message"] == canonical_bytes(message).decode("utf-8")
    assert single["keyed_digest"] == keyed_plan_address_digest(
        single["tool"], single["address"], vector_run_digest_key()
    )


def test_an_address_with_quotes_brackets_and_non_ascii_letters_is_named_as_spelled() -> None:
    case = BY_NAME["odd_keys"]
    assert 'terraform_data.m["a\\"b"]' in _named(case["plan"]) and 'terraform_data.m["é ü"]' in case["addresses"]
    assert _named(case["plan"]) == case["addresses"]


def test_a_tool_with_no_reader_is_refused() -> None:
    with pytest.raises(ValueError, match="no plan address reader"):
        addresses_named_in_plan(cast(Any, "other_tool"), {})


def test_an_address_digest_is_made_under_the_address_rule_with_the_tool_and_the_address() -> None:
    expected = keyed_digest(PLAN_ADDRESS_DIGEST_RULE, {"tool": "terraform", "address": "a.x"}, KEY)
    assert keyed_plan_address_digest("terraform", "a.x", KEY) == expected


def test_the_address_rule_name_carries_its_version_and_differs_from_the_other_rules() -> None:
    assert PLAN_ADDRESS_DIGEST_RULE.endswith(".v1")
    assert PLAN_ADDRESS_DIGEST_RULE not in {KEYED_PLAN_DIGEST_RULE, GIVEN_FILE_DIGEST_RULE}


def test_the_digests_are_sorted_after_keying_never_in_address_order() -> None:
    plan = {"format_version": "1.2", "resource_changes": [_entry(f"terraform_data.r{i}") for i in range(20)]}
    digests = keyed_addresses_named_in_plan("terraform", plan, KEY)
    in_address_order = [keyed_plan_address_digest("terraform", a, KEY) for a in _named(plan)]
    assert digests == sorted(digests) and digests != in_address_order


def test_the_digests_of_a_refused_plan_are_refused_too() -> None:
    with pytest.raises(ValueError, match="not a list"):
        keyed_addresses_named_in_plan("terraform", {"format_version": "1.2", "resource_changes": 1}, KEY)


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_the_plan_address_vector_is_reproduced(case: dict[str, Any]) -> None:
    key = vector_run_digest_key()
    if "refused" in case:
        with pytest.raises(ValueError) as refused:
            keyed_addresses_named_in_plan(case["tool"], case["plan"], key)
        assert str(refused.value) == case["refused"]
        return
    assert addresses_named_in_plan(case["tool"], case["plan"]) == case["addresses"]
    assert keyed_addresses_named_in_plan(case["tool"], case["plan"], key) == case["keyed_digests"]
    assert case["keyed_digests"] == sorted(case["keyed_digests"])


def test_the_plan_address_vectors_hold_digested_and_refused_cases() -> None:
    assert {"refused" in case for case in CASES} == {True, False}
