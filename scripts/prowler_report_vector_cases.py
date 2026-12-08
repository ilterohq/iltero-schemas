"""The cases of ``scanner_reports/iac/prowler/cases.json``: each one edit of the captured Prowler report.

``refresh_vectors.py`` writes the file from this table and what reading each case gives
(``iltero_schemas.vectors.prowler_report_cases``). A case sets values (``set``), removes values (``remove``) and adds
copies of findings (``copies``); an empty pointer is the whole report. The account an edit names is the one the captured
report holds.
"""

from __future__ import annotations

from typing import Any

from iltero_schemas.vectors.prowler_report_cases import MAPPED_CHECKS, captured_report

_REGION = "us-east-1"
_OTHER_REGION = "eu-west-1"
# The account the captured report names: the placeholder account AWS reserves for documentation.
_ACCOUNT = captured_report()[0]["cloud"]["account"]["uid"]
# What a redaction policy writes where it hid text that was there.
_HIDDEN_TEXT = {"__redacted": True, "reason": "declared_sensitive", "present": True, "type": "string"}
_THREE_TIMES = ("/0/time", "/1/time", "/2/time")
_UNMAPPED_CHECK = "rds_instance_deletion_protection"
_NAMES_AN_ORGANIZATION = {
    "/0/cloud/account/name": "Example account",
    "/0/cloud/org/name": "Example organization",
    "/0/cloud/org/uid": "o-example",
    "/0/cloud/org/ou_name": "Example unit",
    "/0/metadata/tenant_uid": "example-tenant",
}


def _case(
    name: str,
    set_values: dict[str, Any] | None = None,
    remove: list[str] | None = None,
    copies: list[int] | None = None,
    mapped_checks: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "name": name,
        "set": set_values or {},
        "remove": remove or [],
        "copies": copies or [],
        "mapped_checks": MAPPED_CHECKS if mapped_checks is None else mapped_checks,
    }


def _arn(service: str, region: str, account: str, resource: str) -> str:
    return ":".join(["arn", "aws", service, region, account, resource])


def _resource(uid_of: str) -> dict[str, Any]:
    return {"/1/resources/0/uid": uid_of}


CASES: list[dict[str, Any]] = [
    _case("a_report_that_is_not_a_list", {"": {}}),
    _case("a_report_with_no_finding", {"": []}),
    _case("a_finding_that_is_not_an_object", {"/1": "not a finding"}),
    _case("a_finding_of_another_class", {"/0/class_uid": 2005}),
    _case("a_class_that_is_not_a_whole_number", {"/0/class_uid": 2004.0}),
    _case("a_finding_of_another_product", {"/0/metadata/product/uid": "checkov"}),
    _case("findings_of_two_versions", {"/1/metadata/product/version": "5.54.0"}),
    _case("a_finding_with_no_version", remove=["/0/metadata/product/version"]),
    _case("a_version_that_is_an_object", {"/0/metadata/product/version": {"a": 1}}),
    _case("a_version_hidden_by_redaction", {"/0/metadata/product/version": _HIDDEN_TEXT}),
    _case("a_time_that_is_a_list", {"/0/time": [1]}),
    _case("a_time_that_is_an_object", {"/0/time": {"a": 1}}),
    _case("a_time_hidden_by_redaction", {"/0/time": _HIDDEN_TEXT}),
    _case("findings_with_two_times", {"/1/time": 1796418410}),
    _case("a_time_that_is_text", {pointer: "1796418409" for pointer in _THREE_TIMES}),
    _case("a_time_that_is_true", {pointer: True for pointer in _THREE_TIMES}),
    _case("a_time_before_1970", {pointer: -1 for pointer in _THREE_TIMES}),
    _case("a_time_after_the_year_9999", {pointer: 10**13 for pointer in _THREE_TIMES}),
    _case(
        "a_finding_with_two_resources",
        {"/0/resources/-": {"uid": _arn("rds", _REGION, _ACCOUNT, "db:another"), "region": _REGION}},
    ),
    _case("a_finding_with_no_resource", {"/0/resources": []}),
    _case("a_resource_that_is_no_arn", {"/0/resources/0/uid": "runtime-check-vector-fails"}),
    _case("one_check_twice_for_one_resource", copies=[0]),
    _case(
        "a_resource_of_another_region",
        {"/0/resources/0/uid": _arn("rds", "eu-west-1", _ACCOUNT, "db:runtime-check-vector-fails")},
    ),
    _case(
        "a_finding_of_an_unmapped_check_about_a_resource_of_another_region",
        {"/1/metadata/event_code": _UNMAPPED_CHECK} | _resource(_arn("rds", "eu-west-1", _ACCOUNT, "db:other")),
    ),
    _case(
        "a_finding_about_an_account_in_another_region",
        _resource(_arn("s3", "eu-west-1", _ACCOUNT, "account")),
    ),
    _case("a_resource_that_is_empty_text", {"/0/resources/0/uid": ""}),
    _case(
        "a_resource_with_a_control_character",
        {"/0/resources/0/uid": _arn("rds", _REGION, _ACCOUNT, "db:a\u0007b")},
    ),
    _case(
        "a_resource_longer_than_an_arn_may_be",
        {"/0/resources/0/uid": _arn("rds", _REGION, _ACCOUNT, "db:" + "a" * 2048)},
    ),
    _case("a_finding_that_names_no_account", remove=["/0/cloud/account/uid"]),
    _case("a_finding_of_a_check_the_mapping_does_not_name", {"/1/metadata/event_code": _UNMAPPED_CHECK}),
    _case("a_mapping_that_names_none_of_the_checks", mapped_checks=[]),
    _case("a_finding_of_another_cloud", {"/1/cloud/provider": "azure"}),
    _case("a_finding_that_needs_a_person", {"/1/status_code": "MANUAL"}),
    _case("a_finding_muted_by_its_status", {"/1/status": "Suppressed"}),
    _case("a_finding_muted_by_its_status_code_alone", {"/1/status_code": "MUTED"}),
    _case("a_finding_muted_by_its_status_id", {"/1/status_id": 3}),
    _case("a_finding_that_says_nothing_of_its_status", remove=["/1/status", "/1/status_id"]),
    _case("a_finding_whose_status_is_not_one_prowler_writes", {"/1/status": "Other"}),
    _case("a_status_id_that_is_a_decimal", {"/1/status_id": 1.0}),
    _case("a_status_hidden_by_redaction", {"/1/status": _HIDDEN_TEXT}),
    _case("a_status_id_hidden_by_redaction", {"/1/status_id": _HIDDEN_TEXT}),
    _case("a_status_code_hidden_by_redaction", {"/1/status_code": _HIDDEN_TEXT}),
    _case("resources_hidden_by_redaction", {"/1/resources": _HIDDEN_TEXT}),
    _case("a_finding_about_an_account", _resource(_arn("s3", _REGION, _ACCOUNT, "account"))),
    _case(
        "a_failing_finding_about_an_account_in_a_region",
        {"/1/status_code": "FAIL"} | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case(
        "a_failing_finding_about_an_account_with_no_region",
        {"/1/status_code": "FAIL"} | _resource(_arn("iam", "", _ACCOUNT, "root")),
    ),
    _case(
        "a_finding_about_an_account_that_needs_a_person",
        {"/1/status_code": "MANUAL"} | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case(
        "a_failing_finding_about_an_account_of_an_unmapped_check",
        {"/1/status_code": "FAIL", "/1/metadata/event_code": _UNMAPPED_CHECK}
        | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case(
        "a_failing_finding_about_an_account_beside_a_passing_resource_of_another_region",
        {"/1/status_code": "FAIL"}
        | _resource(_arn("s3", _REGION, _ACCOUNT, "account"))
        | {
            "/2/resources/0/region": _OTHER_REGION,
            "/2/resources/0/uid": _arn("rds", _OTHER_REGION, _ACCOUNT, "db:runtime-check-vector-other-region"),
        },
    ),
    _case(
        "a_failing_finding_about_an_account_beside_a_passing_resource_that_names_no_region",
        {"/1/status_code": "FAIL"}
        | _resource(_arn("s3", _REGION, _ACCOUNT, "account"))
        | {"/2/resources/0/uid": _arn("iam", "", _ACCOUNT, "role/runtime-check-vector")},
    ),
    _case(
        "a_failing_finding_about_an_account_beside_a_passing_resource_that_names_no_account",
        {"/1/status_code": "FAIL"}
        | _resource(_arn("s3", _REGION, _ACCOUNT, "account"))
        | {"/2/resources/0/uid": _arn("s3", "", "", "runtime-check-vector-bucket")},
    ),
    _case("a_failing_finding_whose_resource_is_hidden_by_redaction", {"/0/resources/0/uid": _HIDDEN_TEXT}),
    _case(
        "a_finding_about_an_account_whose_outcome_is_hidden_by_redaction",
        {"/1/status_code": _HIDDEN_TEXT} | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case(
        "a_finding_about_an_account_whose_check_is_hidden_by_redaction",
        {"/1/metadata/event_code": _HIDDEN_TEXT} | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case(
        "a_finding_about_an_account_whose_outcome_is_a_word_prowler_never_writes",
        {"/1/status_code": "FAILED"} | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case(
        "a_finding_about_an_account_whose_check_is_not_text",
        {"/1/metadata/event_code": 7} | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case(
        "a_finding_about_an_account_whose_outcome_is_not_text",
        {"/1/status_code": ["FAIL"]} | _resource(_arn("s3", _REGION, _ACCOUNT, "account")),
    ),
    _case("a_finding_of_a_mapped_check_without_its_outcome", remove=["/1/status_code"]),
    _case("a_finding_of_a_mapped_check_without_its_cloud", remove=["/1/cloud"]),
    _case("a_finding_of_a_mapped_check_without_its_resources", remove=["/1/resources"]),
    _case("a_resource_that_only_looks_like_an_account", _resource(_arn("s3", _REGION, _ACCOUNT, "account/bucket"))),
    _case("a_finding_about_an_iam_role", _resource(_arn("iam", "", _ACCOUNT, "role/ci"))),
    _case("a_finding_about_a_log_group", _resource(_arn("logs", _REGION, _ACCOUNT, "log-group:/app"))),
    _case("a_finding_that_names_its_account_and_organization", _NAMES_AN_ORGANIZATION),
]
