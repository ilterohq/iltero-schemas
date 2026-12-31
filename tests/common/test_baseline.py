"""The record and identity vectors and the Terraform tests, frozen as a baseline.

``tests/baseline`` holds the record and identity vectors and their cases as they
were before the record's shape began to change for other kinds of change. A
shape change since then is declared in ``CHANGED``, so the vectors may differ from
the baseline only by what it lists. Each evaluator's status counts, added to every
coverage since, are checked against the record's events and then set aside. The Terraform tests are listed in
``terraform_tests.txt``: every test there still exists, so none is lost in a refactor.
"""

from __future__ import annotations

import copy
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.canonical import (
    CANONICALIZATION,
    REDACTED_PLAN_DIGEST_VERSIONS,
    canonical_bytes,
    change_digest,
    digest,
    record_uuid,
)
from iltero_schemas.categories.common.shipped import RESOURCE_CATEGORIES_DIGEST
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.events_file import EVENTS_FILE_KIND
from iltero_schemas.models.common.redaction import path_order
from iltero_schemas.models.common.stage_counts import evaluator_status_counts
from iltero_schemas.opa import INPUT_BYTES_PER_PROCESS, OPA_RELEASE_PIN
from iltero_schemas.opa.capabilities import CAPABILITIES_DIGEST
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY as BUILT_IN
from iltero_schemas.redaction.common.value_change import paired_before
from tests.conftest import ROOT, VECTORS
from tests.records import UNKNOWN
from tests.register_order import list_register_in_order

BASELINE = ROOT / "tests" / "baseline"
# The record's fields moved into its change, the body of the record's activity, which names that activity.
MOVED_INTO_CHANGE = ("plan", "deployment", "identity", "drift_check")
ACTIVITY = "iac_change"
# Each field added to a document or given another value since the baseline: (folder, JSON Pointer of the field, the
# value it has now). Pointers name a field where it is now.
CHANGED: list[tuple[str, str, Any]] = [
    ("identities", "/sources/read_from", "state_file"),
    ("identities", "/sources/plan/digest_version", "redacted-1"),
    # A run the tool opened names the state by the digest of the state as the record's redaction policy leaves it, here
    # that of the captured state raw_states/iac/apply_create.json under the built-in policy.
    ("identities", "/sources/state/digest", "sha256:11ff8faaf41206f43d9cbdc9ecaa1c3b82d1ac2efcf10893b9660ba86cbb7e29"),
    ("identities", "/sources/state/digest_version", "redacted-1"),
    ("records", "/change/identity/sources/read_from", "state_file"),
    ("records", "/change/drift_check", None),
    # The re-plan check the apply job made, which only a run that applies in a later job names.
    ("records", "/change/replan_check", None),
    # The categories the record's resources were given, named by their digest, since a later release may add to them.
    ("records", "/change/plan/resource_categories_digest", RESOURCE_CATEGORIES_DIGEST),
    # A run the tool opened leaves out the pre-deploy stage as needing the server.
    ("records", "/expected_stages", ["plan", "post_deploy", "post_verify"]),
    ("records", "/out_of_scope", [{"stage": "pre_deploy", "reason": "needs_the_server", "declared_in": None}]),
    ("records", "/stages/plan/commit_review", None),
    # The assertions a stage loaded that its activity does not evaluate: none in a run of an infrastructure change.
    ("records", "/stages/plan/excluded_assertions", []),
    ("records", "/stages/plan/values_known_after_deployment", "block"),
    ("records", "/stages/plan/postponed_checks", None),
    ("records", "/stages/plan/resource_redaction", None),
    # The exceptions the server served a stage, which a run the tool opened never applies.
    ("records", "/stages/plan/served_exceptions", None),
    # The details of the apply job, which only an infrastructure change's pre-deploy stage keeps.
    ("records", "/stages/plan/apply_job_details", None),
    # The failed checks served exceptions cover in full: none in a run the tool opened.
    ("records", "/stages/plan/coverage/failed_checks_excepted", 0),
    # The changes of local_run_on_placeholders alone (the other baseline records are written by the CLI): the check of
    # RDS storage encryption also reads what a new replica or restored instance leaves unknown. Its run id is the one
    # its own plan digest gives, and its events name it.
    ("records", "/run/id", "4ead5138-3abd-5d8d-b5b3-9f07ad2840e4"),
    ("records", "/metadata/uuid", "59513f58-9f81-52fb-9f0b-73ba8be57054"),
    *[("records", f"/events/{n}/provenance/run/id", "4ead5138-3abd-5d8d-b5b3-9f07ad2840e4") for n in range(5)],
    ("records", "/coverage/assertions_evaluated", 5),
    (
        "records",
        "/coverage/assertions_required/required_assertion_digest",
        "sha256:1430ddf49581a9945b2cce1e430e4909ac83e363228c218422c7f6150134fc4a",
    ),
    ("records", "/coverage/gaps", []),
    ("records", "/coverage/status_counts/not_evaluated", 0),
    ("records", "/coverage/status_counts/pass", 4),
    (
        "records",
        "/events/3/assertion/digest",
        "sha256:b09dab08fc3f4202e94ab1ff293e12ff29c7f95c71189d44c230f371cae94b61",
    ),
    # The production instance class check refuses only the burstable classes db.t3.micro and db.t3.small, so it keeps
    # one condition where the baseline's check held four.
    (
        "records",
        "/events/2/evaluation/observations/predicates",
        [
            {
                "actual": None,
                "clause": "when",
                "expected": True,
                "index": 0,
                "op": "equal",
                "path": "organization_scope.environment.production",
                "status": "unknown",
            },
            {
                "actual": "db.t3.micro",
                "clause": "assert",
                "expected": ["db.t3.micro", "db.t3.small"],
                "index": 1,
                "op": "not_in",
                "path": "resource.after.instance_class",
                "status": "false",
            },
        ],
    ),
    (
        "records",
        "/events/3/evaluation/observations",
        {
            "predicates": [
                {
                    "actual": True,
                    "clause": "assert",
                    "expected": True,
                    "index": 0,
                    "op": "equal",
                    "path": "resource.after.storage_encrypted",
                    "status": "true",
                },
                {
                    "actual": None,
                    "clause": "assert",
                    "expected": None,
                    "index": 1,
                    "op": "equal",
                    "path": "resource.after.replicate_source_db",
                    "status": "true",
                },
                {
                    "actual": [],
                    "clause": "assert",
                    "expected": None,
                    "index": 2,
                    "matched": 0,
                    "op": "exists",
                    "path": "resource.after.restore_to_point_in_time",
                    "status": "false",
                },
                {
                    "actual": None,
                    "clause": "assert",
                    "expected": None,
                    "index": 3,
                    "op": "not_equal",
                    "path": "resource.after.resource_id",
                    "status": "unknown",
                },
            ],
            "unknown": None,
            "when": None,
        },
    ),
    ("records", "/events/3/evaluation/policy_reason", "assert: true"),
    ("records", "/events/3/evaluation/status", "pass"),
    ("records", "/events/3/evaluation/status_reason", None),
    (
        "records",
        "/events/3/provenance/assertion_source_digest",
        "sha256:bb3e11b8d4b4ac7c94c766769848638cd0d5780ae4fef4b1a68ddc7073008a3f",
    ),
    (
        "records",
        "/events/3/provenance/bundle",
        {
            "content_digest": None,
            "key_id": None,
            "kind": "local_bundle",
            "tarball_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        },
    ),
    (
        "records",
        "/events/3/provenance/compiled_digest",
        "sha256:37423f913b767bbb5290524dca25745d5c89646aff3268a5fbdb4fc308a9e3bf",
    ),
    (
        "records",
        "/events/3/provenance/evaluator",
        {
            "digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "engine": "opa",
            "limits": {
                "capabilities_digest": "sha256:72fdc193eea528be1e97b57a10fd5e7f7af788d2286d06d9cce37727fe35abc2",
                "evaluations_per_process": 64,
                "input_bytes_per_process": 16777216,
                "max_output_bytes": 1054720,
                "memory_limit": {"bytes": 536870912, "enforced": False, "kind": "none"},
                "platform": "linux-x86_64",
                "timeout_seconds": 60,
            },
            "version": "1.23.2",
        },
    ),
    # The pinned OPA release the evaluator runs, named by every event it decided and by the stage.
    *(("records", f"/events/{index}/provenance/evaluator/version", OPA_RELEASE_PIN.version) for index in (0, 1, 2, 4)),
    # The size of the inputs one evaluator process is given, which each evaluation's limits name.
    *(
        ("records", f"/events/{index}/provenance/evaluator/limits/input_bytes_per_process", INPUT_BYTES_PER_PROCESS)
        for index in (0, 1, 2, 4)
    ),
    ("records", "/stages/plan/execution/evaluator/version", OPA_RELEASE_PIN.version),
    # The list of engine functions a policy may call gained two, which changed every compiled module. Its file now also
    # names the hosts the evaluator may fetch from (none). Both changed its digest.
    *(
        ("records", f"/events/{index}/provenance/evaluator/limits/capabilities_digest", CAPABILITIES_DIGEST)
        for index in (0, 1, 2, 4)
    ),
    ("records", "/stages/plan/execution/bundle/capabilities_digest", CAPABILITIES_DIGEST),
    ("records", "/evidence_refs/12/digest", "sha256:8e54c38266b525572df9bdad8f5a7fe7849e32011e08ffb9d47433a29e29f4fb"),
    ("records", "/evidence_refs/12/size_bytes", 2147),
    ("records", "/evidence_refs/11/digest", "sha256:37423f913b767bbb5290524dca25745d5c89646aff3268a5fbdb4fc308a9e3bf"),
    ("records", "/evidence_refs/11/size_bytes", 18835),
    ("records", "/evidence_refs/10/digest", "sha256:ce45845c577d32ebf8c0bc16fe84cc84ef811b04be1fb003fc577b550e09aba8"),
    ("records", "/evidence_refs/10/size_bytes", 1510),
    ("records", "/evidence_refs/16/digest", "sha256:3c260b7adeee01d69825a4f2f5ec4d6cf7b3e8d8482269759930cd20b2c787b7"),
    ("records", "/evidence_refs/16/size_bytes", 5182),
    ("records", "/evidence_refs/22/digest", "sha256:9c26ce5ea30e37f4e45a1fd21e71855fafa557cfdb18b40a5706006fe9b85cec"),
    ("records", "/evidence_refs/22/size_bytes", 11960),
    (
        "records",
        "/stages/plan/assertions/digest",
        "sha256:3c260b7adeee01d69825a4f2f5ec4d6cf7b3e8d8482269759930cd20b2c787b7",
    ),
    ("records", "/stages/plan/coverage/assertions_evaluated", 5),
    (
        "records",
        "/stages/plan/coverage/assertions_required/required_assertion_digest",
        "sha256:afa4e467b390c7911f466679406d20c7f240435079533ad1974a8be8c5066166",
    ),
    ("records", "/stages/plan/coverage/gaps", []),
    ("records", "/stages/plan/coverage/status_counts/not_evaluated", 0),
    ("records", "/stages/plan/coverage/status_counts/pass", 4),
    (
        "records",
        "/stages/plan/events/digest",
        "sha256:9c26ce5ea30e37f4e45a1fd21e71855fafa557cfdb18b40a5706006fe9b85cec",
    ),
    (
        "records",
        "/evidence_status",
        {
            "reasons": [
                {
                    "detail": "upstream inputs replaced with placeholders: 1",
                    "reason": "upstream_state_unavailable",
                    "stage": "plan",
                }
            ],
            "value": "has_gaps",
        },
    ),
    (
        "records",
        "/stages/plan/evidence_status",
        {
            "reasons": [
                {
                    "detail": "upstream inputs replaced with placeholders: 1",
                    "reason": "upstream_state_unavailable",
                    "stage": None,
                }
            ],
            "value": "has_gaps",
        },
    ),
    ("records", "/coverage/failed_checks_excepted", 0),
    (
        "records",
        "/units_file/units",
        [
            {"name": "network", "directory": "network", "depends_on": []},
            {"name": "app", "directory": "app", "depends_on": ["network"]},
        ],
    ),
    # A record writes out the redaction policy its stages ran.
    ("records", "/redaction_policy", BUILT_IN.document().model_dump(mode="json")),
    # A record names where its project sits in the repository.
    ("records", "/subject/project_directory", "."),
    # And the git tree of its project directory at the commit.
    ("records", "/subject/project_tree", {"id": "7e3d5a1000000000000000000000000000000000"}),
    # Who opened the run is a value of the run, no longer of the record's governance: here the tool on its own.
    ("records", "/run/opened_by", "local"),
    # A stage names the signing keys file it checked its bundle against: none for a stage that loads the project's own
    # assertions.
    ("records", "/stages/plan/execution/bundle/signing_keys_file_digest", None),
    # The checks a stage before the deployment stops on in advisory mode: for a local run of an infrastructure change,
    # the checks of its apply job and the re-plan check.
    (
        "records",
        "/stages/plan/checks_enforced_in_advisory_mode",
        [
            "ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_CHECK",
            "ILT.IAC.CHANGE.CONTENT.CHECKED_PLAN_IS_RUN_PLAN",
            "ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES",
            "ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES",
            "ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES",
            "ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT",
        ],
    ),
]
# What a record no longer says about itself, which is now the verifier's or the server's to say: its trust level, that
# it determines no compliance, who opened its run (now ``run.opened_by``), how it is bound together, and how long it is
# kept; and, of each file it cites, where it is stored and until when.
REMOVED_RECORD_KEYS = (
    "trust_level",
    "compliance_determination",
    "governance",
    "integrity",
    "expires_at",
    "retention_class",
    "retention_reason",
)
# Who wrote the record, a value the record kept in its metadata.
REMOVED_METADATA_KEYS = ("issuer",)
REMOVED_EVIDENCE_REF_KEYS = ("storage_uri", "retention_until")
# A baseline case's pointer, by the one it names now: who opened the run moved from the record's governance to its run.
MOVED_POINTERS = {"/governance/run_opened_by": "/run/opened_by"}
# Each refusal message or problem reworded since the baseline, by its old wording.
REWORDED = {
    "is not the version of the terraform plan digest rule": (
        "a plan digest that is not keyed names the version of the terraform redacted plan digest rule"
    ),
    "every stage and every redacted evidence file name the same redaction policy": (
        "every stage and every redacted evidence file name the redaction policy the record writes out, by its digest"
    ),
    "every event names the plan the record evaluated": "every event names the content the record's change checked",
    "does not match plan.complete and plan.applyable": "does not match change.plan.complete and change.plan.applyable",
    "not the digest of the change's units": "not the digest of the change type, unit, environment and plan",
    "lists an approval of another change": (
        "lists approval apr_0001 of another change: another change type, unit, environment or checked content"
    ),
    "a resource is bound or unresolved, never both": "a resource is resolved or unresolved, never both",
    "every binding names the tool that wrote the state it was read from": (
        "every resolved identity names the tool that wrote the state it was read from"
    ),
    "every binding belongs to the unit": "every resolved identity belongs to the unit",
    "bindings and unresolved are sorted": "resolved and unresolved are sorted",
    "no two entries of bindings name": "no two entries of resolved name",
    "a binding is named exactly when": "a scanner checks entry is named exactly when",
    "exactly when the server issued the run": "exactly when the server opened the run",
    "assurance_status": "evidence_status",
}
# The verdict words each exit code a baseline verdict holds stood for.
VERDICT_WORDS: dict[int, tuple[str, str | None]] = {
    0: ("met", None),
    1: ("not_met", None),
    3: ("undecided", None),
    4: ("incomplete", "evaluator_failed"),
    6: ("incomplete", "not_evaluated"),
}
# The verdicts a failed check now decides, which an undecided check decided at the baseline, by vector and by stage or
# record.
REORDERED_VERDICTS: dict[str, dict[str, str | tuple[str, str]]] = {
    "local_run.json": {"plan": "not_met", "record": "not_met"},
    "local_run_declared_units.json": {"plan": "not_met", "record": "not_met"},
}
# The baseline cases whose evidence status named one reason where it now lists every reason that holds.
LISTED_REASONS_CASES = frozenset({"plan_incomplete_on_placeholders_names_the_plan"})
# A reference time states its value and source only: the word for how far it could be trusted, and the time window a
# timestamp authority gave, are gone.
REMOVED_TIME_KEYS = ("trust", "time_window")
# Whether every expected stage has reported, once named ``complete``.
ALL_REPORTED = "all_expected_stages_reported"
# Names changed since the baseline so each says what it is: a key renamed in every document (old name: new name),
# a value renamed wherever it appears, and the run's origin, which said who opened the run a second time.
RENAMED_KEYS = {
    "assertions_expected": "assertions_required",
    "assurance_status": "evidence_status",
    "binding_set": "scanner_check_mapping",
    # A project's scanner check mapping is named by its path in the project, not only its file name.
    "file_name": "file_path",
    "results_binding_unverified": "results_scanner_version_not_allowed",
    "verified_resource_types": "supported_resource_types",
}
RENAMED_VALUES = {
    "complete": "whole",
    "incomplete": "has_gaps",
    "locally_derived": "project_files",
    "binding_unverified": "scanner_version_not_allowed",
}
# Every document now has the one apiVersion and names itself by its kind, by the apiVersion it had.
RENAMED_DOCUMENTS = {
    "iltero.io/car/v1": "ChangeAssuranceRecord",
    "iltero.io/identity-bindings/v1": "ResourceIdentities",
}
# The fixed values each document now keeps in its metadata, by its kind.
METADATA_FIELDS = {"ChangeAssuranceRecord": ("uuid", "issuer"), "ResourceIdentities": ("generator",)}
RENAMED_VECTORS = {"identity_bindings.json": "resource_identities.json"}
# A subject's resolution, removed since the baseline: its identities say whether the cloud knows it.
REMOVED_SUBJECT_KEY = "resolution"
# Each problem's location moved since the baseline, by its old location.
MOVED_PROBLEMS = {"drift_check.change_digest": "change.drift_check.change_digest"}
# Cases removed since the baseline: the change no longer names a unit of its own.
REMOVED_CASES = {
    "change_of_another_unit",
    # No reference time comes from a timestamp authority, so none carries a time window.
    "record_with_a_time_window_on_clock_time",
    "record_with_a_reversed_time_window",
    # A reference time states its source only, so no clock time can claim more trust.
    "record_of_a_local_run_with_attested_clock_time",
    # A project's scanner check mapping is named by its path in the project, so a path is no longer refused.
    "binding_set_file_named_by_its_path",
    # A record of a run the server opened now builds on the record the Iltero CLI wrote of such a run, which already
    # names the server's bundle, so this case is record_of_a_run_the_server_opened.
    "record_of_a_run_the_server_opened_from_a_served_bundle",
    # A record names neither who wrote it nor its trust level, nor that it determines no compliance: a verifier says
    # how far a record can be trusted, and a record never establishes compliance with a framework.
    "record_issued_by_the_server",
    "record_with_a_verified_issuer",
    "record_trust_level_above_self_attested",
    "record_with_a_compliance_determination",
}
# Cases rebuilt since the baseline, each still a case: a stage lists approvals only when its results read values from
# the server, so an approval of another change is now listed in the record of a run the server opened; and a stage's
# required set describes its events, so a pre-deploy stage the case added with no event requires nothing.
REBUILT_CASES = {
    "evaluator_error_on_an_incomplete_plan_names_the_error",
    "plan_flag_gap_in_a_later_stage",
    "approval_of_another_change",
    "pre_deploy_stage_of_a_forged_change_digest",
    # A declared unit names its directory, so the case's unit names one and still leaves out its dependencies.
    "units_file_unit_named_without_its_dependencies",
    # A record of a run the server opened now builds on the record the Iltero CLI wrote of such a run.
    "record_of_a_run_the_server_opened",
    "record_says_the_server_opened_a_run_without_pins",
}
# What a case of a run the server opened sets since the baseline so its plan stage applies the exceptions served to it:
# their copy and the failed results they cover, the server's time, and the copy's entry of the register.
SERVED_EXCEPTIONS_POINTERS = frozenset(
    {"/stages/plan/served_exceptions", "/stages/plan/reference_time/source", "/evidence_refs/-"}
)
# Cases renamed since the baseline, by their old name: the word "evaluated" became "checked".
RENAMED_CASES: dict[str, str] = {
    "served_assertion_evaluated_over_a_local_bundle": "served_assertion_checked_over_a_local_bundle",
}
# Where the baseline's cases added a stage, its events file: a stage now names an entry of the record's register, so
# such a stage names the plan stage's events file and assertion index, and redacts the parts the pre-deploy stage reads.
ADDED_STAGE_EVENTS = "units/root/pre_deploy/events.json"
# Terraform test modules renamed since the baseline, by their old name, and the tests removed with what they tested.
RENAMED_MODULES = {
    "tests/test_models_change.py": "tests/common/test_models_units_file.py",
    # The modules of one change type moved into its folder.
    "tests/test_models_iac.py": "tests/iac/test_models_tool_names.py",
    "tests/test_models_deployment.py": "tests/iac/test_models_deployment.py",
    "tests/test_models_identity.py": "tests/iac/test_models_resource_identities.py",
    "tests/test_models_tools_terraform.py": "tests/iac/test_models_tools_terraform.py",
    "tests/test_models_tools_variants.py": "tests/iac/test_models_tools_variants.py",
}
# Terraform tests moved to another module with the code they test, by their name: combining stages into a record's
# coverage moved to its own module.
# The tests of what every change type shares live in this folder of ``tests/``.
COMMON_TESTS = "common"
RECORD_COVERAGE_TESTS = "tests/common/test_models_record_coverage.py"
# The tests of a stage's verdict and evidence status moved to their own module.
COVERAGE_VERDICT_TESTS = "tests/common/test_models_coverage_verdicts.py"
# The tests of an event's status reasons moved to their own module.
EVENT_STATUS_REASON_TESTS = "tests/common/test_models_event_status_reasons.py"
# The tests of which stages a record expects, and why it leaves the others out, moved to their own module.
STAGE_SCOPE_TESTS = "tests/common/test_models_stage_scope.py"
# The tests of the approvals a stage keeps moved to the module of the parts only the server holds.
SERVER_HELD_PARTS_TESTS = "tests/common/test_models_stage_server_held_parts.py"
MOVED_TESTS = {
    "test_the_status_order_ranks_every_status_once": "tests/common/test_models_event_reasons.py",
    "test_a_stage_lists_no_approval_of_another_run_and_each_once": SERVER_HELD_PARTS_TESTS,
    "test_a_stage_lists_the_approvals_its_checks_read_of_its_change_or_run": SERVER_HELD_PARTS_TESTS,
    "test_an_approval_of_another_change_is_an_integrity_problem": SERVER_HELD_PARTS_TESTS,
    "test_a_forged_change_digest_is_reported_with_every_digest_bound_to_the_change": SERVER_HELD_PARTS_TESTS,
    "test_only_a_stage_whose_input_carries_approvals_lists_them": SERVER_HELD_PARTS_TESTS,
    "test_a_reason_outside_its_status_is_refused": EVENT_STATUS_REASON_TESTS,
    "test_every_listed_reason_is_accepted_for_its_status": EVENT_STATUS_REASON_TESTS,
    "test_policy_statuses_are_the_four_the_output_contract_allows": EVENT_STATUS_REASON_TESTS,
    "test_a_stage_verdict_is_the_code_its_counts_give": COVERAGE_VERDICT_TESTS,
    "test_an_error_marks_a_stage_incomplete_and_a_clean_run_complete": COVERAGE_VERDICT_TESTS,
    "test_a_record_counts_the_resources_of_its_one_plan_stage_first": RECORD_COVERAGE_TESTS,
    "test_a_record_is_incomplete_when_any_stage_is_and_says_which": RECORD_COVERAGE_TESTS,
    "test_a_record_lists_a_bounded_number_of_placeholders_across_its_stages": RECORD_COVERAGE_TESTS,
    "test_a_set_pinned_in_part_is_derived_locally": RECORD_COVERAGE_TESTS,
    "test_a_stage_gap_that_names_a_stage_is_refused": RECORD_COVERAGE_TESTS,
    "test_a_stages_placeholders_name_no_stage": RECORD_COVERAGE_TESTS,
    "test_an_assertion_counted_by_two_stages_is_refused": RECORD_COVERAGE_TESTS,
    "test_an_evaluator_error_in_a_later_stage_names_the_records_reason": RECORD_COVERAGE_TESTS,
    "test_combining_names_the_stage_of_each_placeholder": RECORD_COVERAGE_TESTS,
    "test_one_stage_is_its_own_record_by_precedence": RECORD_COVERAGE_TESTS,
    "test_the_assertion_set_of_several_stages_is_named_by_each_stages_own": RECORD_COVERAGE_TESTS,
    "test_the_first_incomplete_stage_is_named_even_without_a_detail": RECORD_COVERAGE_TESTS,
    "test_the_plans_reason_leads_a_later_stages_placeholders_and_yields_to_its_error": RECORD_COVERAGE_TESTS,
    "test_the_verdict_is_the_stage_verdict_that_wins_by_precedence": RECORD_COVERAGE_TESTS,
    "test_truncated_and_sampled_carry_over_from_any_stage": RECORD_COVERAGE_TESTS,
    "test_two_stages_add_up_and_keep_the_plans_resources_in_scope": RECORD_COVERAGE_TESTS,
    "test_a_record_always_expects_its_post_deploy_stage": STAGE_SCOPE_TESTS,
    "test_a_stage_left_out_says_why_in_a_way_that_holds": STAGE_SCOPE_TESTS,
    "test_the_file_that_leaves_a_stage_out_is_inside_the_project": STAGE_SCOPE_TESTS,
    # Checked for every scanner, tool and cloud provider, not only for the tools.
    "test_no_neutral_model_imports_one_tools_module": "tests/common/test_product_modules.py",
}
RENAMED_TESTS = {
    # A record package keeps each file by its digest, so two entries of one digest may name one path.
    "test_the_evidence_register_names_each_file_once": (
        "test_the_evidence_register_names_each_file_by_one_digest_and_each_entry_once"
    ),
    # A redaction report's paths are lists of keys and indexes, and a project's kept paths are exempted.
    "test_a_redaction_report_is_bounded_and_its_allowed_reasons_are_plain_text": (
        "test_a_redaction_report_is_bounded_and_its_exemption_reasons_are_plain_text"
    ),
    "test_a_redaction_report_keeps_paths_and_allowed_reasons_as_written": (
        "test_a_redaction_report_keeps_each_key_of_a_path_as_written"
    ),
    # A reference time states its value and source only: no trust word, no timestamp authority or time window.
    "test_a_reference_time_claims_no_more_than_its_source": "test_a_reference_time_states_its_value_and_source_only",
    "test_a_stage_that_read_placeholders_is_incomplete_and_keeps_its_verdict": (
        "test_a_stage_that_read_placeholders_has_evidence_gaps_and_keeps_its_verdict"
    ),
    "test_a_plan_that_does_not_say_it_is_complete_makes_its_stage_incomplete_and_keeps_its_verdict": (
        "test_a_plan_that_does_not_say_it_is_complete_gives_its_stage_evidence_gaps_and_keeps_its_verdict"
    ),
    "test_a_plan_that_cannot_be_applied_leaves_its_stage_complete": (
        "test_a_plan_that_cannot_be_applied_leaves_its_stages_evidence_whole"
    ),
    "test_the_first_incomplete_stage_is_named_even_without_a_detail": (
        "test_a_record_lists_every_reason_of_every_stage_by_reason_then_stage"
    ),
    # A verdict is a word, no longer an exit code, and the evidence status says whole or has gaps.
    "test_a_stage_verdict_is_the_code_its_counts_give": "test_a_stage_verdict_is_the_one_its_counts_give",
    "test_an_error_marks_a_stage_incomplete_and_a_clean_run_complete": (
        "test_an_error_gives_a_stage_evidence_gaps_and_a_clean_run_whole_evidence"
    ),
    "test_a_record_is_incomplete_when_any_stage_is_and_says_which": (
        "test_a_records_evidence_has_gaps_when_any_stages_has_and_says_which"
    ),
    "test_only_a_stage_whose_input_carries_approvals_lists_them": (
        "test_only_a_stage_whose_input_carries_approvals_keeps_them_or_the_unknown_marker"
    ),
    "test_every_event_names_the_plan_the_record_evaluated": (
        "test_every_event_names_the_content_the_records_change_checked"
    ),
    "test_a_resource_only_the_cloud_knows_is_a_subject_only_after_deployment": (
        "test_a_resource_only_the_cloud_knows_is_a_subject_only_at_runtime"
    ),
    "test_a_record_of_a_run_the_tool_opened_counts_its_checks_as_locally_derived": (
        "test_a_record_of_a_run_the_tool_opened_counts_its_checks_from_the_projects_files"
    ),
    "test_invalid_identity_document_is_rejected": "test_invalid_resource_identities_document_is_rejected",
    "test_valid_identity_document_case_is_accepted": "test_valid_resource_identities_document_case_is_accepted",
    # The required set each stage's events give is now checked by the record itself.
    "test_a_record_vector_lists_the_shipped_assertion_files_and_the_set_its_events_owed": (
        "test_a_record_vector_lists_the_shipped_assertion_files"
    ),
    "test_valid_record_case_is_accepted": "test_valid_record_case_is_accepted_and_written_as_the_model_dumps_it",
    # The evaluator binding set is now the scanner check mapping.
    "test_a_binding_set_file_is_named_without_its_directories": (
        "test_a_scanner_check_mapping_file_is_named_by_its_path_in_the_project"
    ),
    "test_a_binding_set_must_say_where_it_came_from": "test_a_scanner_check_mapping_must_say_where_it_came_from",
    "test_a_binding_set_read_from_a_file_names_it": "test_a_scanner_check_mapping_read_from_a_file_names_it",
    "test_no_neutral_model_imports_one_tools_module": "test_no_shared_module_imports_one_products_module",
}
REMOVED_TESTS = {
    # A record names neither its trust level nor who wrote it: a verifier says how far a record can be trusted.
    "tests/test_models_provenance.py::test_a_record_of_a_run_the_server_opened_is_self_attested_like_any_other",
    "tests/test_models_provenance.py::test_no_record_names_the_server_as_its_issuer_or_a_verified_issuer",
    # A project's configuration no longer leaves out an infrastructure change's approval gate: only the environment's
    # policy does.
    "tests/test_models_stages.py::test_a_record_that_leaves_the_approval_gate_out_names_the_file_that_says_so",
    # No reference time comes from a timestamp authority, so none carries a time window.
    "tests/test_models_context.py::test_a_timestamp_authority_time_carries_its_time_window",
    "tests/test_models_context.py::test_a_timestamp_authority_time_lies_inside_its_time_window",
    "tests/test_canonical_digests.py::test_the_change_digest_ignores_the_order_units_are_given_in",
    "tests/test_canonical_digests.py::test_a_change_of_no_units_has_no_digest",
    "tests/test_models_change.py::test_a_change_always_names_its_digest",
    "tests/test_models_change.py::test_a_change_names_one_unit_with_its_plan_digest",
    # A stage no longer counts single scanner results: each verdict from them is an event of the stage.
    "tests/test_models_car.py::test_a_scanner_block_whose_counts_do_not_add_up_is_refused",
    # A verdict carries no exit code, so no precedence of exit codes is left to test.
    "tests/test_models_coverage.py::test_the_precedence_names_every_exit_code_once",
    # A run the tool opened has no pre-deploy stage; the rule that it has no values from the server is tested on an
    # image deploy's pre-deploy stage instead.
    "tests/test_models_stages.py::test_an_offline_record_has_no_values_from_the_server",
}
# The starter assertions gained ``spec.change_type`` and were renamed and reworded, so each digest of theirs the
# baseline cites, and each digest of a set of them, maps to its value now; ``sizes`` gives the size of each retained
# file now.
STARTER_DIGESTS: dict[str, Any] = json.loads((BASELINE / "starter_assertion_digests.json").read_text(encoding="utf-8"))
# The redaction policy changed since the baseline, and every record names the built-in policy it now writes out.
REDACTION_POLICY_DIGESTS = {"sha256:c4c31aefa1c7afa3e0e539d237ea7e58fa719d28f42541f9218fcaadc5e9983b": BUILT_IN.digest}
# Plan digests are keyed per run since the baseline: in a run the tool opened, each is the digest of the redacted plan,
# under the redacted rule's version. The baseline's records of such runs keep no redacted plan the vectors ship, so each
# names an illustrative digest, mapped here from the one it named.
PLAN_DIGESTS_NOW = {
    "sha256:8d36fac3ad34960b42f0dec045de153882ad04198fc9b9683e713089f920d761": (
        "sha256:bc8e5bb8b5ae02f757db62aa2f38c562b7c5ed6e8086e5dd9dfb2f38a1791157"
    )
}
REDACTED_VERSION = REDACTED_PLAN_DIGEST_VERSIONS["terraform"]
# The size of the redaction policy's file a record keeps, which is the policy's canonical JSON.
REDACTION_POLICY_BYTES = len(canonical_bytes(BUILT_IN.as_dict()))
# Reasons for hiding a value renamed since the baseline, so none names a tool.
RENAMED_REDACTION_REASONS = {"terraform_sensitive": "declared_sensitive", "outside_the_reading": "field_not_read"}
# Records the Iltero CLI's writer now writes, kept as it wrote them rather than edited by hand: they are compared with
# no baseline, and the cases of each still refuse it for the reason they did.
WRITTEN_BY_THE_CLI = {"local_run.json", "local_run_declared_units.json"}
DOCUMENT_FOLDERS = ("records", "identities")
# The baseline is older than the image change types: its records and their cases are now those of the IaC change type,
# in that type's subfolder of their folder.
BASELINE_CHANGE_TYPE = "iac"
# Each folder of cases, by the folder of the documents its cases name.
BASELINE_CASE_FOLDERS = {
    "records_invalid": "records",
    "records_valid": "records",
    "records_integrity_failed": "records",
    "identities_invalid": "identities",
    "identities_valid": "identities",
}
EVENTS_FILE = {"apiVersion": API_VERSION, "kind": EVENTS_FILE_KIND}
UNITS = "/units_file/units"


def _read(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _with_activity(value: Any) -> Any:
    """``value`` with every event's evaluation naming the activity it belongs to."""
    if isinstance(value, list):
        return [_with_activity(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: (
            {"activity": ACTIVITY, **_with_activity(item)}
            if key == "evaluation" and isinstance(item, dict) and "status" in item
            else _with_activity(item)
        )
        for key, item in value.items()
    }


def _checked_content(value: Any) -> Any:
    """``value`` with every event's ``plan_digest`` named ``checked_content``, in the checked content's shape."""
    if isinstance(value, list):
        return [_checked_content(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        ("checked_content" if key == "plan_digest" and isinstance(item, dict) else key): (
            {"kind": "plan", "digest": item["value"], "digest_version": item["version"], "tool": item["tool"]}
            if key == "plan_digest" and isinstance(item, dict)
            else _checked_content(item)
        )
        for key, item in value.items()
    }


def _with_redacted_versions(value: Any) -> Any:
    """``value`` with every plan digest's ``digest_version`` the version of the redacted rule it now follows."""
    if isinstance(value, list):
        return [_with_redacted_versions(item) for item in value]
    if not isinstance(value, dict):
        return value
    return {
        key: REDACTED_VERSION if key == "digest_version" and item == "1" else _with_redacted_versions(item)
        for key, item in value.items()
    }


def _new_change_digest(document: dict[str, Any]) -> dict[str, str]:
    """The baseline record's change digest, mapped to the one the change type, unit, environment and checked content
    now give it."""
    plan = _with_redacted_versions(
        {key: document["plan"][key] for key in ("digest", "digest_version", "tool")} | {"kind": "plan"}
    )
    plan["digest"] = PLAN_DIGESTS_NOW.get(plan["digest"], plan["digest"])
    return {
        document["change"]["digest"]: change_digest(
            ACTIVITY, document["unit"], document["subject"]["environment"], plan
        )
    }


# Every starter assertion was renamed to the positional id form. Most kept their check word, the last segment of their
# id; the ones whose word changed since the baseline are listed, the baseline's word on the left and the new one on the
# right.
REWORDED_CHECK_WORDS = {"BACKUP_RETENTION": "BACKUPS_KEPT_7_DAYS", "PRODUCTION_BASELINE": "PRODUCTION_INSTANCE_CLASS"}
STARTER_IDS = {assertion_id.rsplit(".", 1)[1]: assertion_id for assertion_id in SHIPPED_DOCUMENTS}
STARTER_IDS |= {old: STARTER_IDS[new] for old, new in REWORDED_CHECK_WORDS.items()}
_OLD_STARTER_ID = re.compile(r"\bILT\.[A-Z0-9_]+\.(?:[A-Z0-9_]+\.)?([A-Z0-9_]+)\b")


def _renamed_ids(text: str) -> str:
    """``text`` with every starter assertion id the baseline names written as it is now."""

    def renamed(match: re.Match[str]) -> str:
        new = STARTER_IDS.get(match.group(1))
        return new if new is not None and match.group(0) not in STARTER_IDS.values() else match.group(0)

    return _OLD_STARTER_ID.sub(renamed, text)


def _renamed(value: Any, key: str | None = None) -> Any:
    """``value`` with every key and value named as it is now: the event's scanner checks entry, the identity document's
    resolved list, no run origin and no subject resolution."""
    if isinstance(value, list):
        return [_renamed(item, key) for item in value]
    if isinstance(value, str):
        return _renamed_ids(RENAMED_VALUES.get(value, value))
    if not isinstance(value, dict):
        return value
    renamed: dict[str, Any] = {}
    for field, item in value.items():
        if field == "origin" and key == "run":
            continue
        if field in REMOVED_TIME_KEYS and key == "reference_time":
            continue
        if field == REMOVED_SUBJECT_KEY and "identities" in value:
            continue
        if field == "apiVersion" and item in RENAMED_DOCUMENTS:
            renamed |= {"apiVersion": API_VERSION, "kind": RENAMED_DOCUMENTS[item]}
            continue
        new = _renamed_ids(str(RENAMED_KEYS.get(field, field)))
        if field == "complete" and key is None:
            new = ALL_REPORTED
        if field == "binding" and key == "provenance":
            new = "scanner_checks"
        if field == "bindings" and "unresolved" in value:
            new = "resolved"
        renamed[new] = _renamed(item, new)
    # A declared unit names its directory, in the vectors the one of its own name.
    if set(renamed) == {"name", "depends_on"}:
        renamed = {"name": renamed["name"], "directory": renamed["name"], "depends_on": renamed["depends_on"]}
    fields = METADATA_FIELDS.get(renamed.get("kind", ""), ())
    if fields and "metadata" not in renamed:
        renamed["metadata"] = {field: renamed.pop(field) for field in fields}
    return renamed


def _renamed_pointer(pointer: str, vector: str) -> str:
    if pointer == "/complete":
        return f"/{ALL_REPORTED}"
    for old, new in RENAMED_KEYS.items():
        pointer = pointer.replace(f"/{old}", f"/{new}")
    pointer = pointer.replace("/provenance/binding", "/provenance/scanner_checks")
    kind = "ResourceIdentities" if "identit" in vector else "ChangeAssuranceRecord"
    for field in METADATA_FIELDS[kind]:
        if pointer == f"/{field}" or pointer.startswith(f"/{field}/"):
            pointer = f"/metadata{pointer}"
    return pointer.replace("/bindings", "/resolved") if "identit" in vector or "/identity/" in pointer else pointer


def _replaced(value: Any, digests: dict[str, str]) -> Any:
    """``value`` with each digest in ``digests`` replaced by the one it maps to."""
    if isinstance(value, str):
        return digests.get(value, value)
    if isinstance(value, list):
        return [_replaced(item, digests) for item in value]
    if isinstance(value, dict):
        return {key: _replaced(item, digests) for key, item in value.items()}
    return value


# A failed condition's reason names its comparison plainly since the baseline:
# "assert: false; predicate 0 is false: P op" became "assert: false; P op is false".
_OLD_REASON = re.compile(r"^assert: false; predicate \d+ is false: (.+) ([a-z_]+)$")


def _reworded_reason(reason: str | None) -> str | None:
    match = _OLD_REASON.match(reason) if reason is not None else None
    return f"assert: false; {match.group(1)} {match.group(2)} is false" if match else reason


def _segments(text: str) -> list[str | int]:
    """A path written ``a.b[0]`` as the list of its keys and indexes; the baseline's paths hold no dotted key."""
    segments: list[str | int] = []
    for part in text.split("."):
        name, _, rest = part.partition("[")
        segments.append(name)
        segments.extend(int(index) for index in re.findall(r"\[(\d+)\]", "[" + rest if rest else ""))
    return segments


def _reshaped_report(report: dict[str, Any]) -> None:
    """A baseline redaction report as a report is written now: paths as lists, in path order, the reasons renamed,
    and the paths a project kept listed as exempted."""
    for listed in ("redacted", "allowed"):
        for entry in report[listed]:
            entry["path"] = _segments(entry["path"])
            entry["reason"] = RENAMED_REDACTION_REASONS.get(entry["reason"], entry["reason"])
    report["redacted"].sort(key=lambda entry: (path_order(entry["path"]), entry["reason"]))
    # Each entry of the report of what the plan stage observed names its value change: under a resource change's
    # after, unknown, as no baseline report hides the paired path under before; null elsewhere.
    observed = report["input"]["kind"] == "observation"
    for entry in report["redacted"]:
        paired = paired_before(tuple(entry["path"])) if observed else None
        entry["value_change"] = None if paired is None else "unknown"
    report["exempted"] = sorted(report.pop("allowed"), key=lambda entry: (path_order(entry["path"]), entry["reason"]))
    report["unknown"] = sorted((_segments(path) for path in report["unknown"]), key=path_order)


def _in_the_contract_order(moved: dict[str, Any]) -> None:
    """The record's events in the order the contract now lists them (by stage, then assertion id, version, document
    digest, subject key and evaluator), and its input documents in the order of the events that name them."""
    stage_order = list(moved["stages"])
    moved["events"].sort(
        key=lambda event: (
            stage_order.index(event["evaluation"]["stage"]),
            event["assertion"]["id"],
            event["assertion"]["version"],
            event["assertion"]["digest"],
            event["subject"]["key"] or "",
            (event["provenance"]["evaluator"] or {"engine": "none"})["engine"],
        )
    )
    first: dict[str, int] = {}
    for position, event in enumerate(moved["events"]):
        first.setdefault(event["provenance"]["input_digest"], position)
    slots = [
        i for i, ref in enumerate(moved["evidence_refs"]) if "/contexts/" in ref["path"] and ref["digest"] in first
    ]
    named = sorted((moved["evidence_refs"][i] for i in slots), key=lambda ref: first[ref["digest"]])
    for slot, ref in zip(slots, named, strict=True):
        moved["evidence_refs"][slot] = ref


PUBLIC_ACCESS_BLOCKED = "ILT.IAC.RESOURCE.AWS.S3.PUBLIC_ACCESS_BLOCKED"


def _with_the_clause_on_other_blocks(predicates: list[dict[str, Any]]) -> None:
    """The check now also looks for another block of the bucket that leaves a setting off; a bucket that passes has
    none, so its one-clause trace gains a clause that matched nothing."""
    (block,) = predicates
    assert block["status"] == "true"
    predicates.append({**block, "index": 1, "matched": 0, "status": "false"})


def _moved_record(document: dict[str, Any], name: str) -> dict[str, Any]:
    """The baseline record ``name`` in the change-type envelope, with the change digest the new rule gives and every
    value bound to it, and each stage's events file digested from its events."""
    digests = STARTER_DIGESTS["digests"] | REDACTION_POLICY_DIGESTS | PLAN_DIGESTS_NOW | _new_change_digest(document)
    moved: dict[str, Any] = _with_redacted_versions(
        _renamed(_replaced(_with_activity(_checked_content(document)), digests))
    )
    for ref in moved["evidence_refs"]:
        ref["size_bytes"] = STARTER_DIGESTS["sizes"].get(ref["digest"], ref["size_bytes"])
        if ref["digest"] == BUILT_IN.digest:
            ref["size_bytes"] = REDACTION_POLICY_BYTES
    for record in moved["stages"].values():
        _reshaped_report(record["redaction"])
    for key in REMOVED_RECORD_KEYS:
        del moved[key]
    for key in REMOVED_METADATA_KEYS:
        del moved["metadata"][key]
    for ref in moved["evidence_refs"]:
        for key in REMOVED_EVIDENCE_REF_KEYS:
            del ref[key]
    moved["change"] = {
        "activity": ACTIVITY,
        "digest": moved["change"]["digest"],
        **{key: moved.pop(key, None) for key in MOVED_INTO_CHANGE},
    }
    _with_plan_observation(moved, name)
    for event in moved["events"]:
        event["evaluation"]["policy_reason"] = _reworded_reason(event["evaluation"]["policy_reason"])
        if event["assertion"]["id"] == PUBLIC_ACCESS_BLOCKED and event["evaluation"]["observations"]:
            _with_the_clause_on_other_blocks(event["evaluation"]["observations"]["predicates"])
    _in_the_contract_order(moved)
    for stage, record in moved["stages"].items():
        events = [event for event in moved["events"] if event["evaluation"]["stage"] == stage]
        data = canonical_bytes({**EVENTS_FILE, "events": events})
        for ref in moved["evidence_refs"]:
            if ref["path"] == record["events"]["path"]:
                # An events file is canonical JSON, and its entry now says so.
                ref.update(digest=digest(data), size_bytes=len(data), canonicalization=CANONICALIZATION)
        record["events"]["digest"] = digest(data)
    # A record's id is now derived from its run and unit.
    moved["metadata"]["uuid"] = record_uuid(moved["run"]["id"], moved["unit"])
    # A record's environment is now its name and whether its policy treats it as production, which a run the tool
    # opened cannot know.
    environment = moved["subject"]["environment"]
    if isinstance(environment, str):
        moved["subject"]["environment"] = {"name": environment, "production": dict(UNKNOWN)}
    # It also names the pipeline definitions the environment allows, which a run the tool opened cannot know either.
    environment = moved["subject"]["environment"]
    if isinstance(environment, dict) and "allowed_pipeline_definitions" not in environment:
        environment["allowed_pipeline_definitions"] = dict(UNKNOWN)
    # A register is listed in order of its entries' paths; the baseline listed it in the order its writer wrote.
    list_register_in_order(moved)
    return moved


def _verdict_words(verdict: dict[str, Any]) -> dict[str, Any]:
    """A baseline verdict in the verdict words its exit code stood for."""
    value, reason = VERDICT_WORDS[verdict["exit_code"]]
    return {"value": value, "reason": reason, "computed_from": verdict["computed_from"], "stage": verdict["stage"]}


def _status_list(status: Any, record: bool) -> Any:
    """A baseline evidence status, which named one reason and a detail, as the list of reasons it is now: a record's
    detail named its stage before a colon."""
    if not isinstance(status, dict) or "reasons" in status:
        return status
    reasons = []
    if status.get("reason") is not None:
        stage, detail = None, status["detail"]
        if record and ": " in detail:
            stage, detail = detail.split(": ", 1)
        reasons = [{"reason": status["reason"], "stage": stage, "detail": detail}]
    return {"value": status["value"], "reasons": reasons}


def _with_verdicts(moved: dict[str, Any], name: str) -> dict[str, Any]:
    """``moved`` with every verdict in the words its exit code stood for, and the verdicts the new order changed
    (``REORDERED_VERDICTS``) as they are now."""
    for record in [moved, *moved["stages"].values()]:
        record["verdict"] = _verdict_words(record["verdict"])
        record["evidence_status"] = _status_list(record["evidence_status"], record is moved)
    for where, value in REORDERED_VERDICTS.get(name, {}).items():
        holder = moved if where == "record" else moved["stages"][where]
        if isinstance(value, tuple):
            holder["verdict"]["value"], holder["verdict"]["reason"] = value
        else:
            holder["verdict"]["value"] = value
    return moved


def _with_plan_observation(moved: dict[str, Any], name: str) -> None:
    """A record's register lists what its plan stage redacted, in the place the shipped vector ``name`` lists it,
    where the baseline left it out."""
    observed = moved["stages"]["plan"]["redaction"]["input"]["digest"]
    if any(ref["digest"] == observed for ref in moved["evidence_refs"]):
        return
    refs = _read(VECTORS / "records" / _moved_vector("records", name))["evidence_refs"]
    index = next(i for i, ref in enumerate(refs) if ref["digest"] == observed)
    moved["evidence_refs"].insert(index, refs[index])


def _with_registered_stage(value: Any, plan: dict[str, Any]) -> Any:
    """A stage a baseline case set, naming the plan stage's events file and assertion index as the shipped record
    registers them and keeping no commit review; a stage the case added also redacts the parts the pre-deploy stage
    reads, and a pre-deploy stage that read no values from the server keeps the unknown marker for its approvals and
    its commit review."""
    if not isinstance(value, dict):
        return value
    path = value.get("events", {}).get("path")
    if path not in (ADDED_STAGE_EVENTS, plan["events"]["path"]):
        return {key: _with_registered_stage(item, plan) for key, item in value.items()}
    events = {**value["events"], "path": plan["events"]["path"], "digest": plan["events"]["digest"]}
    registered = {**value, "events": events, "assertions": plan["assertions"], "commit_review": None}
    if path == ADDED_STAGE_EVENTS:
        registered["redaction"] = {
            **value["redaction"],
            "input": {**value["redaction"]["input"], "kind": "given_parts"},
        }
    if registered.get("stage") == "pre_deploy" and registered.get("approvals") == []:
        registered.update(approvals=dict(UNKNOWN), commit_review=dict(UNKNOWN))
    return registered


def _with_reviewer_configuration(value: Any) -> Any:
    """``value`` with every approval in it carrying what the baseline did not have: the reviewer configuration of an
    environment that required no reviewer, read when the approval was received, and an authorship the server could not
    tell."""
    if isinstance(value, list):
        return [_with_reviewer_configuration(item) for item in value]
    if not isinstance(value, dict):
        return value
    moved = {key: _with_reviewer_configuration(item) for key, item in value.items()}
    if {"actor", "method", "independence", "timestamp"} <= moved.keys():
        moved["reviewer_configuration"] = {"outcome": "no_reviewers_required", "read_at": moved["timestamp"]}
        moved["authorship"] = "could_not_tell"
    return moved


def _moved_pointer(pointer: str) -> str:
    """A baseline case's JSON Pointer, naming the field where it is now."""
    pointer = MOVED_POINTERS.get(pointer, pointer)
    if any(pointer == f"/{key}" or pointer.startswith(f"/{key}/") for key in MOVED_INTO_CHANGE):
        return "/change" + pointer
    for old, new in (
        ("plan_digest/value", "checked_content/digest"),
        ("plan_digest/version", "checked_content/digest_version"),
    ):
        pointer = pointer.replace(f"/provenance/{old}", f"/provenance/{new}")
    return pointer.replace("/provenance/plan_digest", "/provenance/checked_content")


def _reworded(text: str) -> str:
    for old, new in REWORDED.items():
        text = text.replace(old, new)
    return text


def _moved_case(case: dict[str, Any], folder: str) -> dict[str, Any]:
    """A baseline case of a document of ``folder``, with its vector, pointers, values, message and problems as they are
    now."""
    moved = {**case}
    record = _new_change_digest(_read(BASELINE / folder / case["vector"])) if folder == "records" else {}
    digests = STARTER_DIGESTS["digests"] | REDACTION_POLICY_DIGESTS | record
    moved["set"] = {
        _renamed_pointer(_moved_pointer(pointer), case["vector"]): _renamed(
            _replaced(_with_activity(_checked_content(value)), digests), pointer.rsplit("/", 1)[-1]
        )
        for pointer, value in case["set"].items()
        if not pointer.endswith("/run/origin")
        and not any(pointer.endswith(f"/reference_time/{key}") for key in REMOVED_TIME_KEYS)
    }
    if folder == "records":
        plan = _read(VECTORS / folder / _moved_vector(folder, case["vector"]))["stages"]["plan"]
        moved["set"] = {pointer: _with_registered_stage(value, plan) for pointer, value in moved["set"].items()}
    moved["set"] = _case_verdicts({p: _with_reviewer_configuration(v) for p, v in moved["set"].items()})
    if isinstance(units := moved["set"].get(UNITS), list):
        # A unit a case lists by name alone now names the units it depends on: none.
        moved["set"][UNITS] = [
            unit if isinstance(unit, dict) else {"name": unit, "directory": unit, "depends_on": []} for unit in units
        ]
    moved["remove"] = [_renamed_pointer(_moved_pointer(pointer), case["vector"]) for pointer in case["remove"]]
    moved["vector"] = _moved_vector(folder, case["vector"])
    if "message" in case:
        moved["message"] = _renamed_ids(_reworded(case["message"]))
    if "problems" in case:
        moved["problems"] = [[MOVED_PROBLEMS.get(where, where), _reworded(what)] for where, what in case["problems"]]
    return moved


def _in_words(value: Any) -> Any:
    """``value`` with every verdict it holds in the words its exit code stood for."""
    if isinstance(value, list):
        return [_in_words(item) for item in value]
    if not isinstance(value, dict):
        return value
    if "exit_code" in value and "computed_from" in value:
        return _verdict_words(value)
    return {key: _in_words(item) for key, item in value.items()}


def _case_verdicts(changes: dict[str, Any]) -> dict[str, Any]:
    """A case's changes with every verdict it sets in the words its exit code stood for."""
    codes = {p.removesuffix("/exit_code"): v for p, v in changes.items() if p.endswith("/verdict/exit_code")}
    out: dict[str, Any] = {}
    for pointer, value in changes.items():
        if pointer.endswith("/verdict/exit_code"):
            out[pointer.removesuffix("exit_code") + "reason"] = VERDICT_WORDS[value][1]
        elif pointer.endswith("/verdict/value") and pointer.removesuffix("/value") in codes:
            out[pointer] = VERDICT_WORDS[codes[pointer.removesuffix("/value")]][0]
        elif pointer.endswith("/evidence_status"):
            out[pointer] = _status_list(value, not pointer.startswith("/stages/"))
        else:
            out[pointer] = _in_words(value)
    return out


def _moved_vector(folder: str, name: str) -> str:
    """Where the baseline vector ``name`` of ``folder`` is now, as a path from that folder: a record is in the IaC
    subfolder."""
    if folder == "records":
        return f"{BASELINE_CHANGE_TYPE}/{name}"
    return RENAMED_VECTORS.get(name, name)


def _shipped_cases(folder: str) -> Path:
    """The shipped cases file of the baseline's case folder ``folder``."""
    if BASELINE_CASE_FOLDERS[folder] == "records":
        return VECTORS / folder / BASELINE_CHANGE_TYPE / "cases.json"
    return VECTORS / folder / "cases.json"


def _without_given_file_digests_of_redacted_files(record: dict[str, Any]) -> dict[str, Any]:
    """``record``, of a run the tool opened, naming no digest of a file it keeps redacted: each register entry that
    names a redaction policy names the file the pipeline gave by its name alone."""
    for ref in record["evidence_refs"]:
        if ref["source"] is not None and ref["redaction_policy"] is not None:
            ref["source"]["digest"] = None
    return record


def _with_changes(folder: str, name: str) -> Any:
    """The baseline document ``name`` of ``folder`` with every field changed since the baseline set to its declared
    value."""
    document = _read(BASELINE / folder / name)
    changed = (
        _without_given_file_digests_of_redacted_files(_moved_record(document, name))
        if folder == "records"
        else _renamed(copy.deepcopy(document))
    )
    for changed_in, pointer, value in CHANGED:
        if changed_in != folder:
            continue
        *parents, last = pointer.split("/")[1:]
        node = changed
        for token in parents:
            node = node[int(token)] if isinstance(node, list) else node[token]
            # A field inside a part the document leaves null is not there to set.
            if node is None:
                break
        else:
            node[last] = value
    return _with_verdicts(changed, name) if folder == "records" else changed


BASELINE_DOCUMENTS = [
    (folder, path)
    for folder in DOCUMENT_FOLDERS
    for path in sorted((BASELINE / folder).glob("*.json"))
    if not (folder == "records" and path.name in WRITTEN_BY_THE_CLI)
]


@pytest.mark.parametrize(
    ("folder", "path"), BASELINE_DOCUMENTS, ids=[f"{folder}/{path.name}" for folder, path in BASELINE_DOCUMENTS]
)
def test_a_vector_differs_from_its_baseline_only_by_the_declared_changes(folder: str, path: Path) -> None:
    current = _read(VECTORS / folder / _moved_vector(folder, path.name))
    assert _without_evaluator_status_counts(current) == _with_changes(folder, path.name)


# Each coverage counts each evaluator's statuses since the baseline; a record's own events give them.
ADDED_COUNTS = "evaluator_status_counts"


def _without_evaluator_status_counts(document: Any) -> Any:
    """``document`` without the evaluator status counts each coverage gained, after checking that each stage's are
    what its events give and the record's are their sum."""
    if not isinstance(document, dict) or "stages" not in document:
        return document
    events = [AssuranceEvent.model_validate(e) for e in document["events"]]
    summed: Counter[tuple[str, str]] = Counter()
    for name, stage in document["stages"].items():
        counts = evaluator_status_counts([e for e in events if e.evaluation.stage.value == name])
        assert stage["coverage"].pop(ADDED_COUNTS) == counts, name
        summed.update({(engine, status): n for engine, statuses in counts.items() for status, n in statuses.items()})
    record = document["coverage"].pop(ADDED_COUNTS)
    assert {(engine, status): n for engine, statuses in record.items() for status, n in statuses.items()} == summed
    return document


@pytest.mark.parametrize("folder", DOCUMENT_FOLDERS)
def test_no_baseline_vector_was_removed(folder: str) -> None:
    baseline = sorted((BASELINE / folder).glob("*.json"))
    assert baseline
    assert [path.name for path in baseline if not (VECTORS / folder / _moved_vector(folder, path.name)).is_file()] == []


# A case that edits an event now also gives its stage's events file the digest and size its events give.
_EVENTS_FILE_VALUE = re.compile(r"^/(stages/[a-z_]+/events/digest|evidence_refs/[0-9]+/(digest|size_bytes))$")


def _without_events_file_values(case: dict[str, Any], *, applies_served_exceptions: bool) -> dict[str, Any]:
    """``case`` without the events-file digests and sizes it sets for the events it edits; for a case whose plan stage
    now applies the exceptions served to it, without what that sets (``SERVED_EXCEPTIONS_POINTERS``); and, for a case
    whose evidence status now lists more than the one reason it named (``LISTED_REASONS_CASES``), without its
    statuses."""
    listed = case["name"] in LISTED_REASONS_CASES
    served = SERVED_EXCEPTIONS_POINTERS if applies_served_exceptions else frozenset()
    kept = {
        k: v
        for k, v in case["set"].items()
        if not _EVENTS_FILE_VALUE.match(k) and k not in served and not (listed and "/evidence_status" in k)
    }
    return {**case, "set": kept}


def _applies(case: dict[str, Any]) -> bool:
    """Whether ``case``'s plan stage now applies the exceptions served to it."""
    return "/stages/plan/served_exceptions" in case.get("set", {})


@pytest.mark.parametrize("folder", tuple(BASELINE_CASE_FOLDERS))
def test_every_baseline_case_is_still_a_case_as_it_was(folder: str) -> None:
    old_names = {new: old for old, new in RENAMED_CASES.items()}
    shipped = {old_names.get(case["name"], case["name"]): case for case in _read(_shipped_cases(folder))}
    baseline = [case for case in _read(BASELINE / folder / "cases.json") if case["name"] not in REMOVED_CASES]
    missing = [case["name"] for case in baseline if case["name"] not in shipped]
    changed = [
        case["name"]
        for case in baseline
        if case["name"] in shipped
        and case["name"] not in REBUILT_CASES
        and case["vector"] not in WRITTEN_BY_THE_CLI
        and _without_events_file_values(
            shipped[case["name"]], applies_served_exceptions=_applies(shipped[case["name"]])
        )
        != _without_events_file_values(
            _moved_case(case, BASELINE_CASE_FOLDERS[folder]), applies_served_exceptions=_applies(shipped[case["name"]])
        )
    ]
    # A rebuilt case is built anew, but still refuses its record for the reason it did.
    refused_otherwise = [
        case["name"]
        for case in baseline
        if (case["name"] in REBUILT_CASES or case["vector"] in WRITTEN_BY_THE_CLI)
        and case["name"] in shipped
        and {key: shipped[case["name"]].get(key) for key in ("message", "problems")}
        != {key: _moved_case(case, BASELINE_CASE_FOLDERS[folder]).get(key) for key in ("message", "problems")}
    ]
    assert missing == []
    assert changed == []
    assert refused_otherwise == []


def _module_now(module: str) -> str:
    """Where a baseline test module is now: renamed, or moved into ``tests/common/`` with the shared code it tests."""
    if module in RENAMED_MODULES:
        return RENAMED_MODULES[module]
    return module.replace("tests/", f"tests/{COMMON_TESTS}/", 1)


def test_every_terraform_test_of_the_baseline_still_exists() -> None:
    baseline = (BASELINE / "terraform_tests.txt").read_text(encoding="utf-8").split()
    kept = [test for test in baseline if test.split("[")[0] not in REMOVED_TESTS]
    listed = [
        f"{MOVED_TESTS.get(name.split('[')[0], _module_now(module))}::{RENAMED_TESTS.get(name, name)}"
        for module, name in (test.split("::", 1) for test in kept)
    ]
    modules = sorted({test.split("::")[0] for test in listed})
    collected = subprocess.run(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-o", "addopts=", "-p", "no:cacheprovider", *modules],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    present = {line.split("[")[0] for line in collected.stdout.splitlines() if "::" in line}
    assert sorted(set(listed) - present) == [], collected.stdout + collected.stderr
