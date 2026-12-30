"""The results a verifier may give each property of a ``VerificationReport`` (``PROPERTY_RESULTS``), each a state and
its reason, and the orders it takes them in when more than one holds."""

from __future__ import annotations

from collections.abc import Collection
from types import MappingProxyType

from iltero_schemas.models.common.scanner_reports_order import SCANNER_REPORTS_RESULT_ORDER
from iltero_schemas.models.common.verification_states import (
    BUNDLE_SIGNATURE_CHECKED,
    LATER_RECORD_HOLDS_THE_LATER_STAGES,
    REFUSED_BY_SERVER,
    RUN_STATEMENT,
    SERVED_PART_DIFFERS,
    VerificationState,
)
from iltero_schemas.statement.reasons import POLICY_RESULTS_REFUSALS, SCANNER_RESULTS_REFUSALS

__all__ = [
    "APPLY_JOB_RESULT_ORDER",
    "CHECK_AFTER_DEPLOYMENT_RESULTS",
    "COMMIT_REVIEW_RESULTS",
    "EVALUATOR_BINARY_RESULTS",
    "POLICY_RESULTS_RESULTS",
    "PRE_DEPLOY_RESULT_ORDER",
    "PROPERTY_RESULTS",
    "REFERENCE_TIME_RESULTS",
    "first_that_holds",
]

# The results a verifier gives the check after deployment, each a state and its reason. reported_by_pipeline: the
# pipeline reported its post-verify stage, which only the pipeline's word supports. stage_pending: the record expects
# the stage, and the run that would report it is still in progress. stage_not_reported: the record expects the stage,
# and it was never reported. later_record_holds_the_later_stages: the run statement names a later record as the one that
# holds the stages after this record's. project_config, environment_policy and not_supported: the record leaves the
# stage out of scope for that reason. not_in_activity: the record's activity has no stage after deployment, as a build
# has none. A runtime check has none either, so it gives the results of its drift check instead
# (``models.iac.runtime_drift_check``). no_drift_check_supplied: the pipeline supplied none, which never means no drift.
# drift_check_supplied_by_the_pipeline: the drift check agrees with the unit's applied identities document, and only
# the pipeline says the readings were made. drift_check_does_not_match_the_applied_identities: it does not.
# drift_reading_made_too_long_before_the_token, drift_reading_made_after_the_run_ended: the run statement shows a
# reading made outside the time a scan of the run may have been made in.
CHECK_AFTER_DEPLOYMENT_RESULTS: frozenset[tuple[VerificationState, str | None]] = frozenset(
    {
        ("claimed_by_record", "reported_by_pipeline"),
        ("not_assessed", "stage_pending"),
        ("not_performed", "stage_not_reported"),
        ("not_assessed", "project_config"),
        ("not_assessed", "environment_policy"),
        ("not_assessed", "not_supported"),
        ("not_assessed", "not_in_activity"),
        LATER_RECORD_HOLDS_THE_LATER_STAGES,
        ("not_assessed", "no_drift_check_supplied"),
        ("claimed_by_record", "drift_check_supplied_by_the_pipeline"),
        ("failed", "drift_check_does_not_match_the_applied_identities"),
        ("failed", "drift_reading_made_too_long_before_the_token"),
        ("failed", "drift_reading_made_after_the_run_ended"),
        ("failed", "another_applied_identities"),
    }
)
# The results a verifier gives the approvals and the commit review the pre-deploy stage reads, and the exceptions a
# record relied on.
# not_in_activity: the record's activity has no pre-deploy stage, or, for the exceptions, applies no exception at any
# stage, as an image build or deploy does. run_opened_locally: the tool opened the run, so no server served the value
# and no check of it happened. not_supplied_by_the_server: the server opened the run, a check needed the value, and the
# stage kept the unknown marker in its place. pre_deploy_pending: the run that would report the stage is still in
# progress. pre_deploy_out_of_scope: the record leaves the stage out of scope for a reason other than needs_the_server;
# a run the tool opened that leaves it out as needing the server gets run_opened_locally.
_PRE_DEPLOY_RESULTS: frozenset[tuple[VerificationState, str | None]] = frozenset(
    {
        ("not_assessed", "not_in_activity"),
        ("not_performed", "run_opened_locally"),
        ("could_not_decide", "not_supplied_by_the_server"),
        ("not_assessed", "pre_deploy_pending"),
        ("not_assessed", "pre_deploy_out_of_scope"),
    }
)
# not_read_by_the_stage: the stage's results read no such value, so it kept the marker that says so (an approval or the
# commit review; this result is never an exception's).
_NOT_READ_BY_THE_STAGE: tuple[VerificationState, str | None] = ("not_assessed", "not_read_by_the_stage")
# The results a verifier gives the exceptions a record relied on (``models.common.report_results.exception_results``).
# kept_exceptions_do_not_hold: an exceptions file a stage kept, the project's own or the one the server served, does not
# give the exceptions the record names, or was served to another run, stage or environment. served_exception_relied_on:
# the stage that applies them names a failed result an exception the server served covers, and the kept copy gives
# it; only the server that opened the run confirms that it served that copy, who approved each exception and whether
# one was revoked later, and whether an exception was in force rests on the stage's reference time.
# served_exception_approved_by_run_starter: the same, and the copy says the person who approved one of those exceptions
# started the run. served_exception_approver_not_linked_to_run_starter: a run statement that holds for the record
# signs the copy and its settings say such exceptions are recorded, and the copy says the server could not tell
# whether the person who approved one of those exceptions started the run. exception_the_settings_refuse_served: the
# run's settings refuse an exception approved by the person who started the run, or by someone the server could not
# tell apart from them, and a stage's kept copy of its served exceptions holds one.
# accepted_external_image_approved_by_run_starter: the image was accepted in place of an accepted build, and the
# record's acceptance says the person who approved it started the run.
# accepted_external_image_approver_not_linked_to_run_starter: the same, a run statement that holds for the record signs
# the acceptance and its settings say `recorded`, and the acceptance says the server could not tell whether its
# approver started the run. served_exceptions_not_relied_on:
# the stage that applies them applied the exceptions the server served and names no failed result they cover.
# project_exception_relied_on: an event names an exception from the project's own exceptions file, the project's own
# word. project_exceptions_file_not_relied_on: a stage applied a project exceptions file and no event relied on an
# exception from it. ``exception_results`` also gives the pre-deploy result not_in_activity for an activity that
# applies no exception at any stage. With a run statement that holds for the record, served_exception_relied_on
# becomes (verified, run_statement): the statement signs the copy, and the kept-file checks match each exception to
# the results it covers at the stage's reference time, which the statement signs too. Their order with the pre-deploy
# results is ``PRE_DEPLOY_RESULT_ORDER``.
_EXCEPTION_RESULTS: frozenset[tuple[VerificationState, str | None]] = frozenset(
    {
        ("failed", "kept_exceptions_do_not_hold"),
        RUN_STATEMENT,
        ("claimed_by_record", "served_exception_approved_by_run_starter"),
        ("claimed_by_record", "served_exception_approver_not_linked_to_run_starter"),
        ("failed", "exception_the_settings_refuse_served"),
        ("claimed_by_record", "accepted_external_image_approved_by_run_starter"),
        ("claimed_by_record", "accepted_external_image_approver_not_linked_to_run_starter"),
        ("claimed_by_record", "served_exception_relied_on"),
        ("claimed_by_record", "served_exceptions_not_relied_on"),
        ("claimed_by_record", "project_exception_relied_on"),
        ("claimed_by_record", "project_exceptions_file_not_relied_on"),
    }
)
# The order a verifier takes the results of an approval, an exception or the commit review in: the first that holds for
# the record is its result, and the stage's own result (such as approvals_listed or a commit review outcome) comes only
# when none of these holds. So one record gives one report. The exception results come first, and a kept file that does
# not hold before any: the plan stage applies exceptions, so a pre-deploy stage that is not in the activity, out of
# scope or still pending does not hide one the record relied on. An exception the server served that a run statement
# covers comes after one of the project's own, which nothing signs, so a record that relies on both is not verified.
PRE_DEPLOY_RESULT_ORDER: tuple[tuple[VerificationState, str], ...] = (
    ("failed", "kept_exceptions_do_not_hold"),
    ("claimed_by_record", "served_exception_approved_by_run_starter"),
    ("claimed_by_record", "served_exception_approver_not_linked_to_run_starter"),
    ("claimed_by_record", "accepted_external_image_approved_by_run_starter"),
    ("claimed_by_record", "accepted_external_image_approver_not_linked_to_run_starter"),
    ("claimed_by_record", "served_exception_relied_on"),
    ("claimed_by_record", "project_exception_relied_on"),
    RUN_STATEMENT,
    ("claimed_by_record", "served_exceptions_not_relied_on"),
    ("claimed_by_record", "project_exceptions_file_not_relied_on"),
    ("not_assessed", "not_in_activity"),
    ("not_assessed", "pre_deploy_out_of_scope"),
    ("not_performed", "run_opened_locally"),
    ("not_assessed", "pre_deploy_pending"),
)


def first_that_holds(holding: Collection[tuple[VerificationState, str]]) -> tuple[VerificationState, str] | None:
    """The result of ``PRE_DEPLOY_RESULT_ORDER`` that comes first among ``holding``, the results that hold for one
    property of a record, or None when none of them holds and the stage's own result applies. Pass only results that
    property can take (``PROPERTY_RESULTS``): an exception result given for an approval is refused when the report is
    read."""
    return next((result for result in PRE_DEPLOY_RESULT_ORDER if result in holding), None)


# The results a verifier gives the six properties about the job that applies an infrastructure change, beyond the
# pre-deploy results, in the order a verifier takes them (``models.iac.apply_job_results``): the first that holds is
# the property's result. plan_and_apply_in_one_job: the run plans and applies in one job, so the step the property is
# about does not happen. approval_not_required: the environment's policy requires no approval of the apply job.
# rendered_plan_not_sent and replan_not_compared: the apply job reported no rendered plan, or compared no re-plan. The
# order results keep the name of the field plan_stage_record_accepted_at, the time the server received the plan-stage
# record that counts. The failed and
# claimed_by_record results name what the details the pre-deploy stage kept, or change.replan_check, say. Of the
# details, only the server's own times, limit, approval requirement and pinned plan are the server's word: the received
# plan file's digest and the rendered plan are what the apply job reported, and the re-plan is the pipeline's. So a run
# statement that signs the kept details (and, for the approval order, the approvals) upgrades only plan_age,
# apply_job_approval_order and pinned_plan (``UPGRADED_BY_RUN_STATEMENT``). A rendered plan that differs decides
# replan_resource_actions before the comparison does.
_ONE_JOB_FLOW: tuple[VerificationState, str] = ("not_performed", "plan_and_apply_in_one_job")
APPLY_JOB_RESULT_ORDER: MappingProxyType[str, tuple[tuple[VerificationState, str], ...]] = MappingProxyType(
    {
        "plan_age": (("failed", "plan_older_than_limit"), ("claimed_by_record", "plan_age_within_limit")),
        "apply_job_approval_order": (
            _ONE_JOB_FLOW,
            ("not_performed", "approval_not_required"),
            ("failed", "approved_before_plan_stage_record_accepted"),
            ("failed", "no_approval_after_plan_stage_record_accepted"),
            ("claimed_by_record", "approved_after_plan_stage_record_accepted"),
        ),
        "received_plan_file": (
            _ONE_JOB_FLOW,
            ("failed", "plan_file_not_sent"),
            ("failed", "received_plan_file_differs"),
            ("claimed_by_record", "received_plan_file_matches"),
        ),
        "rendered_plan": (
            _ONE_JOB_FLOW,
            ("failed", "rendered_plan_differs"),
            ("could_not_decide", "rendered_plan_not_sent"),
            ("claimed_by_record", "rendered_plan_matches"),
        ),
        "pinned_plan": (
            ("failed", "plan_differs_from_pinned_plan"),
            ("claimed_by_record", "checked_plan_is_run_plan"),
        ),
        "replan_resource_actions": (
            _ONE_JOB_FLOW,
            ("failed", "rendered_plan_differs"),
            ("failed", "resource_actions_differ"),
            ("could_not_decide", "replan_not_compared"),
            ("claimed_by_record", "same_resource_actions"),
        ),
    }
)


# The results a verifier gives the reference time, by the weakest source any stage of the record took its time from:
# runner_clock when any stage used the runner's own clock, so no trusted time source was used; server when every stage
# took the time the server gave, the record's own claim until a signature binds it.
REFERENCE_TIME_RESULTS: frozenset[tuple[VerificationState, str | None]] = frozenset(
    {("not_performed", "runner_clock"), ("claimed_by_record", "server")}
)
# The results a verifier gives the evaluator binary (``models.common.pinned_evaluator``): every OPA evaluation names the
# binary of the release this contract pins for its platform, the record's own claim; an evaluation names another
# version, platform or binary, its first problem in the detail; or the record has no OPA evaluation.
EVALUATOR_BINARY_RESULTS: frozenset[tuple[VerificationState, str | None]] = frozenset(
    {
        ("claimed_by_record", "pinned_binary_named"),
        ("failed", "other_binary_named"),
        ("not_assessed", "no_opa_evaluation"),
    }
)
# The results a verifier gives the policy results (``models.common.evaluation_batches``): the evaluations of the record
# that the Open Policy Agent (OPA) ran over an input, whatever their status. decided_again_by_the_server: a run
# statement that holds for the record says the server decided each of them again and got the same results, or a pass or
# not-applicable answer where the record states that the evaluator's process failed. decided_by_the_pipeline: the record
# holds some, and no run statement relied on for this record says the server decided them again (a statement that says
# ``not_decided_again`` for a record that holds some reads this way too, and so does a statement that holds for a record
# whose unit's records disagree: it is not relied on for that record). For a record that holds none, any entry but
# ``no_result_to_decide_again`` reads no_result_to_decide_again, with a detail. server_could_not_evaluate: the statement
# says a fault of the server left one undecided and it found no difference. entry_does_not_match_the_record: the
# statement says the record holds none, and it holds some. no_result_to_decide_again: the record holds none (or the
# statement says same_results for a record that holds none: the detail names the mismatch). run_opened_locally: the tool
# opened the run, so no server decided anything again.
# Each refusal of ``statement.reasons.POLICY_RESULTS_REFUSALS`` is a result of the record the statement lists as
# refused for it.
POLICY_RESULTS_RESULTS: frozenset[tuple[VerificationState, str | None]] = frozenset(
    {
        ("verified", "decided_again_by_the_server"),
        ("claimed_by_record", "decided_by_the_pipeline"),
        ("claimed_by_record", "server_could_not_evaluate"),
        ("claimed_by_record", "entry_does_not_match_the_record"),
        ("not_assessed", "no_result_to_decide_again"),
        ("not_performed", "run_opened_locally"),
        *(("failed", reason) for reason in POLICY_RESULTS_REFUSALS),
    }
)
# The result a verifier gives the commit review for the outcome the pre-deploy stage kept, by that outcome; the reason
# is the outcome. reviewed is the record's claim. The outcomes that show a commit the change ships was not reviewed
# fail. too_many_commits was not decided, and no_review_starting_point checked no commit.
COMMIT_REVIEW_RESULTS: MappingProxyType[str, tuple[VerificationState, str]] = MappingProxyType(
    {
        "reviewed": ("claimed_by_record", "reviewed"),
        "not_reviewed": ("failed", "not_reviewed"),
        "review_starting_point_not_in_history": ("failed", "review_starting_point_not_in_history"),
        "head_commit_before_review_starting_point": ("failed", "head_commit_before_review_starting_point"),
        "source_commit_not_verified_commit": ("failed", "source_commit_not_verified_commit"),
        "build_commit_not_verified_commit": ("failed", "build_commit_not_verified_commit"),
        "too_many_commits": ("could_not_decide", "too_many_commits"),
        "no_review_starting_point": ("not_performed", "no_review_starting_point"),
    }
)
# The results a verifier gives each property of a record whose integrity is established, each a state and its reason.
# file_digests: the files the record cites hold the digests it names, which anyone who can edit them can recompute.
# refused_by_server: the run statement lists the record as one the server refused. ci_job_held_by_server: only the
# server that opened the run verified its CI jobs, and no run statement was given that signs them. run_opened_locally:
# the tool opened the run, so no CI job was verified. ci_job_differs: the record's commit, or its repository, is not
# that of the CI job the run statement signs for a stage. verified_source_differs: an evaluation input of a stage names
# another CI job identity than the one the run statement signs for that stage. approvals_listed: the record lists
# approvals, its writer's claim. no_approval_served: the server opened the run and the stage keeps an empty list of
# approvals. served_part_differs: a stage's copy of a part the server served, or of the apply job's details, is not the
# one the run statement signs. independent_approval_by_the_run_or_attempt_starter: an approval a stage keeps says its
# approver is independent, but the run statement names that account as the run's starter or as the starter of the
# attempt the approval is for. not_an_author_approval_by_an_author: an approval a stage keeps says its approver is not
# an author of the change, but the stage's commit review lists that account as an author or committer of the change's
# commits, or the author of its pull request. author_approval_the_settings_refuse: the run statement signs that an
# approval by an author of the change is not counted, but a stage keeps one the policy permitted. The ``exceptions`` and
# ``scanner_reports`` results are described where they are listed. bundle_signature_checked: every stage that names the
# server's bundle kept its tarball, and it read back under a key of the reader's trust set, its signature verified; its
# detail names each key and its stages, and each stage that names another signing keys file than the reader holds.
# local_assertions: the checks were the project's own. bundle_of_another_server: a stage's bundle is signed by a key
# that is not one of the server the run statement names. server_bundle_named: a stage names the server's bundle, and
# no run statement says the run was held to it. served_and_named_by_every_accepted_result: the run statement says the
# server held the run to the bundle every stage names; that the evaluator ran from it stays the record's word.
# bundle_differs: a stage names another bundle than the run statement's settings. expected_stages: every stage the
# record expects reported. stages_pending: the run is still in progress. stage_not_reported: the record is finished and
# a stage it expects was never reported. With a run statement, for the unit's subject that reports every stage it
# expects: run_statement when the run left no result it required of the unit unanswered and the server accepted every
# document its stages were to send beside their records; run_abandoned when the run was abandoned and left one
# unanswered; required_results_unanswered when the run closed and left one; documents_never_accepted when it left none
# and the server never accepted such a document. required_results_left_out_not_listed when a stage of the record left
# out required assertions the statement does not list as unanswered. later_record_holds_the_later_stages for a record a
# later record replaced, which holds none of the later stages. expected_stages_differ, stage_not_listed and
# required_assertions_differ when the record's expected stages, a stage it holds, or a stage's required assertions are
# not those the statement signs. assertions_outside_the_activity_differ when a stage's assertions its activity does not
# evaluate are not those the statement signs. Of scanner_reports, scanner_check_mapping_differs: a stage applied another
# served scanner check mapping than the run statement's settings. scanner_report_written_before_token_issued: an image
# build's scanner report was written before the stage's token was issued. scanner_report_written_after_run_ended: one
# was written after the run ended. another_build: an image deploy names another accepted build than the run statement.
# another_applied_identities, another_cloud_account, another_unresolved_resources: a runtime check was resolved against
# other applied identities documents than the run statement signs, covered an account its settings do not expect, or
# keeps another document of unresolved resources. scanner_requirements_differ, vulnerability_database_differs,
# vulnerability_database_age_limit_differs, scanner_pin_differs: a stage names other scanner groups, a vulnerability
# database, age limit or scanner pin than the run statement's settings. reference_time_differs: a stage took its time
# from the server, and it is not the signed time; reply_issued_before_token_issued: a stage's reply came before its
# token. no_post_deploy_stage: no stage compared the applied plan. plan_digests_compared: the record compared the
# digests it names of the evaluated plan and the applied plan. redacted_plan_only: in a run the tool opened that names
# no saved plan file, the record compared only the digests of the redacted plans, so hidden values were not compared; of
# a comparison that held, a verifier gives it exactly when the tool opened the run and
# change.plan.artifact_digest_source is not_provided, and plan_digests_compared otherwise. A comparison that failed
# gives plan_digests_compared: redacted plans that differ already show the plans differ. binding_undecided: the record
# could not compare them. pinned_and_named_by_accepted_record: the run statement signs the details that say the plan the
# accepted record names as evaluated is the plan the server pinned; that the runner evaluated that plan stays its word.
# deployment_coverage has no reason: no reader of one record knows of a deployment that left no record.
_SERVED_PART_DIFFERS: frozenset[tuple[VerificationState, str | None]] = frozenset({SERVED_PART_DIFFERS})
_APPLY_JOB_UPGRADES: MappingProxyType[str, frozenset[tuple[VerificationState, str | None]]] = MappingProxyType(
    {
        "plan_age": frozenset({RUN_STATEMENT}),
        "apply_job_approval_order": frozenset({RUN_STATEMENT}),
        "pinned_plan": frozenset({("verified", "pinned_and_named_by_accepted_record")}),
    }
)
PROPERTY_RESULTS: MappingProxyType[str, frozenset[tuple[VerificationState, str | None]]] = MappingProxyType(
    {
        "integrity": frozenset({("claimed_by_record", "file_digests"), RUN_STATEMENT, REFUSED_BY_SERVER}),
        "source_identity": frozenset(
            {
                ("not_assessed", "ci_job_held_by_server"),
                ("not_performed", "run_opened_locally"),
                RUN_STATEMENT,
                ("failed", "ci_job_differs"),
                ("failed", "verified_source_differs"),
            }
        ),
        "approval_identity": _PRE_DEPLOY_RESULTS
        | {
            _NOT_READ_BY_THE_STAGE,
            ("claimed_by_record", "approvals_listed"),
            ("not_performed", "no_approval_served"),
            RUN_STATEMENT,
            SERVED_PART_DIFFERS,
            ("failed", "independent_approval_by_the_run_or_attempt_starter"),
            ("failed", "not_an_author_approval_by_an_author"),
            ("failed", "author_approval_the_settings_refuse"),
        },
        "bundle_signature": frozenset(
            {
                BUNDLE_SIGNATURE_CHECKED,
                ("not_performed", "local_assertions"),
                ("failed", "bundle_of_another_server"),
            }
        ),
        "bundle_used": frozenset(
            {
                ("verified", "served_and_named_by_every_accepted_result"),
                ("claimed_by_record", "server_bundle_named"),
                ("not_performed", "local_assertions"),
                ("failed", "bundle_differs"),
            }
        ),
        "stage_completeness": frozenset(
            {
                ("claimed_by_record", "expected_stages"),
                ("not_assessed", "stages_pending"),
                ("failed", "stage_not_reported"),
                RUN_STATEMENT,
                ("failed", "run_abandoned"),
                ("failed", "required_results_unanswered"),
                ("failed", "documents_never_accepted"),
                ("failed", "required_results_left_out_not_listed"),
                ("failed", "expected_stages_differ"),
                ("failed", "stage_not_listed"),
                ("failed", "required_assertions_differ"),
                ("failed", "assertions_outside_the_activity_differ"),
                LATER_RECORD_HOLDS_THE_LATER_STAGES,
            }
        ),
        "plan_apply_match": frozenset(
            {
                ("not_assessed", "not_in_activity"),
                ("not_performed", "no_post_deploy_stage"),
                ("claimed_by_record", "plan_digests_compared"),
                ("claimed_by_record", "redacted_plan_only"),
                ("failed", "plan_digests_compared"),
                ("could_not_decide", "binding_undecided"),
            }
        ),
        "check_after_deployment": CHECK_AFTER_DEPLOYMENT_RESULTS,
        "deployment_coverage": frozenset({("not_assessed", None)}),
        # No stage keeps an unknown marker for exceptions: a stage of a run the server opened is always served them.
        "exceptions": (_PRE_DEPLOY_RESULTS - {("could_not_decide", "not_supplied_by_the_server")})
        | _EXCEPTION_RESULTS
        | {SERVED_PART_DIFFERS},
        "commit_review": _PRE_DEPLOY_RESULTS
        | {_NOT_READ_BY_THE_STAGE, RUN_STATEMENT, SERVED_PART_DIFFERS}
        | frozenset(COMMIT_REVIEW_RESULTS.values()),
        "reference_time": REFERENCE_TIME_RESULTS
        | {RUN_STATEMENT, ("failed", "reference_time_differs"), ("failed", "reply_issued_before_token_issued")},
        "evaluator_binary": EVALUATOR_BINARY_RESULTS,
        "policy_results": POLICY_RESULTS_RESULTS,
        "scanner_reports": frozenset(SCANNER_REPORTS_RESULT_ORDER)
        | {
            ("failed", "scanner_check_mapping_differs"),
            ("failed", "scanner_report_written_before_token_issued"),
            ("failed", "scanner_report_written_after_run_ended"),
            ("failed", "another_build"),
            ("failed", "scanner_requirements_differ"),
            ("failed", "vulnerability_database_differs"),
            ("failed", "vulnerability_database_age_limit_differs"),
            ("failed", "scanner_pin_differs"),
            ("failed", "another_applied_identities"),
            ("failed", "another_cloud_account"),
            ("failed", "another_unresolved_resources"),
            ("failed", "reading_made_too_long_before_the_token"),
            ("failed", "reading_made_after_the_run_ended"),
            # Each reason for which the statement lists the record as refused because the server could not count its
            # scanner results.
            *(("failed", reason) for reason in SCANNER_RESULTS_REFUSALS),
            # The run statement says the server counted the record's scanner results otherwise than the record holds.
            ("claimed_by_record", "scanner_results_entry_does_not_match_the_record"),
        },
        **{
            name: _PRE_DEPLOY_RESULTS
            | frozenset(order)
            | _SERVED_PART_DIFFERS
            | _APPLY_JOB_UPGRADES.get(name, frozenset())
            for name, order in APPLY_JOB_RESULT_ORDER.items()
        },
    }
)
