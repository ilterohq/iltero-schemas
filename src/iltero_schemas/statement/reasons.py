"""Why a run statement is refused, as one reason code per refusal, and how a record differs from one.

The refusals fall in two groups. ``NOT_A_RUN_STATEMENT``: the bytes are not a run statement: not an envelope as this
contract writes one, or a payload that is not the canonical JSON of a run statement. ``RUN_STATEMENT_DOES_NOT_HOLD``:
the bytes are a signed envelope that cannot be relied on: it carries more or fewer than one signature, its key is not
trusted, revoked or of another server than the statement names, its signature does not verify, or the run ended before
the key's status began or after it was retired. A re-issued statement is checked against the time it was re-issued
instead of the run's end, and is refused when the key of the statement it replaces is not one the trust set holds of the
same server, is not revoked, was retired or revoked before the run ended, or is its own key, or when it says it was
re-issued before the run ended, outside its key's validity or before the replaced key was revoked. The key's trust and
revocation and the signature are found before the payload is read. A signature carries no trusted time, so the checks of
the key's dates are ones of consistency only.

``REISSUE_DIFFERENCES`` are the ways a re-issued statement is not the statement it replaces re-issued
(``reissue.reissue_differences``).

``RECORD_DIFFERENCES`` are the ways a statement that verified differs from a record it is read with
(``differences.compare_record``), the statement of another run (``ANOTHER_RUN``) among them. ``RECORD_NOTES`` are what a
comparison says that is not a difference.
"""

from __future__ import annotations

from typing import Final

# The reasons a record is refused for its scanner results are defined with the models that check them for the activity.
from iltero_schemas.models.common.scanner_results_refusals import (
    KEPT_FILE_DIFFERS_FROM_THE_RECORD as KEPT_FILE_DIFFERS_FROM_THE_RECORD,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    KEPT_FILE_HOLDS_A_HIDDEN_VALUE as KEPT_FILE_HOLDS_A_HIDDEN_VALUE,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    KEPT_FILE_MISSING_OR_UNREADABLE as KEPT_FILE_MISSING_OR_UNREADABLE,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    NO_KEPT_FILES_FOR_SCANNER_RESULTS as NO_KEPT_FILES_FOR_SCANNER_RESULTS,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    SCANNER_RESULTS_DIFFER_FROM_THE_SERVER as SCANNER_RESULTS_DIFFER_FROM_THE_SERVER,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    SCANNER_RESULTS_REFUSAL_ORDER as SCANNER_RESULTS_REFUSAL_ORDER,
)
from iltero_schemas.models.common.scanner_results_refusals import SCANNER_RESULTS_REFUSALS as SCANNER_RESULTS_REFUSALS
from iltero_schemas.models.common.scanner_results_refusals import (
    SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER as SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    SERVER_COULD_NOT_CHECK_KEPT_FILES as SERVER_COULD_NOT_CHECK_KEPT_FILES,
)
from iltero_schemas.models.common.scanner_results_refusals import (
    first_scanner_results_refusal as first_scanner_results_refusal,
)

# The envelope's refusals keep their codes; they are defined with the envelope and re-exported here.
from iltero_schemas.signing.envelope import ANOTHER_PAYLOAD_TYPE as ANOTHER_PAYLOAD_TYPE
from iltero_schemas.signing.envelope import NOT_AN_ENVELOPE as NOT_AN_ENVELOPE
from iltero_schemas.signing.envelope import NOT_EXACTLY_ONE_SIGNATURE as NOT_EXACTLY_ONE_SIGNATURE
from iltero_schemas.signing.envelope import NOT_JSON as NOT_JSON
from iltero_schemas.signing.envelope import PAYLOAD_NOT_BASE64 as PAYLOAD_NOT_BASE64
from iltero_schemas.signing.envelope import PAYLOAD_NOT_CANONICAL as PAYLOAD_NOT_CANONICAL
from iltero_schemas.signing.envelope import SIGNATURE_INVALID as SIGNATURE_INVALID
from iltero_schemas.signing.envelope import TOO_LARGE as TOO_LARGE
from iltero_schemas.signing.envelope import EnvelopeError
from iltero_schemas.signing.replaced_key import REISSUED_BEFORE_THE_REVOCATION as REISSUED_BEFORE_THE_REVOCATION
from iltero_schemas.signing.replaced_key import REISSUED_BY_THE_REPLACED_KEY as REISSUED_BY_THE_REPLACED_KEY
from iltero_schemas.signing.replaced_key import REPLACED_KEY_NOT_REVOKED as REPLACED_KEY_NOT_REVOKED
from iltero_schemas.signing.replaced_key import REPLACED_KEY_NOT_TRUSTED as REPLACED_KEY_NOT_TRUSTED
from iltero_schemas.signing.replaced_key import REPLACED_KEY_OF_ANOTHER_SERVER as REPLACED_KEY_OF_ANOTHER_SERVER

__all__ = [
    "ALLOWED_PIPELINE_DEFINITIONS_DIFFER",
    "ANOTHER_ACTIVITY",
    "ANOTHER_APPLIED_IDENTITIES",
    "ANOTHER_BUILD",
    "ANOTHER_CLOUD_ACCOUNT",
    "ANOTHER_ENVIRONMENT",
    "ANOTHER_EXTERNAL_IMAGE",
    "ANOTHER_PRODUCTION_FLAG",
    "ANOTHER_RUN",
    "ANOTHER_SCANNED_IMAGE",
    "ANOTHER_UNIT",
    "ANOTHER_UNRESOLVED_RESOURCES",
    "ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER",
    "ASSERTION_NOT_IN_THE_SERVED_BUNDLE",
    "AUTHOR_APPROVAL_THE_SETTINGS_REFUSE",
    "BUNDLE_DIFFERS",
    "BUNDLE_OF_ANOTHER_SERVER",
    "BUNDLE_SIGNING_KEY_NOT_HELD",
    "CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER",
    "CI_JOB_DIFFERS",
    "DRIFT_READING_MADE_AFTER_THE_RUN_ENDED",
    "DRIFT_READING_MADE_TOO_LONG_BEFORE_THE_TOKEN",
    "ENFORCEMENT_MODE_DIFFERS",
    "EVALUATION_INPUT_DOES_NOT_HOLD",
    "EXCEPTION_THE_SETTINGS_REFUSE_SERVED",
    "EXPECTED_STAGES_DIFFER",
    "EXTERNAL_IMAGE_ACCEPTED_BY_ITS_DIGEST",
    "EXTERNAL_IMAGE_SCANNED",
    "INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER",
    "ISSUED_BEFORE_THE_RUN_ENDED",
    "KEPT_FILE_DIFFERS_FROM_THE_RECORD",
    "KEPT_FILE_HOLDS_A_HIDDEN_VALUE",
    "KEPT_FILE_MISSING_OR_UNREADABLE",
    "KEY_NOT_TRUSTED",
    "KEY_NOT_VALID_AT_THE_REISSUE",
    "KEY_NOT_VALID_AT_THE_RUN_END",
    "KEY_OF_ANOTHER_SERVER",
    "KEY_REVOKED",
    "NOT_AN_AUTHOR_APPROVAL_BY_AN_AUTHOR",
    "NOT_A_RUN_STATEMENT",
    "NO_KEPT_FILES_FOR_SCANNER_RESULTS",
    "PAYLOAD_NOT_A_RUN_STATEMENT",
    "POLICY_EVALUATION_EXCEEDED_THE_SERVER_BUDGET",
    "POLICY_RESULTS_DIFFER_FROM_THE_SERVER",
    "POLICY_RESULTS_REFUSALS",
    "PREDICATE_DIFFERS",
    "READING_MADE_AFTER_THE_RUN_ENDED",
    "READING_MADE_TOO_LONG_BEFORE_THE_TOKEN",
    "RECORD_ALSO_LISTED_ELSEWHERE",
    "RECORD_DIFFERENCES",
    "RECORD_EXCEEDED_THE_UPLOAD_BUDGET",
    "RECORD_IS_A_CONFLICTING_UPLOAD",
    "RECORD_MAY_HAVE_BEEN_REFUSED_FOR_THE_UPLOAD_BUDGET",
    "RECORD_NOTES",
    "RECORD_NOT_CHECKED_BY_THE_SERVER",
    "RECORD_NOT_LISTED",
    "RECORD_NOT_THE_ONE_THAT_COUNTS",
    "RECORD_REFUSED_BY_THE_SERVER",
    "REFERENCE_TIME_DIFFERS",
    "REISSUED_BEFORE_THE_STATEMENT_IT_REPLACES",
    "REISSUE_DIFFERENCES",
    "REPLACED_DIGEST_DIFFERS",
    "REPLACED_KEY_DIFFERS",
    "REPLACED_KEY_RETIRED_BEFORE_THE_RUN_ENDED",
    "REPLY_ISSUED_BEFORE_TOKEN_ISSUED",
    "REQUIRED_ASSERTIONS_DIFFER",
    "REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED",
    "RUN_NOT_OPENED_BY_THE_SERVER",
    "RUN_STATEMENT_DOES_NOT_HOLD",
    "RunStatementError",
    "SCANNER_CHECK_MAPPING_DIFFERS",
    "SCANNER_PIN_DIFFERS",
    "SCANNER_REPORT_WRITTEN_AFTER_RUN_ENDED",
    "SCANNER_REPORT_WRITTEN_BEFORE_TOKEN_ISSUED",
    "SCANNER_REQUIREMENTS_DIFFER",
    "SCANNER_RESULTS_DIFFER_FROM_THE_SERVER",
    "SCANNER_RESULTS_REFUSALS",
    "SCANNER_RESULTS_REFUSAL_ORDER",
    "SERVED_EXCEPTIONS_DIFFER_FROM_THE_SERVER",
    "SERVED_PART_DIFFERS",
    "SERVER_COULD_NOT_CHECK_KEPT_FILES",
    "STAGE_NOT_LISTED",
    "SUBJECTS_DIFFER",
    "VERIFIED_SOURCE_DIFFERS",
    "VULNERABILITY_DATABASE_AGE_LIMIT_DIFFERS",
    "VULNERABILITY_DATABASE_DIFFERS",
    "first_scanner_results_refusal",
]

PAYLOAD_NOT_A_RUN_STATEMENT: Final = "payload_not_a_run_statement"
NOT_A_RUN_STATEMENT: Final = frozenset(
    {
        TOO_LARGE,
        NOT_JSON,
        NOT_AN_ENVELOPE,
        ANOTHER_PAYLOAD_TYPE,
        PAYLOAD_NOT_BASE64,
        PAYLOAD_NOT_A_RUN_STATEMENT,
        PAYLOAD_NOT_CANONICAL,
    }
)

KEY_REVOKED: Final = "key_revoked"
KEY_NOT_TRUSTED: Final = "key_not_trusted"
KEY_OF_ANOTHER_SERVER: Final = "key_of_another_server"
KEY_NOT_VALID_AT_THE_RUN_END: Final = "key_not_valid_at_the_run_end"
# The refusals of a re-issued statement (``RunClosePredicate.replaces``).
ISSUED_BEFORE_THE_RUN_ENDED: Final = "issued_before_the_run_ended"
KEY_NOT_VALID_AT_THE_REISSUE: Final = "key_not_valid_at_the_reissue"
REPLACED_KEY_RETIRED_BEFORE_THE_RUN_ENDED: Final = "replaced_key_retired_before_the_run_ended"
RUN_STATEMENT_DOES_NOT_HOLD: Final = frozenset(
    {
        KEY_NOT_VALID_AT_THE_RUN_END,
        ISSUED_BEFORE_THE_RUN_ENDED,
        KEY_NOT_VALID_AT_THE_REISSUE,
        REPLACED_KEY_NOT_TRUSTED,
        REPLACED_KEY_OF_ANOTHER_SERVER,
        REPLACED_KEY_NOT_REVOKED,
        REPLACED_KEY_RETIRED_BEFORE_THE_RUN_ENDED,
        REISSUED_BY_THE_REPLACED_KEY,
        REISSUED_BEFORE_THE_REVOCATION,
        SIGNATURE_INVALID,
        NOT_EXACTLY_ONE_SIGNATURE,
        KEY_REVOKED,
        KEY_NOT_TRUSTED,
        KEY_OF_ANOTHER_SERVER,
    }
)


ANOTHER_RUN: Final = "another_run"
ANOTHER_UNIT: Final = "another_unit"
ANOTHER_ACTIVITY: Final = "another_activity"
ANOTHER_ENVIRONMENT: Final = "another_environment"
ANOTHER_PRODUCTION_FLAG: Final = "another_production_flag"
ANOTHER_BUILD: Final = "another_build"
ANOTHER_EXTERNAL_IMAGE: Final = "another_external_image"
# A record of an external image scan names another image than the one the run was opened to scan.
ANOTHER_SCANNED_IMAGE: Final = "another_scanned_image"
RECORD_NOT_LISTED: Final = "record_not_listed"
RECORD_REFUSED_BY_THE_SERVER: Final = "record_refused_by_the_server"
RECORD_NOT_CHECKED_BY_THE_SERVER: Final = "record_not_checked_by_the_server"
RECORD_IS_A_CONFLICTING_UPLOAD: Final = "record_is_a_conflicting_upload"
RUN_NOT_OPENED_BY_THE_SERVER: Final = "run_not_opened_by_the_server"
REFERENCE_TIME_DIFFERS: Final = "reference_time_differs"
BUNDLE_DIFFERS: Final = "bundle_differs"
ENFORCEMENT_MODE_DIFFERS: Final = "enforcement_mode_differs"
# A stage names other checks enforced in advisory mode than the run's settings list.
CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER: Final = "checks_enforced_in_advisory_mode_differ"
SCANNER_CHECK_MAPPING_DIFFERS: Final = "scanner_check_mapping_differs"
BUNDLE_OF_ANOTHER_SERVER: Final = "bundle_of_another_server"
# A stage loaded a bundle signed by a key the reader does not hold, so it cannot tell whose key it is. A verification
# report gives the record undecided for this (``signing_key_not_held``); every other reader refuses it.
BUNDLE_SIGNING_KEY_NOT_HELD: Final = "bundle_signing_key_not_held"
STAGE_NOT_LISTED: Final = "stage_not_listed"
SERVED_PART_DIFFERS: Final = "served_part_differs"
CI_JOB_DIFFERS: Final = "ci_job_differs"
# An evaluation input of a stage names another verified source than the CI job the statement signs for that stage.
VERIFIED_SOURCE_DIFFERS: Final = "verified_source_differs"
REQUIRED_ASSERTIONS_DIFFER: Final = "required_assertions_differ"
# The record's own coverage says a stage holds no evaluation of more required assertions than the statement lists as
# unanswered results of the unit at that stage.
REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED: Final = "required_results_left_out_not_listed"
# A stage that loaded the server's bundle lists other assertions as outside its activity than the run's settings do.
ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER: Final = "assertions_outside_the_activity_differ"
EXPECTED_STAGES_DIFFER: Final = "expected_stages_differ"
# The pipeline definitions the record's environment allows, or the unknown marker it holds in their place, are not
# those the run's settings name.
ALLOWED_PIPELINE_DEFINITIONS_DIFFER: Final = "allowed_pipeline_definitions_differ"
# The word "token" in the reason codes below names the server's upload token, not a secret, so the lint rule that looks
# for passwords in names does not apply to them.
SCANNER_REPORT_WRITTEN_BEFORE_TOKEN_ISSUED: Final = "scanner_report_written_before_token_issued"  # noqa: S105
# An image build's scanner report was written after the run ended, which no report of the run's stage can be.
SCANNER_REPORT_WRITTEN_AFTER_RUN_ENDED: Final = "scanner_report_written_after_run_ended"
# The statement says the server issued a stage its reply before it issued the stage's token, which it never does.
REPLY_ISSUED_BEFORE_TOKEN_ISSUED: Final = "reply_issued_before_token_issued"  # noqa: S105
# What a stage says it was held to for its scanners (``Activity.stated_scan_settings``) is not what the run's settings
# say: other scanner groups; a vulnerability database its scans matched against other than the one the settings name,
# by its registry, digest, size, schema version or build time; another database age limit; another scanner pin.
SCANNER_REQUIREMENTS_DIFFER: Final = "scanner_requirements_differ"
VULNERABILITY_DATABASE_DIFFERS: Final = "vulnerability_database_differs"
VULNERABILITY_DATABASE_AGE_LIMIT_DIFFERS: Final = "vulnerability_database_age_limit_differs"
SCANNER_PIN_DIFFERS: Final = "scanner_pin_differs"
# A record of a runtime check was resolved against other applied identities documents, or other bindings of them, than
# those the run's settings name; its reading covered a cloud account the settings do not expect for the environment; or
# it keeps another document of the resources that resolve to no unit than the one the statement signs.
ANOTHER_APPLIED_IDENTITIES: Final = "another_applied_identities"
ANOTHER_CLOUD_ACCOUNT: Final = "another_cloud_account"
ANOTHER_UNRESOLVED_RESOURCES: Final = "another_unresolved_resources"
# A runtime check says it read the cloud more than a scan may take before the runtime stage's token was issued
# (``runtime_differences.RUNTIME_SCAN_ALLOWANCE_SECONDS``), or after the run ended, allowing for the runner's clock.
READING_MADE_TOO_LONG_BEFORE_THE_TOKEN: Final = "reading_made_too_long_before_the_token"  # noqa: S105
READING_MADE_AFTER_THE_RUN_ENDED: Final = "reading_made_after_the_run_ended"
# A runtime check's drift check says its first reading was made more than a scan may take before the runtime stage's
# token was issued, or its second after the run ended, allowing for the runner's clock.
DRIFT_READING_MADE_TOO_LONG_BEFORE_THE_TOKEN: Final = "drift_reading_made_too_long_before_the_token"  # noqa: S105
DRIFT_READING_MADE_AFTER_THE_RUN_ENDED: Final = "drift_reading_made_after_the_run_ended"
# The run's settings refuse an exception approved by the person who started the run, or by someone the server could not
# tell apart from them, and a stage's kept copy of its served exceptions holds one.
EXCEPTION_THE_SETTINGS_REFUSE_SERVED: Final = "exception_the_settings_refuse_served"
# A stage's kept approvals include an ``independent`` one of a CI deployment review whose approver is the account the
# run statement names as the run's starter, or as the starter of the attempt the approval is for
# (``approval_differences``).
INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER: Final = "independent_approval_by_the_run_or_attempt_starter"
# A stage's kept approvals include one that says its approver is not an author of the change, whose account is the
# account of a writer in an author role that the stage's commit review lists (``approval_differences``).
NOT_AN_AUTHOR_APPROVAL_BY_AN_AUTHOR: Final = "not_an_author_approval_by_an_author"
# The run's settings do not count an approval by an author of the change, and a stage's kept approvals include one the
# policy permitted.
AUTHOR_APPROVAL_THE_SETTINGS_REFUSE: Final = "author_approval_the_settings_refuse"
# Why a server refuses a record whose policy results it decided again (``AcceptedRecord.policy_results_decided_again``),
# as it states in ``gaps.refused_records``: the results it got differ from the record's, or the record states a process
# failure where the server got ``fail`` or ``unknown``; an evaluation input is missing or does not hold (it is not about
# the evaluation that names it, it differs from the record in a part ``kept_inputs`` compares, or it is not the server's
# own reply); the assertion an evaluation names is not in the bundle the server served; the evaluations went
# over the server's limit on time, memory or input size, or the server's own evaluator failed each time it tried one
# (``opa.limits``).
POLICY_RESULTS_DIFFER_FROM_THE_SERVER: Final = "policy_results_differ_from_the_server"
EVALUATION_INPUT_DOES_NOT_HOLD: Final = "evaluation_input_does_not_hold"
ASSERTION_NOT_IN_THE_SERVED_BUNDLE: Final = "assertion_not_in_the_served_bundle"
POLICY_EVALUATION_EXCEEDED_THE_SERVER_BUDGET: Final = "policy_evaluation_exceeded_the_server_budget"
POLICY_RESULTS_REFUSALS: Final = frozenset(
    {
        POLICY_RESULTS_DIFFER_FROM_THE_SERVER,
        EVALUATION_INPUT_DOES_NOT_HOLD,
        ASSERTION_NOT_IN_THE_SERVED_BUNDLE,
        POLICY_EVALUATION_EXCEEDED_THE_SERVER_BUDGET,
    }
)
RECORD_DIFFERENCES: Final = frozenset(
    {
        ANOTHER_RUN,
        ANOTHER_UNIT,
        ANOTHER_ACTIVITY,
        ANOTHER_ENVIRONMENT,
        ANOTHER_PRODUCTION_FLAG,
        ANOTHER_BUILD,
        ANOTHER_EXTERNAL_IMAGE,
        ANOTHER_SCANNED_IMAGE,
        RECORD_NOT_LISTED,
        RECORD_REFUSED_BY_THE_SERVER,
        RECORD_NOT_CHECKED_BY_THE_SERVER,
        RECORD_IS_A_CONFLICTING_UPLOAD,
        RUN_NOT_OPENED_BY_THE_SERVER,
        STAGE_NOT_LISTED,
        REFERENCE_TIME_DIFFERS,
        BUNDLE_DIFFERS,
        BUNDLE_OF_ANOTHER_SERVER,
        BUNDLE_SIGNING_KEY_NOT_HELD,
        ENFORCEMENT_MODE_DIFFERS,
        CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER,
        SCANNER_CHECK_MAPPING_DIFFERS,
        SERVED_PART_DIFFERS,
        CI_JOB_DIFFERS,
        VERIFIED_SOURCE_DIFFERS,
        REQUIRED_ASSERTIONS_DIFFER,
        REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED,
        ASSERTIONS_OUTSIDE_THE_ACTIVITY_DIFFER,
        EXPECTED_STAGES_DIFFER,
        ALLOWED_PIPELINE_DEFINITIONS_DIFFER,
        SCANNER_REPORT_WRITTEN_BEFORE_TOKEN_ISSUED,
        SCANNER_REPORT_WRITTEN_AFTER_RUN_ENDED,
        REPLY_ISSUED_BEFORE_TOKEN_ISSUED,
        SCANNER_REQUIREMENTS_DIFFER,
        VULNERABILITY_DATABASE_DIFFERS,
        VULNERABILITY_DATABASE_AGE_LIMIT_DIFFERS,
        SCANNER_PIN_DIFFERS,
        EXCEPTION_THE_SETTINGS_REFUSE_SERVED,
        INDEPENDENT_APPROVAL_BY_THE_RUN_OR_ATTEMPT_STARTER,
        NOT_AN_AUTHOR_APPROVAL_BY_AN_AUTHOR,
        AUTHOR_APPROVAL_THE_SETTINGS_REFUSE,
        ANOTHER_APPLIED_IDENTITIES,
        ANOTHER_CLOUD_ACCOUNT,
        ANOTHER_UNRESOLVED_RESOURCES,
        READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
        READING_MADE_AFTER_THE_RUN_ENDED,
        DRIFT_READING_MADE_TOO_LONG_BEFORE_THE_TOKEN,
        DRIFT_READING_MADE_AFTER_THE_RUN_ENDED,
    }
)

# An accepted record that is not the one that counts at its stage: a later record replaced it.
RECORD_NOT_THE_ONE_THAT_COUNTS: Final = "record_not_the_one_that_counts"
# The run exceeded its upload budget and the server refused every later upload without listing it: a record the
# statement does not list may have been one of them.
RECORD_MAY_HAVE_BEEN_REFUSED_FOR_THE_UPLOAD_BUDGET: Final = "record_may_have_been_refused_for_the_upload_budget"
# The statement lists the record's bytes as refused or not checked in another entry too, beside the entry that lists
# the record.
RECORD_ALSO_LISTED_ELSEWHERE: Final = "record_also_listed_elsewhere"
# The record's upload is the one that exceeded the run's upload budget.
RECORD_EXCEEDED_THE_UPLOAD_BUDGET: Final = "record_exceeded_the_upload_budget"
# The record's image was accepted by its digest in place of an accepted build, and no scan of it can be read.
EXTERNAL_IMAGE_ACCEPTED_BY_ITS_DIGEST: Final = "external_image_accepted_by_its_digest"
# The record's image was accepted by its digest in place of an accepted build, and its vulnerability checks read the
# most recent scan run of that digest that read every platform image without an undecided result, or the most recent
# one when none did.
EXTERNAL_IMAGE_SCANNED: Final = "external_image_scanned"
RECORD_NOTES: Final = frozenset(
    {
        RECORD_NOT_THE_ONE_THAT_COUNTS,
        RECORD_ALSO_LISTED_ELSEWHERE,
        RECORD_MAY_HAVE_BEEN_REFUSED_FOR_THE_UPLOAD_BUDGET,
        RECORD_EXCEEDED_THE_UPLOAD_BUDGET,
        EXTERNAL_IMAGE_ACCEPTED_BY_ITS_DIGEST,
        EXTERNAL_IMAGE_SCANNED,
    }
)

# How a re-issued statement differs from the statement it replaces: the replaced statement given is not the one it
# names by digest, or was signed with another key than it names; the replaced statement is itself a re-issue made
# later; its subjects differ; or a field of its predicate other than ``replaces`` and ``reissued_at`` differs.
REPLACED_DIGEST_DIFFERS: Final = "replaced_digest_differs"
REPLACED_KEY_DIFFERS: Final = "replaced_key_differs"
REISSUED_BEFORE_THE_STATEMENT_IT_REPLACES: Final = "reissued_before_the_statement_it_replaces"
SUBJECTS_DIFFER: Final = "subjects_differ"
PREDICATE_DIFFERS: Final = "predicate_differs"
REISSUE_DIFFERENCES: Final = frozenset(
    {
        REPLACED_DIGEST_DIFFERS,
        REPLACED_KEY_DIFFERS,
        REISSUED_BEFORE_THE_STATEMENT_IT_REPLACES,
        SUBJECTS_DIFFER,
        PREDICATE_DIFFERS,
    }
)


class RunStatementError(EnvelopeError):
    """A run statement refused: ``reason`` is its code, of ``NOT_A_RUN_STATEMENT`` or ``RUN_STATEMENT_DOES_NOT_HOLD``,
    and the message says why in a sentence."""
