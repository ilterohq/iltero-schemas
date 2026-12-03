"""Why a run statement is refused, as one reason code per refusal, and how a record differs from one.

The refusals fall in two groups. ``NOT_A_RUN_STATEMENT``: the bytes are not a run statement: not an envelope as this
contract writes one, or a payload that is not the canonical JSON of a run statement. ``RUN_STATEMENT_DOES_NOT_HOLD``:
the bytes are a signed envelope that cannot be relied on: it carries more or fewer than one signature, its key is not
trusted, of another purpose, revoked or of another server than the statement names, its signature does not verify,
or the run ended before the key's status began or after it was retired. A re-issued statement is checked against the
time it was re-issued instead of the run's end, and is refused when the key of the statement it replaces is not one
the trust set holds for run statements of the same server, is not revoked, was retired or revoked before the run
ended, or is its own key, or when it says it was re-issued before the run ended, outside its key's validity or before
the replaced key was revoked. The key's purpose,
trust and revocation and the signature are found before the payload is read. A signature carries no trusted time, so
the checks of the key's dates are ones of consistency only.

``REISSUE_DIFFERENCES`` are the ways a re-issued statement is not the statement it replaces re-issued
(``reissue.reissue_differences``).

``RECORD_DIFFERENCES`` are the ways a statement that verified differs from a record it is read with
(``differences.compare_record``), the statement of another run (``ANOTHER_RUN``) among them. ``RECORD_NOTES`` are what
a comparison says that is not a difference.
"""

from __future__ import annotations

from typing import Final

# The envelope's refusals keep their codes; they are defined with the envelope and re-exported here.
from iltero_schemas.envelope import ANOTHER_PAYLOAD_TYPE as ANOTHER_PAYLOAD_TYPE
from iltero_schemas.envelope import NOT_AN_ENVELOPE as NOT_AN_ENVELOPE
from iltero_schemas.envelope import NOT_EXACTLY_ONE_SIGNATURE as NOT_EXACTLY_ONE_SIGNATURE
from iltero_schemas.envelope import NOT_JSON as NOT_JSON
from iltero_schemas.envelope import PAYLOAD_NOT_BASE64 as PAYLOAD_NOT_BASE64
from iltero_schemas.envelope import PAYLOAD_NOT_CANONICAL as PAYLOAD_NOT_CANONICAL
from iltero_schemas.envelope import SIGNATURE_INVALID as SIGNATURE_INVALID
from iltero_schemas.envelope import TOO_LARGE as TOO_LARGE
from iltero_schemas.envelope import EnvelopeError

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

KEY_OF_ANOTHER_PURPOSE: Final = "key_of_another_purpose"
KEY_REVOKED: Final = "key_revoked"
KEY_NOT_TRUSTED: Final = "key_not_trusted"
KEY_OF_ANOTHER_SERVER: Final = "key_of_another_server"
KEY_NOT_VALID_AT_THE_RUN_END: Final = "key_not_valid_at_the_run_end"
# The refusals of a re-issued statement (``RunClosePredicate.replaces``).
ISSUED_BEFORE_THE_RUN_ENDED: Final = "issued_before_the_run_ended"
KEY_NOT_VALID_AT_THE_REISSUE: Final = "key_not_valid_at_the_reissue"
REPLACED_KEY_NOT_TRUSTED: Final = "replaced_key_not_trusted"
REPLACED_KEY_OF_ANOTHER_PURPOSE: Final = "replaced_key_of_another_purpose"
REPLACED_KEY_OF_ANOTHER_SERVER: Final = "replaced_key_of_another_server"
REPLACED_KEY_NOT_REVOKED: Final = "replaced_key_not_revoked"
REPLACED_KEY_RETIRED_BEFORE_THE_RUN_ENDED: Final = "replaced_key_retired_before_the_run_ended"
REISSUED_BY_THE_REPLACED_KEY: Final = "reissued_by_the_replaced_key"
REISSUED_BEFORE_THE_REVOCATION: Final = "reissued_before_the_revocation"
RUN_STATEMENT_DOES_NOT_HOLD: Final = frozenset(
    {
        KEY_NOT_VALID_AT_THE_RUN_END,
        ISSUED_BEFORE_THE_RUN_ENDED,
        KEY_NOT_VALID_AT_THE_REISSUE,
        REPLACED_KEY_NOT_TRUSTED,
        REPLACED_KEY_OF_ANOTHER_PURPOSE,
        REPLACED_KEY_OF_ANOTHER_SERVER,
        REPLACED_KEY_NOT_REVOKED,
        REPLACED_KEY_RETIRED_BEFORE_THE_RUN_ENDED,
        REISSUED_BY_THE_REPLACED_KEY,
        REISSUED_BEFORE_THE_REVOCATION,
        SIGNATURE_INVALID,
        NOT_EXACTLY_ONE_SIGNATURE,
        KEY_OF_ANOTHER_PURPOSE,
        KEY_REVOKED,
        KEY_NOT_TRUSTED,
        KEY_OF_ANOTHER_SERVER,
    }
)


ANOTHER_RUN: Final = "another_run"
ANOTHER_UNIT: Final = "another_unit"
ANOTHER_ACTIVITY: Final = "another_activity"
ANOTHER_ENVIRONMENT: Final = "another_environment"
ANOTHER_BUILD: Final = "another_build"
ANOTHER_EXTERNAL_IMAGE: Final = "another_external_image"
# A record of an external image scan names another image than the one the run was opened to scan.
ANOTHER_SCANNED_IMAGE: Final = "another_scanned_image"
RECORD_NOT_LISTED: Final = "record_not_listed"
RECORD_REFUSED_BY_THE_SERVER: Final = "record_refused_by_the_server"
RECORD_IS_A_CONFLICTING_UPLOAD: Final = "record_is_a_conflicting_upload"
RUN_NOT_OPENED_BY_THE_SERVER: Final = "run_not_opened_by_the_server"
REFERENCE_TIME_DIFFERS: Final = "reference_time_differs"
BUNDLE_DIFFERS: Final = "bundle_differs"
ENFORCEMENT_MODE_DIFFERS: Final = "enforcement_mode_differs"
# A stage names other checks enforced in advisory mode than the run's settings list.
CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER: Final = "checks_enforced_in_advisory_mode_differ"
SCANNER_CHECK_MAPPING_DIFFERS: Final = "scanner_check_mapping_differs"
BUNDLE_OF_ANOTHER_SERVER: Final = "bundle_of_another_server"
STAGE_NOT_LISTED: Final = "stage_not_listed"
SERVED_PART_DIFFERS: Final = "served_part_differs"
CI_JOB_DIFFERS: Final = "ci_job_differs"
# An evaluation input of a stage names another verified source than the CI job the statement signs for that stage.
VERIFIED_SOURCE_DIFFERS: Final = "verified_source_differs"
REQUIRED_ASSERTIONS_DIFFER: Final = "required_assertions_differ"
# The record's own coverage says a stage holds no evaluation of more required assertions than the statement lists as
# unanswered results of the unit at that stage.
REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED: Final = "required_results_left_out_not_listed"
EXPECTED_STAGES_DIFFER: Final = "expected_stages_differ"
# The pipeline definitions the record's environment allows, or the unknown marker it holds in their place, are not
# those the run's settings name.
ALLOWED_PIPELINE_DEFINITIONS_DIFFER: Final = "allowed_pipeline_definitions_differ"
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
# The run's settings refuse an exception approved by the person who started the run, or by someone the server could not
# tell apart from them, and a stage's kept copy of its served exceptions holds one.
EXCEPTION_THE_SETTINGS_REFUSE_SERVED: Final = "exception_the_settings_refuse_served"
RECORD_DIFFERENCES: Final = frozenset(
    {
        ANOTHER_RUN,
        ANOTHER_UNIT,
        ANOTHER_ACTIVITY,
        ANOTHER_ENVIRONMENT,
        ANOTHER_BUILD,
        ANOTHER_EXTERNAL_IMAGE,
        ANOTHER_SCANNED_IMAGE,
        RECORD_NOT_LISTED,
        RECORD_REFUSED_BY_THE_SERVER,
        RECORD_IS_A_CONFLICTING_UPLOAD,
        RUN_NOT_OPENED_BY_THE_SERVER,
        STAGE_NOT_LISTED,
        REFERENCE_TIME_DIFFERS,
        BUNDLE_DIFFERS,
        BUNDLE_OF_ANOTHER_SERVER,
        ENFORCEMENT_MODE_DIFFERS,
        CHECKS_ENFORCED_IN_ADVISORY_MODE_DIFFER,
        SCANNER_CHECK_MAPPING_DIFFERS,
        SERVED_PART_DIFFERS,
        CI_JOB_DIFFERS,
        VERIFIED_SOURCE_DIFFERS,
        REQUIRED_ASSERTIONS_DIFFER,
        REQUIRED_RESULTS_LEFT_OUT_NOT_LISTED,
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
    }
)

# An accepted record that is not the one that counts at its stage: a later record replaced it.
RECORD_NOT_THE_ONE_THAT_COUNTS: Final = "record_not_the_one_that_counts"
# The run exceeded its upload budget and the server refused every later upload without listing it: a record the
# statement does not list may have been one of them.
RECORD_MAY_HAVE_BEEN_REFUSED_FOR_THE_UPLOAD_BUDGET: Final = "record_may_have_been_refused_for_the_upload_budget"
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
