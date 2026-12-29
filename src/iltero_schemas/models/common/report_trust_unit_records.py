"""What a verification report says of the other accepted records of the unit must agree with the trust level."""

from __future__ import annotations

from iltero_schemas.models.common.report_trust import (
    OTHER_RECORD_WRONG_FILE,
    OTHER_RECORDS_NOT_GIVEN,
    RECORDS_OF_THE_UNIT_DISAGREE,
    RUN_STATEMENT_KEY_NOT_HELD,
    WITH_A_PROBLEM_REASONS,
    AssignedTrustLevel,
    RunStatementFindings,
)
from iltero_schemas.models.common.report_trust_agreement import statement_key_not_held
from iltero_schemas.models.common.report_unit_records import UnitRecordsFinding
from iltero_schemas.models.common.run_statement import ACCEPTED_LISTINGS
from iltero_schemas.models.common.verification_states import NOT_GIVEN_RESULTS

__all__ = ["unit_records_trust_problem"]


def unit_records_trust_problem(
    level: AssignedTrustLevel, found: RunStatementFindings | None, unit_records: UnitRecordsFinding | None
) -> str | None:
    """Why the trust level and what the report says of the other records of the unit (``unit_records``) conflict, or
    None when they agree."""
    reason = level.reason
    verified = found is not None and found.digest is not None
    accepted_without_problem = (
        found is not None and verified and found.listed_as in ACCEPTED_LISTINGS and not found.problems
    )
    lists_known = unit_records is not None and unit_records.accepted_records_not_given is not None
    disagrees = unit_records is not None and unit_records.fails_the_record(verified)
    wrong_file = unit_records is not None and unit_records.some_given_file_is_wrong
    not_compared = unit_records is not None and unit_records.some_accepted_record_is_not_compared
    rules = (
        (
            not lists_known or verified,
            "the records of a unit that were not given, given wrongly or not read are known only when a run statement "
            "verified",
        ),
        (
            not disagrees or reason in WITH_A_PROBLEM_REASONS - {OTHER_RECORD_WRONG_FILE, RUN_STATEMENT_KEY_NOT_HELD},
            "records of a unit that disagree give a trust level whose reason says so",
        ),
        (
            reason != RECORDS_OF_THE_UNIT_DISAGREE or disagrees,
            "a record whose trust level reason is records_of_the_unit_disagree has records of its unit that disagree",
        ),
        (
            reason != RECORDS_OF_THE_UNIT_DISAGREE
            or found is None
            or accepted_without_problem
            or statement_key_not_held(found),
            "a record whose trust level reason is records_of_the_unit_disagree was given no run statement, one whose "
            "key the reader does not hold, or one that verified, lists the record as accepted and has no problem",
        ),
        (
            reason != OTHER_RECORD_WRONG_FILE or wrong_file,
            "a record whose trust level reason is other_record_wrong_file has an accepted record of its unit "
            "whose given file is not that record",
        ),
        (
            not wrong_file or reason in WITH_A_PROBLEM_REASONS,
            "an accepted record of a unit whose given file is not that record gives a trust level whose reason says a "
            "problem was found",
        ),
        (
            reason not in (OTHER_RECORD_WRONG_FILE, OTHER_RECORDS_NOT_GIVEN) or accepted_without_problem,
            "a record whose trust level reason is other_record_wrong_file or other_records_not_given has a run "
            "statement that verified, lists the record as accepted and has no problem",
        ),
        (
            reason != OTHER_RECORDS_NOT_GIVEN or not_compared,
            "a record whose trust level reason is other_records_not_given has an accepted record of its unit that was "
            "not given or not read",
        ),
        (
            not not_compared or reason in WITH_A_PROBLEM_REASONS | {*NOT_GIVEN_RESULTS, OTHER_RECORDS_NOT_GIVEN},
            "a record with an accepted record of its unit that was not given or not read is not policy_enforced, and "
            "its reason is a problem, runtime_files_not_given, signing_key_not_held or other_records_not_given",
        ),
    )
    return next((message for holds, message in rules if not holds), None)
