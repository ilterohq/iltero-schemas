"""What a verification report says of the trust level must agree with its trust root, its run statement and its
property results."""

from __future__ import annotations

from collections.abc import Mapping

from iltero_schemas.models.common.report_trust import (
    NO_STATEMENT_REASONS,
    OTHER_RECORD_WRONG_FILE,
    RECORDS_OF_THE_UNIT_DISAGREE,
    RUN_STATEMENT_KEY_NOT_HELD,
    WITH_A_PROBLEM_REASONS,
    AssignedTrustLevel,
    RunStatementFindings,
    StatementTrustRoot,
)
from iltero_schemas.models.common.run_statement import ACCEPTED_LISTINGS
from iltero_schemas.models.common.verification_states import (
    BUNDLE_SIGNATURE_CHECKED,
    INTEGRITY_FAILED,
    NOT_GIVEN_RESULTS,
    REFUSED_BY_SERVER,
    RUN_STATEMENT,
    Result,
)
from iltero_schemas.statement.reasons import KEY_NOT_TRUSTED, POLICY_RESULTS_REFUSALS, SCANNER_RESULTS_REFUSALS

__all__ = ["statement_key_not_held", "trust_level_problem"]

# The reasons that may stand beside a run statement whose only problem is that the reader does not hold its key.
_BESIDE_A_STATEMENT_KEY_NOT_HELD = frozenset(
    {"integrity_failed", RECORDS_OF_THE_UNIT_DISAGREE, RUN_STATEMENT_KEY_NOT_HELD}
)


def statement_key_not_held(found: RunStatementFindings | None) -> bool:
    """Whether the run statement's only problem is that the reader does not hold the key it names, so its signature was
    not checked."""
    return found is not None and [problem.reason for problem in found.problems] == [KEY_NOT_TRUSTED]


def trust_level_problem(
    level: AssignedTrustLevel,
    root: StatementTrustRoot | None,
    found: RunStatementFindings | None,
    results: Mapping[str, Result],
) -> str | None:
    """Why the trust level, the trust root, the run statement's findings and the property ``results`` of one report
    conflict, or None when they agree. What the report says of the other records of the unit is checked apart
    (``report_trust_unit_records``)."""
    integrity = results["integrity"]
    reason = level.reason
    verified = found is not None and found.digest is not None
    problems = found is not None and bool(found.problems)
    key_not_held = statement_key_not_held(found)
    policy_enforced = level.level == "policy_enforced"
    accepted_without_problem = verified and found is not None and found.listed_as in ACCEPTED_LISTINGS and not problems
    signed = [
        name for name, result in results.items() if result[0] == "verified" and result != BUNDLE_SIGNATURE_CHECKED
    ]
    rules = (
        ((root is not None) == verified, "a report names a trust root exactly when a run statement verified"),
        (
            reason not in NO_STATEMENT_REASONS or found is None,
            f"a record whose trust level reason is {reason} was given no run statement",
        ),
        (
            not problems
            or key_not_held
            or reason in WITH_A_PROBLEM_REASONS - {RECORDS_OF_THE_UNIT_DISAGREE, OTHER_RECORD_WRONG_FILE},
            "a run statement with a problem gives a trust level whose reason says so",
        ),
        (
            key_not_held or reason != RUN_STATEMENT_KEY_NOT_HELD,
            "a record whose trust level reason is run_statement_key_not_held was given a run statement whose only "
            "problem is key_not_trusted",
        ),
        (
            not key_not_held or reason in _BESIDE_A_STATEMENT_KEY_NOT_HELD,
            "a run statement whose only problem is key_not_trusted gives the trust level reason "
            "run_statement_key_not_held, or a reason that comes before it",
        ),
        (
            reason != "run_statement_does_not_hold" or problems,
            "a run statement that does not hold has a problem the report lists",
        ),
        (
            reason != "refused_by_server" or (found is not None and found.listed_as == "refused"),
            "a record whose trust level reason is refused_by_server is one the run statement lists as refused",
        ),
        (
            reason != "not_checked_by_the_server" or (found is not None and found.listed_as == "not_checked"),
            "a record whose trust level reason is not_checked_by_the_server is one the run statement lists as not "
            "checked",
        ),
        (
            integrity in NOT_GIVEN_RESULTS.values()
            or (reason == "refused_by_server") == (integrity == REFUSED_BY_SERVER),
            "a record's integrity failed as refused_by_server exactly when its trust level reason is refused_by_server",
        ),
        (
            (reason == "integrity_failed") == (integrity == INTEGRITY_FAILED),
            "a record's integrity failed on its files exactly when its trust level reason is integrity_failed",
        ),
        (
            reason not in NOT_GIVEN_RESULTS or found is None or accepted_without_problem,
            f"a record whose trust level reason is {reason} was given no run statement, or one that "
            "verified, lists the record as accepted and has no problem",
        ),
        (
            reason in NOT_GIVEN_RESULTS
            or integrity not in NOT_GIVEN_RESULTS.values()
            or reason
            in (
                "refused_by_server",
                "not_checked_by_the_server",
                "run_statement_does_not_hold",
                RECORDS_OF_THE_UNIT_DISAGREE,
                OTHER_RECORD_WRONG_FILE,
                RUN_STATEMENT_KEY_NOT_HELD,
            ),
            "a record's integrity could not be decided for want of a file or a key only when its trust level reason is "
            "the same, records_of_the_unit_disagree, other_record_wrong_file, or the run "
            "statement's own: refused_by_server, not_checked_by_the_server, run_statement_does_not_hold or "
            "run_statement_key_not_held",
        ),
        (
            reason not in NOT_GIVEN_RESULTS or integrity == NOT_GIVEN_RESULTS[reason],
            f"a record whose trust level reason is {reason} has its integrity not decided for the same reason",
        ),
        (
            not policy_enforced or (found is not None and found.listed_as in ACCEPTED_LISTINGS),
            "a policy_enforced record is one a run statement that verified lists as accepted",
        ),
        (
            (integrity == RUN_STATEMENT) == policy_enforced,
            "a record's integrity is verified by a run statement exactly when its trust level is policy_enforced",
        ),
        (
            (found is not None and found.settings is not None) == policy_enforced,
            "a report shows a run statement's settings exactly when its trust level is policy_enforced",
        ),
        (not signed or policy_enforced, "a property is verified by a run statement only for a policy_enforced record"),
        (
            results["policy_results"][1] not in POLICY_RESULTS_REFUSALS or reason == "refused_by_server",
            "a record's policy results failed with a refusal only when its trust level reason is refused_by_server",
        ),
        (
            results["scanner_reports"][1] not in SCANNER_RESULTS_REFUSALS or reason == "refused_by_server",
            "a record's scanner reports failed with a refusal only when its trust level reason is refused_by_server",
        ),
    )
    return next((message for holds, message in rules if not holds), None)
