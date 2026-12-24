"""The verification reports of run statements that disagree with a record about who is an author of the change."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

__all__ = ["APPROVAL_AUTHORSHIP_REPORT_VECTORS"]

APPROVAL_AUTHORSHIP_REPORT_VECTORS: Mapping[str, Mapping[str, Any]] = {
    "iac/verification_report_run_statement_beside_an_approval_by_an_author_saying_it_is_not_one.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": (
                "iac/statement_beside_an_approval_saying_its_approver_is_not_an_author_that_the_commit_review_lists"
            )
        },
    },
    "iac/verification_report_run_statement_not_counting_an_approval_by_an_author_the_policy_permitted.json": {
        "every_accepted_record_required": False,
        "record": {
            "run_statement_case": "iac/statement_not_counting_an_approval_by_an_author_beside_one_the_policy_permitted"
        },
    },
}
