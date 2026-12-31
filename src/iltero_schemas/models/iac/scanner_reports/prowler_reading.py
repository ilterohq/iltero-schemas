"""What a Prowler report says it covered: when it was read, which accounts and regions, and which resources it names.

A reading is derived from the report alone (``prowler_reading``), so a record's claim of what it covered can be checked
against the report it keeps. ``read_at`` is the time the report names for its findings; ``covers`` is the accounts and
regions the findings of mapped checks name, not what the scanner was asked to read; the regions are compared with no
setting.
"""

from __future__ import annotations

from typing import Annotated

from pydantic import Field

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Address, Timestamp
from iltero_schemas.models.iac.scanner_reports.prowler import MAX_FINDINGS, findings_of, time_as_timestamp
from iltero_schemas.models.providers.aws import AwsAccountsRead

__all__ = ["ProwlerReading", "prowler_reading"]


class ProwlerReading(StrictModel):
    """What one Prowler report covers."""

    read_at: Timestamp | None
    """When Prowler started the scan, the one time every finding of the report carries; null for a report that holds
    no finding."""
    covers: AwsAccountsRead
    """The cloud accounts and regions the report's findings of mapped checks are about, not what Prowler was asked to
    read; each list sorted, each once."""
    resource_identifiers: Annotated[list[Address], Field(max_length=MAX_FINDINGS)]
    """The Amazon Resource Names (ARNs) of the resources the report's findings of mapped checks are about, as plain
    text; sorted, each once. A finding about an account or a region as a whole names no resource."""


def prowler_reading(report: object, mapped_checks: list[str]) -> ProwlerReading:
    """The reading ``report`` is of: the time of its findings, and the accounts, regions and resources the findings of
    the checks in ``mapped_checks`` name. A finding of any other check adds nothing: it is left out, as its
    observations count it.

    A finding that names no account and region of its own, or no resource ARN in plain text, adds nothing to what is
    covered or named. ``ReportError`` for a report ``findings_of`` refuses, which is the report ``read_prowler``
    refuses."""
    _, time, findings = findings_of(report, mapped_checks)
    accounts: set[str] = set()
    regions: set[str] = set()
    arns: set[str] = set()
    for finding in findings:
        if finding is None or not finding.covered:
            continue
        accounts.add(str(finding.account))
        regions.add(str(finding.region))
        if (arn := finding.resource_arn) is not None:
            arns.add(arn)
    return ProwlerReading(
        read_at=None if time is None else time_as_timestamp(time),
        covers=AwsAccountsRead(provider="aws", accounts=sorted(accounts), regions=sorted(regions)),
        resource_identifiers=sorted(arns),
    )
