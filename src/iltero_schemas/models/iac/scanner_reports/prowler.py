"""Reading a Prowler report (``prowler --output-formats json-ocsf``) of the resources as deployed.

Prowler writes the report as a list of findings in the Open Cybersecurity Schema Framework (OCSF) format. A finding
names its check (``metadata.event_code``), its outcome (``status_code``: ``PASS``, ``FAIL`` or ``MANUAL``), the scan's
time (``time``, in epoch seconds, one value for the whole scan), the version of Prowler (``metadata.product.version``),
the cloud and account it is about (``cloud.provider``, ``cloud.account.uid``) and exactly one resource (``resources``:
its ARN, ``uid``, and its ``region``). A finding a mute list silenced keeps its ``status_code``; only ``status``
(``Suppressed``) and ``status_id`` (3) say so.

The report names the version it was written by, so the reader needs no pinned run: one report holds one version.
Holding that version to the range the scanner checks mapping accepts is the mapping's own rule, applied where the
mapping is. A report is read only against the checks the mapping names (``mapped_checks``): a finding of any other
check is counted and left out. A report that holds a muted finding is refused: the mute list is not shown, so which
checks it silenced is unknown.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.fields import Address
from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.scanner_reports.common import (
    Read,
    ReportError,
    Source,
    kept_fields,
    kept_list,
    kept_number,
    kept_object,
    kept_value,
    observations,
    unhidden_value,
)
from iltero_schemas.models.providers.aws import (
    ARN_MAX_LENGTH,
    MAX_ACCOUNTS,
    PARTITIONS,
    AwsAccountId,
    AwsRegion,
    account_and_region_of_arn,
    is_arn,
)

__all__ = [
    "ACCOUNT_OR_REGION_FORMS",
    "AWS_PROVIDER",
    "DETECTION_FINDING_CLASS",
    "FAILED",
    "Finding",
    "MAPPED_FINDING_FIELDS",
    "MAX_FINDINGS",
    "MAX_TIME",
    "PRODUCT_WORD",
    "TOOL",
    "UNMUTED_STATUS",
    "UNMUTED_STATUS_ID",
    "WORDS_FOR_AN_OUTCOME",
    "findings_of",
    "is_account_or_region_form",
    "kept_prowler",
    "read_prowler",
    "time_as_timestamp",
]

TOOL = "prowler"
# The most findings a report may list, checked once the report is parsed and before any finding is read: the value
# cap divided by the 217 values of the smallest finding measured is about 23,000, rounded up.
MAX_FINDINGS = 25_000
# The class of an OCSF finding Prowler writes (a detection finding), and the product word it writes.
DETECTION_FINDING_CLASS = 2004
PRODUCT_WORD = "prowler"
# What Prowler writes in ``cloud.provider`` for AWS, the one cloud the contract reads.
AWS_PROVIDER = "aws"
# What Prowler 5.53.0 writes for a finding no mute list silenced: ``status`` ``New`` and ``status_id`` 1. A muted
# finding keeps its ``status_code`` and writes ``Suppressed`` and 3, so a finding is accepted only with these two.
UNMUTED_STATUS = "New"
UNMUTED_STATUS_ID = 1
# What Prowler writes in ``status_code`` for a failed check.
FAILED = "FAIL"
# Every word Prowler writes in ``status_code`` for a finding that is not muted.
WORDS_FOR_AN_OUTCOME = frozenset({"PASS", FAILED, "MANUAL"})
# What a finding of a mapped check always holds: its outcome, its cloud and its resources. A report kept with a list of
# checks that leaves the check out holds none of them in its findings.
MAPPED_FINDING_FIELDS = ("status_code", "cloud", "resources")
# The latest time a report may name: the last second of the year 9999, the largest year a timestamp holds.
MAX_TIME = 253_402_300_799
_EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
# What Prowler writes where a check is about an account or a region as a whole and no resource: an identifier shaped
# like an ARN whose last part is a bare word, built from a template for the check, never a resource's own ARN. Each
# entry is the service and that word, as read from the templates of Prowler 5.53.0 (``_arn_template`` and the
# functions that build one). An ARN is one of these forms only when all six of its parts match.
ACCOUNT_OR_REGION_FORMS: Final = frozenset(
    {
        ("backup", "backup-plan"),
        ("backup", "backup-vault"),
        ("backup", "report-plan"),
        ("bedrock", "guardrails"),
        ("bedrock", "model-invocation-logging"),
        ("bedrock", "prompt-management"),
        ("cloudtrail", "trail"),
        ("config", "recorder"),
        ("directconnect", "dxcon"),
        ("dlm", "policy"),
        ("drs", "recovery-job"),
        ("ec2", "account"),
        ("ec2", "volume"),
        ("ec2", "vpc"),
        ("elasticmapreduce", "cluster"),
        ("fms", "policy"),
        ("glue", "data-catalog"),
        ("iam", "mfa"),
        ("iam", "password-policy"),
        ("iam", "role"),
        ("iam", "root"),
        ("inspector2", "inspector2"),
        ("kafka", "cluster"),
        ("logs", "log-group"),
        ("macie", "session"),
        ("rds", "account"),
        ("resource-explorer", "index"),
        ("s3", "account"),
        ("sagemaker", "processing-job"),
        ("ssm-incidents", "replication-set"),
        ("trusted-advisor", "account"),
    }
)
_ACCOUNT: TypeAdapter[str] = TypeAdapter(AwsAccountId)
_REGION: TypeAdapter[str] = TypeAdapter(AwsRegion)
_ADDRESS: TypeAdapter[str] = TypeAdapter(Address)
_BARE_WORD = re.compile(r"[a-z0-9-]+")


def is_account_or_region_form(identifier: str) -> bool:
    """Whether ``identifier`` is one of the identifiers Prowler writes for an account or a region as a whole
    (``ACCOUNT_OR_REGION_FORMS``): six parts, a partition, the service and word of a listed form, the region empty or
    a region, and an account."""
    parts = identifier.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn" or parts[1] not in PARTITIONS or not _BARE_WORD.fullmatch(parts[5]):
        return False
    if (parts[2], parts[5]) not in ACCOUNT_OR_REGION_FORMS:
        return False
    return (parts[3] == "" or _matches(_REGION, parts[3])) and _matches(_ACCOUNT, parts[4])


def _matches(adapter: TypeAdapter[str], value: object) -> bool:
    try:
        adapter.validate_python(value, strict=True)
    except ValidationError:
        return False
    return True


def _is_integer(value: object) -> bool:
    """Whether ``value`` is a whole number as JSON writes one; a truth value is not."""
    return type(value) is int


def _inside(value: object, *path: str) -> object:
    """The value at ``path`` of nested objects; None where one is absent or not an object. ``ReportError`` for an
    object or list hidden by a redaction marker, as ``opened`` says."""
    for key in path:
        value = unhidden_value(value, "a part of a finding", "an object")
        if not isinstance(value, dict):
            return None
        value = value.get(key)
    return value


def _is_resource_arn(identifier: object) -> bool:
    """Whether ``identifier`` is text a report may name a resource by: an ARN of at most ``ARN_MAX_LENGTH`` characters
    in plain text (no control characters)."""
    return (
        isinstance(identifier, str)
        and is_arn(identifier)
        and len(identifier) <= ARN_MAX_LENGTH
        and _matches(_ADDRESS, identifier)
    )


@dataclass(frozen=True)
class Finding:
    """One finding as Prowler wrote it, with the values the reader reads; each is as written, so may be of any type.

    A finding of a check the mapping does not name (``mapped`` false) holds nothing but its check: what else it says
    is never read, kept or counted as covered."""

    event_code: object
    mapped: bool
    status_code: object
    provider: object
    account: object
    # The one resource the finding is about, or None when the finding lists none or more than one.
    resource: dict[str, object] | None

    @property
    def uid(self) -> object:
        return None if self.resource is None else self.resource.get("uid")

    @property
    def region(self) -> object:
        return None if self.resource is None else self.resource.get("region")

    @property
    def names_its_place(self) -> bool:
        """Whether the finding names the account and the region it is about, as an account and a region are written."""
        return _matches(_ACCOUNT, self.account) and _matches(_REGION, self.region)

    @property
    def covered(self) -> bool:
        """Whether the finding is of a mapped check about the AWS cloud and names its account and region: it adds
        them to what the reading covers."""
        return self.mapped and self.provider == AWS_PROVIDER and self.names_its_place

    @property
    def resource_arn(self) -> str | None:
        """The ARN of the resource the finding is about, when it names its place and the resource by a valid ARN that
        is not one of ``ACCOUNT_OR_REGION_FORMS``."""
        uid = self.uid
        if self.covered and isinstance(uid, str) and _is_resource_arn(uid) and not is_account_or_region_form(uid):
            return uid
        return None


def _one_resource(finding: dict[str, Any]) -> dict[str, object] | None:
    resources = unhidden_value(finding.get("resources"), "a finding's resources", "a list")
    if not isinstance(resources, list) or len(resources) != 1:
        return None
    resource = unhidden_value(resources[0], "a finding's resource", "an object")
    return resource if isinstance(resource, dict) else None


def _check_finding(finding: dict[str, Any]) -> None:
    """Refuse a finding that is not a detection finding of Prowler, or that is not marked as one no mute list silenced:
    the finding's ``status`` must be ``New`` and its ``status_id`` the whole number 1, so a finding Prowler marked
    ``Suppressed`` (3), or that marks neither, is refused."""
    if finding.get("class_uid") != DETECTION_FINDING_CLASS or not _is_integer(finding.get("class_uid")):
        raise ReportError("the prowler report holds a finding that is not an OCSF detection finding")
    if _inside(finding, "metadata", "product", "uid") != PRODUCT_WORD:
        raise ReportError("the prowler report holds a finding of another product")
    status_id = finding.get("status_id")
    if finding.get("status") != UNMUTED_STATUS or not (_is_integer(status_id) and status_id == UNMUTED_STATUS_ID):
        raise ReportError("the prowler report holds a finding a mute list silenced or that does not say it was not")


def _check_resource_place(account: object, region: object, resource: dict[str, object] | None) -> None:
    """Refuse a finding that names its account and region and a resource ARN that names another account or another
    region. An ARN part that is empty names none, so it is not compared."""
    uid = None if resource is None else resource.get("uid")
    if not (isinstance(uid, str) and is_arn(uid) and _matches(_ACCOUNT, account) and _matches(_REGION, region)):
        return
    in_account, in_region = account_and_region_of_arn(uid)
    if (in_account is not None and in_account != account) or (in_region is not None and in_region != region):
        raise ReportError("the prowler report holds a finding about a resource of another account or region")


def _one_value(values: set[Any], what: str) -> Any:
    """The one value of ``values``, or None when there is none; ``ReportError`` for more than one."""
    if len(values) > 1:
        raise ReportError(f"the prowler report holds findings of more than one {what}")
    return next(iter(values), None)


def _version_and_time(findings: list[dict[str, Any]]) -> tuple[str | None, int | None]:
    versions: set[str] = set()
    times: set[int] = set()
    for finding in findings:
        version = _inside(finding, "metadata", "product", "version")
        if not isinstance(version, str) or not version:
            raise ReportError("the prowler report holds a finding that names no version of the tool")
        time = finding.get("time")
        if type(time) is not int or not 0 <= time <= MAX_TIME:
            raise ReportError("the prowler report holds a finding whose time is not a whole number of seconds in range")
        versions.add(version)
        times.add(time)
    return _one_value(versions, "version of the tool"), _one_value(times, "time")


def findings_of(report: object, mapped_checks: list[str]) -> tuple[str | None, int | None, list[Finding | None]]:
    """The version of Prowler and the time the report names, and its findings, each None when it is not an object.

    ``ReportError`` for a report that is not a list of at most ``MAX_FINDINGS`` findings; a finding that is not a
    detection finding of Prowler or not marked as unmuted (``UNMUTED_STATUS``); a finding of any check, mapped or not,
    whose resource ARN names another account or region than the finding's; findings that name more than one version
    or time, or a version that is not text, or a time that is not a whole number of seconds between 0 and the end of
    the year 9999; a finding of a mapped check that lacks its outcome, cloud or resources; findings about more than
    ``MAX_ACCOUNTS`` accounts or regions. The error never
    names a value of the report. A finding of a check not in ``mapped_checks`` is returned holding nothing but its
    check."""
    report = unhidden_value(report, "the whole report", "a list")
    if not isinstance(report, list):
        raise ReportError("the prowler report is not a list of findings")
    if len(report) > MAX_FINDINGS:
        raise ReportError(f"the prowler report lists more than {MAX_FINDINGS} findings")
    objects = [unhidden_value(finding, "a finding", "an object") for finding in report]
    taken = [finding for finding in objects if isinstance(finding, dict)]
    for each in taken:
        _check_finding(each)
    version, time = _version_and_time(taken)
    named = set(mapped_checks)
    findings: list[Finding | None] = []
    for finding in objects:
        if not isinstance(finding, dict):
            findings.append(None)
            continue
        event_code = _inside(finding, "metadata", "event_code")
        account, resource = _inside(finding, "cloud", "account", "uid"), _one_resource(finding)
        region = None if resource is None else resource.get("region")
        _check_resource_place(account, region, resource)
        if isinstance(event_code, str) and event_code not in named:
            findings.append(Finding(event_code, False, None, None, None, None))
        else:
            if any(field not in finding for field in MAPPED_FINDING_FIELDS):
                raise ReportError(
                    "the prowler report holds a finding of a mapped check without its outcome, cloud or resources"
                )
            findings.append(
                Finding(
                    event_code,
                    True,
                    finding.get("status_code"),
                    _inside(finding, "cloud", "provider"),
                    account,
                    resource,
                )
            )
    covered = [finding for finding in findings if finding is not None and finding.covered]
    if (
        len({finding.account for finding in covered}) > MAX_ACCOUNTS
        or len({finding.region for finding in covered}) > MAX_ACCOUNTS
    ):
        raise ReportError(f"the prowler report names more than {MAX_ACCOUNTS} accounts or regions")
    return version, time, findings


def time_as_timestamp(time: int) -> str:
    """``time``, epoch seconds, as a UTC timestamp, whatever the platform's own limits on dates."""
    return (_EPOCH + timedelta(seconds=time)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_of(finding: Finding) -> Read | None:
    """The result a finding gives, or None when it cannot be read: it names no account or region, or no ARN of at most
    ``ARN_MAX_LENGTH`` plain characters as the resource it is about."""
    uid = finding.uid
    if not finding.names_its_place:
        return None
    if not _is_resource_arn(uid) and not is_redaction_marker(uid):
        return None
    return Read(
        rule_id=finding.event_code,
        tool_status=finding.status_code,
        input_word=finding.provider,
        scanner_address=uid,
        connected_scanner_address=None,
        evaluated_keys=None,
        suppressed=False,
        list_outcome=None,
    )


def _unreadable_account_form(finding: Finding) -> Read | None:
    """The read of a finding about an account or a region whose outcome or check is hidden by a redaction marker (a
    redacted result), or is of the wrong type or a word Prowler never writes (a malformed one, None)."""
    if not (is_redaction_marker(finding.status_code) or is_redaction_marker(finding.event_code)):
        return None
    return Read(
        rule_id=finding.event_code,
        tool_status=finding.status_code,
        input_word=finding.provider,
        scanner_address=finding.uid,
        connected_scanner_address=None,
        evaluated_keys=None,
        suppressed=False,
        list_outcome=None,
    )


def read_prowler(report: object, mapped_checks: list[str], source: Source) -> ScannerObservations:
    """The observations of a Prowler report, read against the checks the scanner checks mapping names.

    A finding of a check not in ``mapped_checks`` is counted and left out, whatever it says; a finding about an
    account or a region as a whole (``ACCOUNT_OR_REGION_FORMS``) is counted and left out, and when it failed it is also
    listed, with the account and region its identifier names; one whose outcome or check is hidden by a redaction
    marker is redacted, and one whose outcome is no word Prowler writes or whose check is not text is malformed; a
    finding about a resource that names no account, region or resource ARN of its own is malformed. ``ReportError`` for
    what ``findings_of`` refuses, or a report that holds no finding (it names no version)."""
    version, _, findings = findings_of(report, mapped_checks)
    reads: list[Read | None] = []
    about_an_account_or_region = unmapped = 0
    failures: list[tuple[str, str, str | None]] = []
    for finding in findings:
        if finding is not None and not finding.mapped:
            unmapped += 1
        elif finding is not None and isinstance(finding.uid, str) and is_account_or_region_form(finding.uid):
            if not (
                isinstance(finding.status_code, str)
                and finding.status_code in WORDS_FOR_AN_OUTCOME
                and isinstance(finding.event_code, str)
            ):
                # Its outcome or check cannot be read, so it may be a failure about the whole account: not read in full.
                reads.append(_unreadable_account_form(finding))
                continue
            account, region = account_and_region_of_arn(finding.uid)
            if account is None:
                # An account form always names its account; one that does not cannot be placed, so it is not read.
                reads.append(None)
                continue
            about_an_account_or_region += 1
            if finding.status_code == FAILED:
                failures.append((finding.event_code, account, region))
        else:
            reads.append(None if finding is None else _read_of(finding))
    return observations(
        TOOL,
        version,
        reads,
        {},
        source,
        None,
        None,
        repeats_allowed=False,
        results_about_an_account_or_region=about_an_account_or_region,
        failures_about_an_account_or_region=failures,
        results_of_unmapped_checks=unmapped,
    )


# The fields of a finding a kept report holds: what the reader reads, and nothing the finding says of the resource, the
# organization or the account beyond that.
_KEPT_PRODUCT = {"uid": kept_value, "version": kept_value}
_KEPT_RESOURCE = {"uid": kept_value, "region": kept_value}
# What every finding keeps, mapped or not: what the report's own rules read.
_KEPT_EVERY_FINDING = {
    "class_uid": kept_number,
    "status": kept_value,
    "status_id": kept_number,
    "time": kept_number,
}


def _kept_metadata(metadata: dict[str, object]) -> object:
    kept = kept_fields(metadata, {"event_code": kept_value})
    if "product" in metadata:
        kept["product"] = kept_object(metadata["product"], lambda product: kept_fields(product, _KEPT_PRODUCT))
    return kept


def _kept_cloud(cloud: dict[str, object]) -> object:
    kept = kept_fields(cloud, {"provider": kept_value})
    if "account" in cloud:
        kept["account"] = kept_object(cloud["account"], lambda account: kept_fields(account, {"uid": kept_value}))
    return kept


def _is_unmapped(finding: dict[str, object], mapped_checks: list[str]) -> bool:
    metadata = finding.get("metadata")
    event_code = metadata.get("event_code") if isinstance(metadata, dict) else None
    return isinstance(event_code, str) and event_code not in mapped_checks


def _kept_finding(finding: dict[str, object], mapped_checks: list[str]) -> object:
    kept = kept_fields(finding, _KEPT_EVERY_FINDING)
    if "metadata" in finding:
        kept["metadata"] = kept_object(finding["metadata"], _kept_metadata)
    if _is_unmapped(finding, mapped_checks):
        return kept
    kept.update(kept_fields(finding, {"status_code": kept_value}))
    if "cloud" in finding:
        kept["cloud"] = kept_object(finding["cloud"], _kept_cloud)
    if "resources" in finding:
        kept["resources"] = kept_list(
            finding["resources"], lambda resource: kept_object(resource, lambda one: kept_fields(one, _KEPT_RESOURCE))
        )
    return kept


def kept_prowler(report: object, mapped_checks: list[str]) -> object:
    """A Prowler report as a stage keeps it: only what the reader reads. A finding of a check the mapping names keeps
    its class, check, outcome, mute marks, time, Prowler's version, cloud, account and the one resource's ARN and
    region. A finding of any other check keeps only what the report's own rules read (its class, product, version, time
    and mute marks) and its check, so its resource and account are never kept. A kept report holds none of the
    resource's own data (an RDS instance's endpoint, parameters or secret ARN), the account's or the organization's
    names, or any finding's text, and reads into the same observations and reading as the whole report, except that a
    resource of another account or region in a finding of an unmapped check, which the whole report is refused for,
    is not in the kept one, and neither is a ``cloud`` or ``resources`` of such a finding that a redaction marker
    hides, which the whole report is refused for too. A redaction marker the stage's redaction policy wrote is kept as
    written."""
    return kept_list(report, lambda finding: kept_object(finding, lambda each: _kept_finding(each, mapped_checks)))
