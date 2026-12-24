"""What the server held a run to, as the run statement signs it (``run_statement.RunClosePredicate.settings``)."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.bundle import MAX_BUNDLE_ASSERTIONS
from iltero_schemas.models.common.cloud_accounts import (
    MAX_CLOUD_PROVIDERS,
    ExpectedAccounts,
    check_one_entry_per_provider,
)
from iltero_schemas.models.common.fields import (
    RUN_STAGES,
    AssertionId,
    Digest,
    EnforcementMode,
    RunStage,
    UnitName,
)
from iltero_schemas.models.common.kept_file_storage import KeptFileStorageSetting
from iltero_schemas.models.common.pipeline_definitions import AllowedPipelineDefinitions
from iltero_schemas.models.common.run_settings_values import ChangeAuthorApprovals, ExceptionsApprovedByTheRunStarter
from iltero_schemas.models.common.run_statement_gaps import in_lifecycle_order
from iltero_schemas.models.common.run_statement_subjects import ExcludedAssertion
from iltero_schemas.models.common.scanners import MAX_SCANNER_REQUIREMENTS, ScannerRequirement, check_requirement_groups
from iltero_schemas.models.common.units_file import MAX_UNITS
from iltero_schemas.models.iac.applied_identities import AppliedIdentitiesList, check_applied_identities
from iltero_schemas.models.image.deploy import DeployedImageRef
from iltero_schemas.models.image.served_databases import (
    MAX_SERVED_VULNERABILITY_DATABASES,
    ServedVulnerabilityDatabase,
    VulnerabilityDatabaseAgeLimit,
    check_served_databases,
)

__all__ = ["RunSettings"]


class RunSettings(StrictModel):
    """What the server held the run to.

    The settings name the assertion bundle the server served, by the digest of its content and of its tarball. They
    name the scanner check mapping it served, by the digest of its descriptor, and the scanner pin, by its digest. They
    give, for each expected stage, the digest of the set of assertions the stage was required to evaluate. They list
    the assertions the server excluded, the stages the run expects, the groups of scanners it requires, and the
    vulnerability databases it served the run's scans with the age limit they are measured with. They give the
    enforcement mode of the stages before the deployment; every stage after the deployment enforces. They list the
    pipeline definitions the environment allowed when the run opened, sorted, each once. They say what the server does
    with an exception approved by the person who started the run and with an approval by an author of the change, and
    name the image a scan run was opened to scan. They say what the server does when the storage of the run's kept files
    is not attested or no storage is connected. They end with the digest of the environment's policy and the digest of
    the organization's list of machine users as it stood when the run opened (``machine_users_digest``). The policy and
    the list stay with the server, so a reader cannot recompute either digest.

    Some values may be null or empty:

    - the scanner check mapping's digest and the scanner pin's digest are null when the server served none, whether
      or not the run requires a scanner;
    - ``vulnerability_databases`` is empty when the server served none;
    - ``vulnerability_database_age_limit`` is null for a run that reads no vulnerability scan;
    - ``allowed_pipeline_definitions`` is an empty list, which allows none, when the environment allows none, and is
      always empty for an image build or an external image scan, which are of no environment;
    - ``exceptions_approved_by_the_run_starter`` is null exactly when the run's activity applies no served
      exception, as for an image build, and ``change_author_approvals`` when it has no pre-deploy approval;
    - ``scanned_image`` is null exactly when the run is not an external image scan;
    - ``current_units_record_digest`` is null when no units file decided the current units, and for any run other
      than a runtime check.

    ``required_assertion_digests`` names every expected stage and no other, a stage the server required no assertion of
    by the digest of the empty set.

    What the settings name of vulnerability databases depends on the run's activity. An image build, which is of no
    environment, names the databases the server served its plan stage together with the age limit, set by the server's
    default or its build policy, and then the scanner pin the build ran its scans under. An image deploy downloads no
    database: it names the age limit, set by the server's default or the environment's policy, which its pre-deploy
    stage measures the accepted build's databases against, and its scanner groups are the environment's; the databases
    and the scanner pin are those of the accepted build's scans, which the statement signs in the unit's
    ``accepted_build``. A change made with an infrastructure as code (IaC) tool names no database, and names the scanner
    pin whenever the Iltero CLI ran one of its scanners.
    """

    bundle_content_digest: Digest
    """The content digest of the assertion bundle the server served the run: the digest of its manifest's
    ``metadata.iltero``, the same however often the bundle is signed."""
    bundle_tarball_digest: Digest
    """The digest of the signed tarball of the assertion bundle the server served the run, over the tarball's
    bytes."""
    scanner_check_mapping_descriptor_digest: Digest | None
    """The digest of the descriptor of the scanner check mapping the server served the run; null when it served
    none."""
    scanner_pin_digest: Digest | None
    """The digest of the scanner pin the run was held to: the exact scanner versions, how the Iltero CLI runs each
    scanner, and the database publishers; null when the server served none."""
    required_assertion_digests: Annotated[dict[RunStage, Digest], Field(min_length=1, max_length=len(RUN_STAGES))]
    """For each expected stage and no other, the digest of the set of assertions the stage was required to evaluate;
    a stage required to evaluate none has the digest of the empty set."""
    excluded_assertions: Annotated[list[ExcludedAssertion], Field(max_length=MAX_BUNDLE_ASSERTIONS)]
    """The assertions the server excluded from the run, sorted by id, each once."""
    expected_stages: Annotated[list[RunStage], Field(min_length=1, max_length=len(RUN_STAGES))]
    """The stages the run expects, in lifecycle order, each once."""
    scanner_requirements: Annotated[list[ScannerRequirement], Field(max_length=MAX_SCANNER_REQUIREMENTS)]
    """The groups of scanners the run requires, each needing one of its scanners; sorted by their members, each once."""
    vulnerability_databases: Annotated[
        list[ServedVulnerabilityDatabase], Field(max_length=MAX_SERVED_VULNERABILITY_DATABASES)
    ]
    """The vulnerability databases the server served the run's scans, sorted by scanner, then role, each scanner's role
    once; empty when it served none, and always empty for a run that downloads no database."""
    vulnerability_database_age_limit: VulnerabilityDatabaseAgeLimit | None
    """How many days old a vulnerability database may be, and where that limit came from. Null for a run that reads
    no vulnerability scan. For a run whose scans download their databases, as an image build's do, set exactly when
    the server served databases."""
    enforcement_mode: EnforcementMode
    """The enforcement mode of the stages before the deployment: ``enforcing``, a failed check stops the pipeline;
    ``advisory``, it is only reported. Every stage after the deployment enforces."""
    checks_enforced_in_advisory_mode: Annotated[list[AssertionId], Field(max_length=MAX_BUNDLE_ASSERTIONS)]
    """The ids of the checks that stop the pipeline even in advisory mode, sorted, each once: every check the run's
    activity always enforces, and any other the server enforces for the run; never one the run excludes."""
    allowed_pipeline_definitions: AllowedPipelineDefinitions
    """The pipeline definitions the environment allowed when the run opened, sorted, each once; an empty list allows
    none, and the list is always empty for a run for no environment."""
    exceptions_approved_by_the_run_starter: ExceptionsApprovedByTheRunStarter | None
    """What the server does with a served exception approved by the person who started the run, or by someone it
    could not tell apart from that person: ``recorded``, it serves the exception and the verification report flags one
    the record relies on; ``refused``, it serves none. Null exactly when the run's activity applies no served
    exception."""
    change_author_approvals: ChangeAuthorApprovals | None
    """What the server does with an approval by an author of the change, as the environment's policy stood when the run
    opened (``ChangeAuthorApprovals``). Null exactly when the run's activity has no pre-deploy approval."""
    when_kept_file_storage_is_not_attested: KeptFileStorageSetting
    """What the server does when the storage of the run's kept files is not attested or no storage is connected, and
    where that choice came from (``KeptFileStorageSetting``). A run it refuses never opens, so the statement of a run
    that opened and holds ``run_refused`` states an attested storage."""
    scanned_image: DeployedImageRef | None
    """The image an external image scan run was opened to scan, which its record names as the image it scanned; null
    exactly for any other run."""
    expected_cloud_accounts: Annotated[list[ExpectedAccounts], Field(max_length=MAX_CLOUD_PROVIDERS)]
    """The cloud accounts a runtime check's environment expects it to read, one entry for each cloud provider; empty
    for any other run."""
    applied_identities: AppliedIdentitiesList
    """The most recent applied identities document of each unit, recorded no later than the run opened, that a runtime
    check resolves what it reads against; each unit is one of the run's units. Empty for any other run."""
    current_units_record_digest: Digest | None
    """The digest of the accepted record of a change run whose units file decided the units current when a runtime
    check opened: the current units are those that file listed, and the server does not confirm that the project has
    no others. Null when no units file decided them, and always null for any other run."""
    units_no_longer_current: Annotated[list[UnitName], Field(max_length=MAX_UNITS)]
    """The units the server holds an applied identities document for that are no longer current, because the units
    file that decided the current units does not list them; sorted, each once. Empty when no units file decided the
    current units, and for any run other than a runtime check."""
    policy_digest: Digest
    """The digest of the environment's policy; the policy itself stays with the server, so a reader cannot recompute
    the digest."""
    machine_users_digest: Digest
    """The digest of the organization's list of machine users as it stood when the run opened; the list itself stays
    with the server."""

    @model_validator(mode="after")
    def _consistent(self) -> RunSettings:
        if not sorted_unique([excluded.id for excluded in self.excluded_assertions]):
            raise ValueError("a run's settings name each excluded assertion once, sorted by id")
        if not in_lifecycle_order(self.expected_stages):
            raise ValueError("a run's settings name each expected stage once, in the order of the lifecycle")
        if set(self.required_assertion_digests) != set(self.expected_stages):
            raise ValueError("a run's settings name the required assertions of every expected stage, and of no other")
        if not sorted_unique(self.checks_enforced_in_advisory_mode):
            raise ValueError("a run's settings name each check enforced in advisory mode once, sorted by id")
        check_requirement_groups(self.scanner_requirements)
        check_served_databases(self.vulnerability_databases)
        check_one_entry_per_provider(self.expected_cloud_accounts, "the expected cloud accounts")
        check_applied_identities(self.applied_identities)
        return self
