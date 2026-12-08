"""Change types: the kinds of change a record describes, their activities, and each activity's record body.

``CHANGE_TYPES`` and ``ACTIVITIES`` are the registry: a record's ``change`` is
the body of one activity, and the activity's declaration says which stages its
records pass through and holds the rules that compare its body with them.
"""

from iltero_schemas.change_types.common.activity import (
    Activity,
    ChangeType,
    RunType,
)
from iltero_schemas.change_types.common.applicability import (
    assertions_outside_the_activity,
    evaluates_assertion,
    evaluates_assertion_at,
)
from iltero_schemas.change_types.common.registry import ACTIVITIES, CHANGE_TYPES
from iltero_schemas.change_types.iac.change import IAC_CHANGE, IacChange, PlanRecord, not_supported_by
from iltero_schemas.change_types.iac.runtime_check import IAC_RUNTIME_CHECK, IacRuntimeCheck
from iltero_schemas.change_types.image.build import (
    IMAGE_BUILD,
    AttestationRef,
    BuildCommit,
    ImageBuild,
    ImageRef,
    ReportRef,
    TagResolution,
    check_attestation_outcome,
    check_build_metadata,
)
from iltero_schemas.change_types.image.deploy import IMAGE_DEPLOY, ImageDeploy
from iltero_schemas.change_types.image.scan import EXTERNAL_IMAGE_SCAN, ExternalImageScan
from iltero_schemas.models.common.change_type import ActivityName, ChangeTypeName
from iltero_schemas.models.common.document_names import DocumentName

__all__ = [
    "ACTIVITIES",
    "CHANGE_TYPES",
    "EXTERNAL_IMAGE_SCAN",
    "IAC_CHANGE",
    "IAC_RUNTIME_CHECK",
    "IMAGE_BUILD",
    "IMAGE_DEPLOY",
    "Activity",
    "ActivityName",
    "AttestationRef",
    "BuildCommit",
    "ChangeType",
    "ChangeTypeName",
    "DocumentName",
    "ExternalImageScan",
    "IacChange",
    "IacRuntimeCheck",
    "ImageBuild",
    "ImageDeploy",
    "ImageRef",
    "PlanRecord",
    "ReportRef",
    "RunType",
    "TagResolution",
    "assertions_outside_the_activity",
    "check_attestation_outcome",
    "check_build_metadata",
    "evaluates_assertion",
    "evaluates_assertion_at",
    "not_supported_by",
]
