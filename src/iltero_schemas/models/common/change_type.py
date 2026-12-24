"""The names of the change types and activities the contract knows.

A **change type** is the kind of thing a change changes; an **activity** is
one kind of work a single record describes. The names stand alone, so every
module that names a change type, from an assertion to a record, uses this one
list (``change_types`` holds what each declares).
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import Final, Literal

__all__ = [
    "ActivityName",
    "CHANGE_TYPE_OF",
    "CHANGE_TYPE_SEGMENT",
    "CHECKED_CONTENT_KIND_OF",
    "COMMON_SEGMENT",
    "ChangeTypeName",
    "EXTERNAL_IMAGE_SCAN_ACTIVITY",
    "IAC_CHANGE_ACTIVITY",
    "IAC_CHANGE_TYPE",
    "IAC_RUNTIME_CHECK_ACTIVITY",
    "IMAGE_BUILD_ACTIVITY",
    "IMAGE_DEPLOY_ACTIVITY",
    "IMAGE_RELEASE_TYPE",
]

# The change types the contract knows. Anything else is refused.
ChangeTypeName = Literal["iac_change", "image_release"]
# The activities the contract knows, each the name of a record body.
ActivityName = Literal["iac_change", "iac_runtime_check", "image_build", "image_deploy", "external_image_scan"]
# The change type of a change made with an infrastructure-as-code (IaC) tool, whichever tool made it, its activity of
# the same name, and its activity that reads what is deployed in one environment and changes nothing.
IAC_CHANGE_TYPE: Final = "iac_change"
IAC_CHANGE_ACTIVITY: Final = "iac_change"
IAC_RUNTIME_CHECK_ACTIVITY: Final = "iac_runtime_check"
# The change type of a container image released to an environment, its activity that builds the image, its activity
# that deploys a built image to one environment, and its activity that scans an image another party built.
IMAGE_RELEASE_TYPE: Final = "image_release"
IMAGE_BUILD_ACTIVITY: Final = "image_build"
IMAGE_DEPLOY_ACTIVITY: Final = "image_deploy"
EXTERNAL_IMAGE_SCAN_ACTIVITY: Final = "external_image_scan"
# The change type each activity belongs to.
CHANGE_TYPE_OF: Mapping[ActivityName, ChangeTypeName] = MappingProxyType(
    {
        IAC_CHANGE_ACTIVITY: IAC_CHANGE_TYPE,
        IAC_RUNTIME_CHECK_ACTIVITY: IAC_CHANGE_TYPE,
        IMAGE_BUILD_ACTIVITY: IMAGE_RELEASE_TYPE,
        IMAGE_DEPLOY_ACTIVITY: IMAGE_RELEASE_TYPE,
        EXTERNAL_IMAGE_SCAN_ACTIVITY: IMAGE_RELEASE_TYPE,
    }
)
# The kind of content each activity's evaluations check: a plan, the resources deployed in an environment, or a
# container image.
CHECKED_CONTENT_KIND_OF: Mapping[ActivityName, Literal["plan", "deployed_resources", "container_image"]] = (
    MappingProxyType(
        {
            IAC_CHANGE_ACTIVITY: "plan",
            IAC_RUNTIME_CHECK_ACTIVITY: "deployed_resources",
            IMAGE_BUILD_ACTIVITY: "container_image",
            IMAGE_DEPLOY_ACTIVITY: "container_image",
            EXTERNAL_IMAGE_SCAN_ACTIVITY: "container_image",
        }
    )
)


# Each change type as the second segment of an assertion id names it, and the segment of an assertion about every
# change type (``change_type: null``). A new change type adds its row.
CHANGE_TYPE_SEGMENT: Mapping[ChangeTypeName, str] = MappingProxyType(
    {IAC_CHANGE_TYPE: "IAC", IMAGE_RELEASE_TYPE: "IMAGE"}
)
COMMON_SEGMENT: Final = "COMMON"
