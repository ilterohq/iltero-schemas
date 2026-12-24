"""Every change type the contract knows, and every activity of each, by name."""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from iltero_schemas.change_types.common.activity import Activity, ChangeType
from iltero_schemas.change_types.iac.change import IAC_CHANGE
from iltero_schemas.change_types.iac.runtime_check import IAC_RUNTIME_CHECK
from iltero_schemas.change_types.image.build import IMAGE_BUILD
from iltero_schemas.change_types.image.deploy import IMAGE_DEPLOY
from iltero_schemas.change_types.image.scan import EXTERNAL_IMAGE_SCAN
from iltero_schemas.models.common.change_type import IAC_CHANGE_TYPE, IMAGE_RELEASE_TYPE, ActivityName, ChangeTypeName

__all__ = ["ACTIVITIES", "CHANGE_TYPES"]

CHANGE_TYPES: Mapping[ChangeTypeName, ChangeType] = MappingProxyType(
    {
        IAC_CHANGE_TYPE: ChangeType(name=IAC_CHANGE_TYPE, activities=(IAC_CHANGE, IAC_RUNTIME_CHECK)),
        IMAGE_RELEASE_TYPE: ChangeType(
            name=IMAGE_RELEASE_TYPE, activities=(IMAGE_BUILD, IMAGE_DEPLOY, EXTERNAL_IMAGE_SCAN)
        ),
    }
)
ACTIVITIES: Mapping[ActivityName, Activity] = MappingProxyType(
    {activity.name: activity for change_type in CHANGE_TYPES.values() for activity in change_type.activities}
)
