"""Where a setting the server holds a run to came from: the server's default, the server's build policy, or the
environment's policy. A setting a policy set names the policy version that set it; the server's default names none."""

from __future__ import annotations

from typing import Final, Literal

__all__ = [
    "BUILD_POLICY_SOURCE",
    "ENVIRONMENT_POLICY_SOURCE",
    "SERVER_DEFAULT_SOURCE",
    "SettingSource",
    "names_its_policy_version",
]

SettingSource = Literal["server_default", "build_policy", "environment_policy"]
SERVER_DEFAULT_SOURCE: Final = "server_default"
BUILD_POLICY_SOURCE: Final = "build_policy"
ENVIRONMENT_POLICY_SOURCE: Final = "environment_policy"


def names_its_policy_version(source: SettingSource, policy_version: str | None) -> bool:
    """Whether a setting from ``source`` names its policy version exactly when a policy set it."""
    return (policy_version is not None) == (source != SERVER_DEFAULT_SOURCE)
