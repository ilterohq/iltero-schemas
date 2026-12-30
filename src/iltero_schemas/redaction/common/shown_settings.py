"""The settings whose name reads like a credential's but whose value is one of a few public words.

``http_tokens`` says whether a virtual machine's metadata service asks for a token, and ``authorization`` how an API
method checks its callers. Their names hold a credential's word, so redaction would hide them, and a check could never
read them. Each entry names the resource types it is shown for, its path in a resource's values and every word it
can hold. Redaction shows the value only there and only when it is exactly one of those words: anything else at the same
path is hidden like any credential. Three things stay hidden: a value the tool marked sensitive, a path the
project hides, and a copy of a sensitive value of at least ``REUSE_MIN_CHARS`` characters. A shorter copy is not
searched for.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from iltero_schemas.redaction.common.paths import PathKey, PathPattern, TreePath, parse_path

__all__ = ["SHOWN_SETTINGS", "ShownSetting", "shown_settings_in"]


@dataclass(frozen=True)
class ShownSetting:
    """One setting: the resource types it is shown for, its path in a resource's values and the words it can hold."""

    resource_types: tuple[str, ...]
    path: PathPattern
    words: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {"resource_types": list(self.resource_types), "path": self.path.text, "words": list(self.words)}


SHOWN_SETTINGS: tuple[ShownSetting, ...] = (
    ShownSetting(
        ("aws_api_gateway_method",),
        parse_path("authorization"),
        ("AWS_IAM", "COGNITO_USER_POOLS", "CUSTOM", "NONE"),
    ),
    ShownSetting(
        ("aws_instance", "aws_launch_configuration", "aws_launch_template", "aws_spot_instance_request"),
        parse_path("metadata_options[*].http_tokens"),
        ("optional", "required"),
    ),
)


def _values_at(value: Any, segments: tuple[PathKey | None, ...], path: TreePath) -> Iterator[tuple[TreePath, Any]]:
    """Each value the path ``segments`` leads to under ``value``, with its own path; None matches any list index."""
    if not segments:
        yield path, value
        return
    first, rest = segments[0], segments[1:]
    if first is None:
        for index, child in enumerate(value if isinstance(value, list) else []):
            yield from _values_at(child, rest, (*path, index))
    elif isinstance(value, dict) and first in value:
        yield from _values_at(value[first], rest, (*path, first))


def shown_settings_in(resource_type: object, values: Any, prefix: TreePath) -> dict[TreePath, str]:
    """The path of each value in ``values``, which start at ``prefix``, that is one of the words of a setting of
    ``resource_type``, with that type. Empty for a type that is not text, such as one that was hidden."""
    if not isinstance(resource_type, str):
        return {}
    return {
        path: resource_type
        for setting in SHOWN_SETTINGS
        if resource_type in setting.resource_types
        for path, value in _values_at(values, setting.path.segments, prefix)
        if isinstance(value, str) and value in setting.words
    }
