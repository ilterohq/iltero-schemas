"""Redaction in a record: the markers that stand where a value was hidden, the policy that hid it, and the report.

A tool redacts a value it must not pass on, such as a secret in a planned attribute. It writes a marker in its place
that says a value was there, why it was hidden and its type, so an assertion can still tell a hidden value from a
missing one. The fields where a hidden value may legitimately sit accept one. A record writes out the redaction policy
every stage ran, and each stage's report lists, by path and reason, every value it hid, left unknown or exempted.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Annotated, Literal

from pydantic import AfterValidator, BeforeValidator, Field, ValidationError, model_validator

from iltero_schemas.canonical.common.encoding import INT_MAX
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Address, Digest, Identifier, RawKey, plain_text
from iltero_schemas.models.common.sent_documents import MAX_JSON_DEPTH
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.redaction.common.paths import REDACTION_PATH_PATTERN
from iltero_schemas.redaction.common.value_change import (
    OBSERVATION_SUBJECT,
    ValueChange,
    is_hidden_at_or_above,
    paired_before,
)
from iltero_schemas.redaction.common.words import key_is_shaped_like_a_credential

__all__ = [
    "CONFIGURED_PATH_PATTERN",
    "ConfiguredPath",
    "EXEMPT_REASON_MAX_LENGTH",
    "ExemptPathRule",
    "ExemptReason",
    "ExemptedPath",
    "JsonTypeName",
    "KNOWN_AFTER_DEPLOY",
    "MAX_POLICY_PATHS",
    "MAX_POLICY_PATH_LENGTH",
    "MAX_REDACTION_REASONS",
    "MAX_REPORTED_PATHS",
    "MAX_REPORTED_PATH_DEPTH",
    "MaybeRedacted",
    "MaybeRedactedAddress",
    "PathSegment",
    "PolicyRuleReason",
    "RedactedInput",
    "RedactedKind",
    "RedactedMarker",
    "RedactedPath",
    "RedactedValueCount",
    "RedactedValueCounts",
    "RedactionPolicyDocument",
    "RedactionPolicyRef",
    "RedactionReason",
    "RedactionReport",
    "ReportedPath",
    "SensitiveMarkReason",
    "UnknownMarker",
    "check_value_changes",
    "is_redaction_marker",
    "is_unknown_marker",
    "path_order",
    "redacted_value_counts",
]

# What a tool says about a value it hides whatever the policy says: the tool declared it sensitive; it sits in a
# provider's or a provisioner's configuration, or is a fixed value in an unplanned resource's arguments; it is a fixed
# value a plan repeats from how it was written (``configuration_value``: a constant, a variable's default or value,
# the text of a failed check or a generated configuration, hidden whether or not it is a secret; the reason does not
# say which); it sits in a field the reading of a workload does not use, which can hold a container's environment
# values, its arguments, or text another tool or the container wrote; or nothing says whether it holds a sensitive value
# (``sensitivity_unknown``: a message of the apply log when the state after the apply, which marks the sensitive values
# the apply made, was not read).
SensitiveMarkReason = Literal[
    "declared_sensitive",
    "provider_configuration",
    "provisioner_configuration",
    "unplanned_configuration",
    "configuration_value",
    "field_not_read",
    "sensitivity_unknown",
]
# Why a policy's own rules hid a value: it equals or holds a value a tool declared sensitive, it sits at a path the
# project configured, its key or the name beside it looks like a credential's, or the value looks like a credential.
PolicyRuleReason = Literal["sensitive_value_reuse", "configured_path", "deny_key", "value_shape"]
# Why a value was hidden: one of a fixed set, never taken from a value.
RedactionReason = SensitiveMarkReason | PolicyRuleReason
# The JSON type of the value a marker stands for.
JsonTypeName = Literal["object", "array", "string", "number", "boolean", "null"]
# Why a value is not in the tree: the tool knows it only after the deployment.
KNOWN_AFTER_DEPLOY = "known_after_deploy"


def _true_itself(value: object) -> object:
    # Only JSON ``true`` marks a value redacted, as in the evaluator's runtime: never 1 or 1.0.
    if value is not True:
        raise ValueError("a redaction marker's __redacted is true")
    return value


class RedactedMarker(StrictModel):
    """What stands where a value was redacted: that one was there, why it was redacted, and its type."""

    redacted: Annotated[Literal[True], BeforeValidator(_true_itself)] = Field(alias="__redacted")
    """Always true, written under the key ``__redacted``, which tells this marker apart from a value: it stands for
    a value that was hidden."""
    reason: RedactionReason
    """Why the value was hidden, as one of a fixed set of reason codes, such as ``declared_sensitive`` or
    ``deny_key``."""
    present: bool
    """Whether the hidden value was something other than null, so a rule can tell a hidden setting from a setting
    that was null."""
    type: JsonTypeName
    """The JSON type of the value that was hidden, such as ``string`` or ``object``."""


class UnknownMarker(StrictModel):
    """What redaction writes where the tool knows a value only after the deployment: the evaluator reads it as
    ``unknown``."""

    unknown: Annotated[Literal[True], BeforeValidator(_true_itself)] = Field(alias="__unknown")
    """Always true, written under the key ``__unknown``, which tells this marker apart from a value: it stands for
    a value the tool knows only after the deployment."""
    reason: Literal["known_after_deploy"]
    """Always ``known_after_deploy``: the tool knows the value only after the deployment."""
    present: Literal[True]
    """Always true: the value exists after the deployment, but the plan does not know it."""


def is_redaction_marker(value: object) -> bool:
    """Whether ``value`` is a whole redaction marker: what a redaction policy writes where it hid a value."""
    try:
        RedactedMarker.model_validate(value)
    except ValidationError:
        return False
    return True


def is_unknown_marker(value: object) -> bool:
    """Whether ``value`` is exactly the unknown marker redaction writes where a tool knows a value only after the
    deployment."""
    try:
        UnknownMarker.model_validate(value)
    except ValidationError:
        return False
    return True


# The most reasons one count of redacted values lists: a bound on its size, as on every list a record holds.
MAX_REDACTION_REASONS = 64
# How many values redaction hid for one reason; never zero, as a reason that hid none is not named.
RedactedValueCount = Annotated[int, Field(ge=1, le=INT_MAX)]
RedactedValueCounts = Annotated[dict[RedactionReason, RedactedValueCount], Field(max_length=MAX_REDACTION_REASONS)]


def redacted_value_counts(document: object) -> dict[str, int]:
    """For each reason, how many redaction markers in ``document`` say a value was there (``present``): the markers the
    document holds; they do not show what a policy did. A marker is an object ``is_redaction_marker`` accepts; the walk
    visits object values and list items, never keys, and never looks inside a marker."""
    counts: dict[str, int] = {}
    stack: list[object] = [document]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            # Only an object whose __redacted is true can be a marker; checking that first keeps the walk cheap.
            if node.get("__redacted") is True and is_redaction_marker(node):
                if node["present"]:
                    counts[node["reason"]] = counts.get(node["reason"], 0) + 1
                continue
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    return dict(sorted(counts.items()))


# The most paths one redaction report lists in each of its lists: ten for each of the most resources a plan holds.
MAX_REPORTED_PATHS = 10 * MAX_RESOURCES
# The longest reason a project's configuration gives for exempting a path.
EXEMPT_REASON_MAX_LENGTH = 1024
# The most additional and the most exempt paths one policy names, and the longest path it names.
MAX_POLICY_PATHS = 64
MAX_POLICY_PATH_LENGTH = 256
# The grammar of a configured path, the one ``redaction.common.paths`` parses, matched whole.
CONFIGURED_PATH_PATTERN = f"^{REDACTION_PATH_PATTERN.pattern}$"

ConfiguredPath = Annotated[str, Field(max_length=MAX_POLICY_PATH_LENGTH, pattern=CONFIGURED_PATH_PATTERN)]
ExemptReason = Annotated[str, Field(min_length=1, max_length=EXEMPT_REASON_MAX_LENGTH), AfterValidator(plain_text)]


class RedactionPolicyRef(StrictModel):
    """The redaction policy that ran, by id, version and digest."""

    id: Identifier
    """The id of the redaction policy that ran."""
    version: Identifier
    """The version of the redaction policy that ran."""
    digest: Digest
    """The digest of the redaction policy that ran, so a reader can tell it is the same policy."""


class ExemptPathRule(StrictModel):
    """A path a project exempts from its redaction policy, with the reason its configuration gives in its own words."""

    path: ConfiguredPath
    """The path the project exempts from the redaction policy."""
    reason: ExemptReason
    """The reason the project's configuration gives for exempting the path, in its own words."""


class RedactionPolicyDocument(StrictModel):
    """The redaction policy a record's stages ran, written out so a reader rebuilds it and its digest.

    It is the built-in policy of ``id`` and ``version`` with the project's additional paths, hidden wherever a
    resource's values appear, and its exempt paths, kept with a reason. A tracked run exempts none.
    """

    id: Identifier
    """The id of the built-in redaction policy the document extends."""
    version: Identifier
    """The version of the built-in redaction policy the document extends."""
    additional_paths: Annotated[list[ConfiguredPath], Field(max_length=MAX_POLICY_PATHS)]
    """The paths the project added to be hidden wherever a resource's values appear."""
    exempt_paths: Annotated[list[ExemptPathRule], Field(max_length=MAX_POLICY_PATHS)]
    """The paths the project exempts from redaction, each with the reason it gives; a tracked run exempts none."""


# What a stage redacted: what the plan stage observed, the parts the pre-deploy stage was given, the deployment the
# post-deploy stage read, the drift check the post-verify stage read, or the deployed resources the runtime stage read.
RedactedKind = Literal[
    "observation", "given_parts", "deployment", "drift_check", "post_apply_resources", "deployed_resources"
]


class RedactedInput(StrictModel):
    """What was redacted, and the digest of the redacted tree."""

    kind: RedactedKind
    """What the stage redacted: ``observation``, what the plan stage observed; ``given_parts``, the parts the
    pre-deploy stage was given; ``deployment``, the deployment the post-deploy stage read; ``drift_check``, the drift
    check the post-verify stage read; ``post_apply_resources``, the values after the apply the post-verify stage's
    settled checks read; ``deployed_resources``, the deployed resources the runtime stage read."""
    digest: Digest
    """The digest of the redacted tree."""


# A path in a redacted tree: the object keys and list indexes from its root, as the tree writes them. A key is any
# text, even empty, as JSON allows; an index counts from zero.
PathSegment = RawKey | Annotated[int, Field(ge=0, le=INT_MAX)]
# A redacted tree nests no deeper than the documents a stage sends.
MAX_REPORTED_PATH_DEPTH = MAX_JSON_DEPTH
ReportedPath = Annotated[list[PathSegment], Field(max_length=MAX_REPORTED_PATH_DEPTH)]


def path_order(path: Sequence[str | int]) -> tuple[tuple[int, int, str], ...]:
    """The order paths are listed in: segment by segment, a list index before an object key, indexes by number and
    keys by code point."""
    return tuple((0, segment, "") if isinstance(segment, int) else (1, 0, segment) for segment in path)


class RedactedPath(StrictModel):
    """One path the policy hid, the reason, as a token, and, for a path under a resource change's ``after`` in the
    report of what the plan stage observed, whether the hidden value there differs from the one under ``before``."""

    path: ReportedPath
    """The path of the value the policy hid, as the object keys and list indexes from the root of the tree."""
    reason: RedactionReason
    """Why the value at the path was hidden, as one of a fixed set of reason codes, such as ``declared_sensitive``."""
    value_change: ValueChange | None
    """Whether the hidden value changes in the plan: ``changed``, ``unchanged`` or ``unknown``. Set exactly on the
    paths under a resource change's ``after`` in the report of what the plan stage observed; null on every other
    path."""


class ExemptedPath(StrictModel):
    """One path the project exempted, with the reason its configuration gives in its own words."""

    path: ReportedPath
    """The path of the value the project exempted from redaction, as the object keys and list indexes from the root
    of the tree."""
    reason: ExemptReason
    """The reason the project's configuration gives for exempting the path, in its own words."""


def _listed_in_order(keys: Sequence[tuple[object, ...]]) -> bool:
    return all(earlier < later for earlier, later in zip(keys, keys[1:], strict=False))


class RedactionReport(StrictModel):
    """What a stage's redaction hid, left unknown or exempted, by path and reason. No value ever appears here.

    Each list is sorted by path, segment by segment (a list index before an object key, indexes by number and keys
    by code point), then by reason, with no entry twice. No key on a listed path is
    shaped like a credential: a tool refuses to redact a tree with such a key, as no marker can stand for a key.
    """

    policy: RedactionPolicyRef
    """The redaction policy the stage ran, named by its id, version and digest."""
    input: RedactedInput
    """What the stage redacted, and the digest of the redacted tree."""
    redacted: Annotated[list[RedactedPath], Field(max_length=MAX_REPORTED_PATHS)]
    """Every path whose value the policy hid, with the reason; in path order (segment by segment, a list index before an
    object key, indexes by number and keys by code point), then by reason, each once."""
    unknown: Annotated[list[ReportedPath], Field(max_length=MAX_REPORTED_PATHS)]
    """Every path whose value the tool knows only after the deployment; in path order (segment by segment, a list index
    before an object key, indexes by number and keys by code point), each once."""
    exempted: Annotated[list[ExemptedPath], Field(max_length=MAX_REPORTED_PATHS)]
    """Every path the project exempted from redaction, with the reason it gave; in path order (segment by segment, a
    list index before an object key, indexes by number and keys by code point), then by reason, each once."""

    @model_validator(mode="after")
    def _paths_in_order_with_no_key_shaped_like_a_credential(self) -> RedactionReport:
        if not (
            _listed_in_order([(path_order(entry.path), entry.reason) for entry in self.redacted])
            and _listed_in_order([(path_order(path),) for path in self.unknown])
            and _listed_in_order([(path_order(entry.path), entry.reason) for entry in self.exempted])
        ):
            raise ValueError("a redaction report lists each path in path order, then by reason, once")
        paths = [entry.path for entry in self.redacted] + self.unknown + [entry.path for entry in self.exempted]
        if any(isinstance(key, str) and key_is_shaped_like_a_credential(key) for path in paths for key in path):
            raise ValueError("a redaction report lists no path through a key shaped like a credential")
        return self


def check_value_changes(report: RedactionReport) -> None:
    """Raise ``ValueError`` unless the entries of ``report`` name value changes as redaction writes them: only in the
    report of what the plan stage observed, exactly on the paths under a resource change's ``after``, the same on every
    entry of one path, and ``changed`` or ``unchanged`` only where the paired path under ``before`` is hidden too and
    the value is not one the report lists as known only after the deployment."""
    if report.input.kind != OBSERVATION_SUBJECT:
        if any(entry.value_change is not None for entry in report.redacted):
            raise ValueError("only the redaction report of what the plan stage observed names a value change")
        return
    hidden = {tuple(entry.path) for entry in report.redacted}
    unknown = {tuple(path) for path in report.unknown}
    named: dict[tuple[str | int, ...], str | None] = {}
    for entry in report.redacted:
        path = tuple(entry.path)
        before = paired_before(path)
        if (before is None) != (entry.value_change is None):
            raise ValueError(
                "the redaction report of what the plan stage observed names a value change exactly on the paths under "
                "a resource change's after"
            )
        if named.setdefault(path, entry.value_change) != entry.value_change:
            raise ValueError("every entry of one path of a redaction report names the same value change")
        if entry.value_change not in ("changed", "unchanged"):
            continue
        if before is not None and not is_hidden_at_or_above(before, hidden):
            raise ValueError(
                "a redaction report says whether a value changed only where the paired value under before is hidden too"
            )
        if path in unknown:
            raise ValueError(
                "a redaction report says whether a value changed only for a value known before the deployment"
            )


# A name that may have been redacted: a redacted name is still a value about the resource.
MaybeRedacted = Identifier | RedactedMarker
MaybeRedactedAddress = Address | RedactedMarker
