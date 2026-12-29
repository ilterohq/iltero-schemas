"""Terraform, the first infrastructure-as-code (IaC) tool the contract supports.

A plan resource, the resources that refer to it, a deployment's apply and an
resource identities document carry a neutral core that every tool can fill, plus
``tool_data``: what only this tool says about them, keyed by ``tool``, and the
checks that hold it to the core. Another tool adds its own module and its
variant of each part, and changes none here.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Any, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Address, Count, Identifier
from iltero_schemas.models.common.redaction import (
    MaybeRedacted,
    MaybeRedactedAddress,
    is_redaction_marker,
    is_unknown_marker,
)
from iltero_schemas.models.common.size_limits import MAX_RESOURCES
from iltero_schemas.models.iac.markers import (
    ApplyLogIncomplete,
    OutcomeUnknown,
    ReferencedResourceNotShown,
    StateNotRead,
)
from iltero_schemas.models.iac.tools.terraform_configuration import as_mapping, configured_address

if TYPE_CHECKING:
    from iltero_schemas.models.iac.deployment import Apply

__all__ = [
    "ATTRIBUTES_THAT_NAME_A_RESOURCE",
    "ArgumentThatRefersToAResource",
    "DEPOSED_KEY",
    "DEPOSED_KEY_PATTERN",
    "DeposedDelete",
    "DeposedKey",
    "MAX_ARGUMENTS_LEFT_OUT",
    "MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE",
    "PLAN_NAMING_FIELDS",
    "PROVIDER_REGISTRIES",
    "TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER",
    "TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT",
    "TerraformApplyData",
    "TerraformApplySummary",
    "TerraformIdentityData",
    "TerraformLogLines",
    "TerraformRelatedData",
    "TerraformResourceData",
    "check_deposed",
    "check_related_names",
    "makes_no_outside_object",
    "provider_short_name",
]

# The fields of a Terraform plan's resource change that name the resource, by what each names: its address, its
# module's address, its type and its provider's source address.
PLAN_NAMING_FIELDS: Mapping[str, str] = MappingProxyType(
    {"address": "address", "module": "module_address", "type": "type", "provider": "provider_name"}
)


def provider_short_name(source: object) -> str | None:
    """The name an assertion targets a provider by, such as ``aws`` for ``registry.terraform.io/hashicorp/aws``; None
    for a source that is not a full address of a host, a namespace and a type, which does not say whose it is."""
    if not isinstance(source, str):
        return None
    parts = source.split("/")
    return parts[-1] if len(parts) == 3 and all(parts) else None


# The registries that publish Terraform's and OpenTofu's providers under the same namespaces.
PROVIDER_REGISTRIES = ("registry.terraform.io", "registry.opentofu.org")
# The start of the resource types that create no object outside the tool, by the exact source of their provider: a
# random value, a point in time. A resource of one of them makes nothing a check could find outside, so it is left out
# of scope.
TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT: Mapping[str, str] = MappingProxyType(
    {
        **{f"{registry}/hashicorp/random": "random_" for registry in PROVIDER_REGISTRIES},
        **{f"{registry}/hashicorp/time": "time_" for registry in PROVIDER_REGISTRIES},
    }
)
# The resource types that create no object outside the tool unless the configuration gives them a provisioner, which
# can run any command: by the exact source of their provider.
TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER: Mapping[str, str] = MappingProxyType(
    {
        **{f"{registry}/hashicorp/null": "null_resource" for registry in PROVIDER_REGISTRIES},
        "terraform.io/builtin/terraform": "terraform_data",
    }
)


def makes_no_outside_object(*, source: str, resource_type: str, address: str, provisioners: Mapping[str, bool]) -> bool:
    """Whether a resource of ``resource_type``, from the provider at ``source``, at ``address``, creates no object
    outside the tool: a type that starts as ``TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT`` says, or one of
    ``TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER``, that the configuration declares with no provisioner
    (``provisioners``, from ``configured_provisioners``). Any resource can carry a provisioner, so one the configuration
    does not declare, or declares with a provisioner or a provisioner list of another shape, may run a command and
    stays in scope."""
    prefix = TYPE_PREFIXES_THAT_MAKE_NO_OUTSIDE_OBJECT.get(source)
    of_such_a_type = (prefix is not None and resource_type.startswith(prefix)) or (
        TYPES_THAT_MAKE_NO_OUTSIDE_OBJECT_WITHOUT_A_PROVISIONER.get(source) == resource_type
    )
    return of_such_a_type and provisioners.get(configured_address(address)) is False


# The key Terraform gives a deposed object: an old copy of a resource that a replacement set aside.
DEPOSED_KEY_PATTERN = r"^[0-9a-f]{8}$"
# The same shape, compiled once for every reader of a deposed key.
DEPOSED_KEY = re.compile(DEPOSED_KEY_PATTERN)
DeposedKey = Annotated[str, Field(pattern=DEPOSED_KEY_PATTERN)]


# The most arguments a resource names as left out: more than any resource type has listed.
MAX_ARGUMENTS_LEFT_OUT = 16
# The most arguments a resource lists with the resource they refer to: more than a real resource has.
MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE = 256


class ArgumentThatRefersToAResource(StrictModel):
    """An argument whose expression in the code refers to one other resource of the plan, and to nothing else but the
    ``count.index`` or ``each.key`` that picks its instance. It shows what the code refers to, not the value the
    argument will have. The plan does not show which function, condition or comparison the expression holds, nor any
    text around the reference. So the argument can get another value, such as the provider's default key, even when the
    reference stands only in a condition."""

    argument: MaybeRedacted
    """The argument, by its full path: the names of the blocks around it and its own, joined by dots, such as
    ``encryption_config.provider.key_arn``; the redacted marker when it was hidden."""
    configured_address: MaybeRedactedAddress
    """The address of the resource the expression refers to as the code writes it, without instance keys, such as
    ``module.keys.aws_kms_key.logs``; the redacted marker when it was hidden. Which instance of a repeated resource it
    is, is not given, even where the code names one."""
    resource_type: MaybeRedacted
    """The type of the resource the expression refers to, or the redacted marker when it was hidden."""
    attribute: MaybeRedacted | None
    """The attribute the expression refers to, such as ``arn``, or a path into it, such as ``endpoint[0].name``; the
    redacted marker when it was hidden. Null when the plan does not show which one, as for a resource read by
    ``count.index``, ``each.key``, ``[*]`` or a ``for`` expression: the code may then use any attribute, several or
    none."""

    @model_validator(mode="after")
    def _address_names_the_type(self) -> ArgumentThatRefersToAResource:
        if isinstance(self.configured_address, str) and isinstance(self.resource_type, str):
            *modules, resource_type, name = ["", *self.configured_address.split(".")]
            named = modules[1::2] == ["module"] * (len(modules) // 2) and len(modules) % 2 == 1
            if "[" in self.configured_address or not name or not named or resource_type != self.resource_type:
                raise ValueError(
                    "the address of the resource an argument refers to names its type, and no instance key"
                )
        return self


class TerraformResourceData(StrictModel):
    """What Terraform's plan says about a resource beyond the neutral core, as the plan wrote it."""

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the resource apart from another tool's."""
    provider_source: Identifier
    """The provider's full source address, such as ``registry.terraform.io/hashicorp/aws``."""
    action_reason: MaybeRedacted | None
    """Why Terraform chose the action, such as ``replace_because_tainted``, or the redaction marker that stands for
    it; null when the plan gives no reason."""
    arguments_left_out: Annotated[list[Identifier], Field(max_length=MAX_ARGUMENTS_LEFT_OUT)]
    """The arguments the configuration gives no value for, while the plan shows their whole value as known only after
    the deployment, sorted. Only arguments the contract lists are named, today ``ingress`` of ``aws_security_group`` and
    ``aws_default_security_group``: a new group whose code gives no ``ingress`` has no inbound rule of its own. An
    argument given as null is not named, nor is one whose block the code repeats over values not known yet. An empty
    list does not say that the code gives every argument, and it is always empty in an input made after the deployment,
    which holds the real values."""
    arguments_that_refer_to_a_resource: Annotated[
        list[ArgumentThatRefersToAResource], Field(max_length=MAX_ARGUMENTS_THAT_REFER_TO_A_RESOURCE)
    ]
    """The arguments whose expression in the code refers to one other resource of the plan, to one attribute of it where
    the plan shows it, and to nothing else but the ``count.index`` or ``each.key`` that picks its instance, while the
    plan shows their whole value as known only after the deployment. They are sorted by argument. It is not proof of the
    value an argument will have (``ArgumentThatRefersToAResource`` says why): read the argument itself after the
    deployment for that. This list is empty in an input made after the deployment.

    An argument that is not listed was not read, which never says that it refers to no resource. It is left out when,
    for example, its value goes through a ``local``, a data source or ``each.value``, a variable stands beside the
    reference, its block is repeated, its value is already known in the plan, or a name is longer than the contract
    allows. At most 256 are listed, the first ones by name. An entry that goes through a sensitive input or output of a
    module cannot be read again from the kept plan, which hides those, nor can one whose names a project hides."""
    previous_address: MaybeRedactedAddress | None
    """The address the resource had before a ``moved`` block renamed it, or the redaction marker that stands for it;
    null when the plan names none."""
    importing: Any
    """The import block that brings an existing object under management, as the plan wrote it; null when the plan
    imports nothing for the resource."""
    replace_paths: Any
    """The attribute paths whose change forces a replacement, as the plan wrote them; null when the plan names
    none."""

    @model_validator(mode="after")
    def _each_argument_once(self) -> TerraformResourceData:
        if not sorted_unique(self.arguments_left_out):
            raise ValueError("the arguments left out are sorted and named once")
        if not sorted_unique(
            [each.argument for each in self.arguments_that_refer_to_a_resource if isinstance(each.argument, str)]
        ):
            raise ValueError("the arguments that refer to another resource are sorted and named once")
        return self


ATTRIBUTES_THAT_NAME_A_RESOURCE: Mapping[tuple[str, str], tuple[str, str]] = MappingProxyType(
    {
        ("aws_flow_log", "vpc_id"): ("aws_vpc", "id"),
        ("aws_s3_bucket_logging", "bucket"): ("aws_s3_bucket", "bucket"),
        ("aws_s3_bucket_public_access_block", "bucket"): ("aws_s3_bucket", "bucket"),
        ("aws_s3_bucket_server_side_encryption_configuration", "bucket"): ("aws_s3_bucket", "bucket"),
        ("aws_s3_bucket_versioning", "bucket"): ("aws_s3_bucket", "bucket"),
    }
)
"""The attributes that tie a resource to another by a known name alone, with no reference written: a resource type and
its attribute, then the type it names and the attribute that holds its name or id. Other links need a reference."""


def check_related_names(
    this: tuple[str, Any], related: tuple[str, Any], via: Sequence[Any], *, before: Any, related_is_removed: bool
) -> None:
    """Refuse a related resource listed by an attribute whose known value names another resource. ``this`` and
    ``related`` are each a resource's type and its planned values, or its values before the change when the plan
    removes it, as ``related_is_removed`` says of the related one. ``before`` is the values this resource had before
    the change. A removed resource can hold the name this one had then, which a replaced resource no longer has: that
    name is accepted too, and nothing is refused when it is hidden or this one's new name is not known yet."""
    for (kind, attribute), (named_kind, name) in ATTRIBUTES_THAT_NAME_A_RESOURCE.items():
        if (related[0], this[0]) != (kind, named_kind) or attribute not in via:
            continue
        held, own = as_mapping(related[1]).get(attribute), as_mapping(this[1]).get(name)
        if not isinstance(held, str):
            continue
        earlier = as_mapping(before).get(name)
        if related_is_removed and (earlier == held or is_redaction_marker(earlier)):
            continue
        if not related_is_removed and is_unknown_marker(own):
            raise ValueError(
                f"a related resource is listed by its {attribute} attribute, but the plan shows that attribute's value "
                f"and this resource's own {name} is known only after the deployment, so the value was not read from it"
            )
        if isinstance(own, str) and held != own:
            raise ValueError(
                f"a related resource is listed by its {attribute} attribute, but that attribute's known value is the "
                f"{name} of another resource"
            )


class TerraformRelatedData(StrictModel):
    """How the plan ties a related resource to this one, and how certain that is.

    Each attribute that refers to this resource is judged on its own, by the first of these rules that applies:

    1. The plan shows both values to compare, each a single text, and they are equal, and exactly one of the resources
       the attribute can name holds that value: ``instance``. When several resources its references can name hold it,
       the next rules apply; when it holds no reference, each of them gets the unknown marker. An attribute is compared
       with the value its reference reads. A value marked sensitive on either side is never compared, because the result
       would show that the two are equal. A resource the plan deletes is judged by its values before. For any attribute
       but the ones below, a different value shows nothing, because it can be built from this resource's, and the next
       rules apply.

       An attribute of ``ATTRIBUTES_THAT_NAME_A_RESOURCE`` is always compared with the attribute that holds the other
       resource's name or id, whatever a reference reads and also when none is written: ``bucket`` of an S3 bucket's
       logging, public access block, encryption and versioning settings with the bucket's own ``bucket``, and ``vpc_id``
       of ``aws_flow_log`` with the network's own ``id``. When the two differ, ``via`` does not list the attribute,
       unless the plan removes the setting and the name or id this resource had before the change is the same or hidden.
       ``via`` does not list it either when the plan shows the attribute's value after the change and the other
       resource's own name or id carries the marker of a value known only after the deployment: a value the plan already
       shows was not read from it. This includes a name that is also sensitive, which carries that same marker; a name
       hidden by the redacted marker is never used this way.

       A setting the plan replaces can leave one resource for another. When the known value of that attribute before
       the change is this resource's name or id, the setting is also listed here with its own action, its values before
       and ``after`` null, matched as ``instance``, or by the unknown marker when several resources have that name. This
       entry is written also when the new value is not known or names no resource in the plan. It is left out only when
       the setting's values after are already listed here as ``instance``.
    2. The attribute's references leave only one planned resource it can name: ``instance``. References are all a plan
       shows of an expression, so an attribute that builds or chooses a value from this resource's, such as
       ``"${aws_s3_bucket.a.id}-logs"``, is read as naming it until rule 1 applies.
       A local value or a data source in the same expression is not followed: it leaves out no resource and adds none,
       although what it holds can name another one.
    3. The references leave only the instances of one resource with ``count`` or ``for_each``, and this one has the key
       the reference is read with: the key of the related resource for ``each.key`` or ``count.index``, or for
       ``each.value`` when its ``for_each`` is this whole resource; the index written on a module's input or output.
       This gives ``inferred_instance``: the plan does not show that the keys are used unchanged. Two resources paired
       by ``count.index`` that have different numbers of instances, counted within the same instance of their module,
       get the unknown marker instead, because the index is then likely shifted or wrapped. ``for_each`` keys are paired
       whatever the numbers.
    4. Any other attribute can name this resource or another: the unknown marker.
    """

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the related resource apart from another
    tool's."""
    match: Literal["instance", "inferred_instance"] | ReferencedResourceNotShown
    """How the plan ties the related resource to this one. ``instance``: the plan shows that it refers to this one, by
    its address, a fixed index or its known name. This includes a value built from this one's, such as its name with a
    suffix, until the plan shows the value. ``inferred_instance``: the plan does not show the index the reference uses,
    such as ``each.key``, and the two were paired by a ``count`` or ``for_each`` key, or by an index written on a
    module's input or output. The unknown marker: the plan does not show whether it refers to this resource or to
    another, as when ``count.index`` pairs resources with different numbers of instances. When ``via`` lists several
    attributes, this is the least certain of their results; ``count``, ``for_each``, ``depends_on``, ``provisioner`` and
    ``module`` are considered only when ``via`` lists no attribute. A check that depends on the link reads this
    value."""


class TerraformApplySummary(StrictModel):
    """The counts Terraform reported when the apply ran to its end."""

    added: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it added."""
    changed: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it changed."""
    imported: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it imported into management."""
    removed: Annotated[int, Field(ge=0)]
    """How many objects Terraform reported it removed."""


class TerraformLogLines(StrictModel):
    """The lines of Terraform's apply log that could not be read as one of its messages."""

    other_output_lines: Count
    """How many lines of the apply log are not JSON and carry no mark of Terraform: output the pipeline mixed in, so
    nothing was lost."""
    damaged_messages: Count
    """How many lines of the apply log are not JSON but carry Terraform's mark: each a message of Terraform's own that
    was lost or damaged."""
    interrupted_operations: Count
    """How many operations the apply log shows starting and never ending: the log stopped, or their end was lost."""


class DeposedDelete(StrictModel):
    """The delete of a deposed object, which the state after the apply settles.

    Terraform's apply log names a deposed object's delete like any other delete at that address, and does not say which
    delete finished. So the state settles it: gone (``applied``), still there after its delete started (``errored``), or
    still there because its delete never started (``not_attempted``). When the log lost messages, a failed delete and
    one never started look the same, so the outcome of an object the state still holds is unknown, never
    ``not_attempted``. When the state was not read, every deposed object's outcome is the marker that the state was not
    read.
    """

    address: Address
    """The address of the resource that holds the deposed object, an old copy that a replacement set aside."""
    key: DeposedKey
    """The key Terraform gave the deposed object, eight lowercase hexadecimal digits."""
    outcome: Literal["applied", "errored", "not_attempted"] | OutcomeUnknown
    """What happened to the deposed object's delete, as the state after the apply settles it: ``applied``,
    ``errored`` or ``not_attempted``; an unknown marker when the log lost messages and the state still holds the
    object, or when the state was not read."""


class TerraformApplyData(StrictModel):
    """What only Terraform says about an apply: its counts, its log's unreadable lines, and its deposed objects."""

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the apply apart from another tool's."""
    summary: TerraformApplySummary | ApplyLogIncomplete | None
    """The counts Terraform wrote at the end of the apply log when the apply ran to its end; null when the log reports
    an error, so Terraform wrote no counts; the incomplete-apply-log marker when the log holds neither its counts nor
    an error, so it was cut short."""
    errors_reported: Count
    """How many error diagnostics the apply log holds, each counted whether or not the record keeps it; a warning is
    not counted, nor a damaged line."""
    log_lines: TerraformLogLines
    """Counts of the lines of Terraform's apply log that could not be read as one of its messages."""
    deposed: Annotated[list[DeposedDelete], Field(max_length=MAX_RESOURCES)]
    """The deposed objects the apply names, each with what happened to its delete; sorted by address, then key, each
    once."""

    @model_validator(mode="after")
    def _each_deposed_object_once(self) -> TerraformApplyData:
        # An address holds no control character, so joining with NUL keeps the order of the addresses themselves.
        if not sorted_unique([f"{entry.address}\x00{entry.key}" for entry in self.deposed]):
            raise ValueError("deposed objects are sorted by address, then key, and named once")
        return self

    @property
    def ran(self) -> bool:
        """Whether the delete of a deposed object ran."""
        return any(entry.outcome in ("applied", "errored") for entry in self.deposed)

    @property
    def maybe_ran(self) -> bool:
        """Whether a deposed object's delete may have run: its outcome is unknown."""
        return any(isinstance(entry.outcome, OutcomeUnknown) for entry in self.deposed)

    @property
    def deposed_state_not_read(self) -> bool:
        """Whether a deposed object's delete is unknown for want of the state after the apply."""
        return any(isinstance(entry.outcome, StateNotRead) for entry in self.deposed)

    @property
    def outcome_unknown(self) -> bool:
        """Whether a value only Terraform reports is unknown: a summary the log lost, or a deposed object's outcome."""
        return isinstance(self.summary, ApplyLogIncomplete) or self.maybe_ran

    @property
    def deposed_addresses(self) -> list[str]:
        """The address of each deposed object the apply names, once per object."""
        return [entry.address for entry in self.deposed]

    @property
    def lost_messages(self) -> bool:
        """Whether the log lost messages: a line it could not read, an operation it saw start and never end, or its
        end, when it holds neither its counts nor an error."""
        lines = self.log_lines
        cut = isinstance(self.summary, ApplyLogIncomplete)
        return bool(lines.damaged_messages or lines.interrupted_operations) or cut

    @property
    def destroyed(self) -> int:
        """How many deposed objects the apply destroyed."""
        return sum(entry.outcome == "applied" for entry in self.deposed)

    def check(self, apply: Apply) -> None:
        """Raise ``ValueError`` unless what Terraform says agrees with the apply's changes."""
        if len(apply.changes) + len(self.deposed) > MAX_RESOURCES:
            raise ValueError(f"an apply holds at most {MAX_RESOURCES} changes and deposed objects together")
        # A change that needs no operation is unknown without the state for want of it, not for anything the log lost.
        # Where an address also holds deposed objects, the log names each delete there alike, so without the state
        # nothing shows which delete was the current object's, even in a log that lost nothing.
        shared = {entry.address for entry in self.deposed} if not apply.state_read else set()
        left_to_the_state = apply.outcomes_from == "apply_log_and_state" or any(
            change.outcome_from == "none"
            and change.required
            and not (change.address in shared and "delete" in change.required)
            for change in apply.changes
        )
        if self.summary is None and not self.errors_reported:
            raise ValueError("an apply log that holds neither its counts nor an error was cut: its summary is unknown")
        if self.summary is not None and self.errors_reported:
            raise ValueError("an apply log that reports an error holds no counts: its summary is null")
        if left_to_the_state and not self.lost_messages:
            raise ValueError("only a log that lost messages leaves a change to the state or unknown")
        if self.lost_messages and any(entry.outcome == "not_attempted" for entry in self.deposed):
            raise ValueError(
                "a log that lost messages never shows that a deposed object's delete was not attempted: it is unknown"
            )
        if not apply.state_read and any(not isinstance(entry.outcome, StateNotRead) for entry in self.deposed):
            raise ValueError("with the state not read, every deposed object's delete is unknown")
        if isinstance(self.summary, TerraformApplySummary):
            self._check_summary(apply, self.summary)

    def _check_summary(self, apply: Apply, summary: TerraformApplySummary) -> None:
        """Terraform reports its counts only when the apply ran to its end, and they are the changes' own.

        Terraform counts the operations it ran by address. So a deposed object's delete is counted when it
        is the only one at its address, and may be lost behind another change there. Its count of removed
        objects therefore lies between the current objects' deletes and those plus every deposed delete.
        """
        # A deposed object's delete the state was not there to settle may be any of the counted removals.
        not_read = sum(isinstance(entry.outcome, StateNotRead) for entry in self.deposed)
        outcomes = [
            change.outcome
            for change in apply.changes
            if change.required or not isinstance(change.outcome, StateNotRead)
        ] + [entry.outcome for entry in self.deposed if not isinstance(entry.outcome, StateNotRead)]
        if any(not isinstance(outcome, str) or outcome in ("errored", "not_attempted") for outcome in outcomes):
            raise ValueError("Terraform reports its counts only when every change was made")
        applied = [change for change in apply.changes if change.outcome == "applied"]
        expected = {
            "added": sum("create" in change.required for change in applied),
            "changed": sum("update" in change.required for change in applied),
            "imported": sum(change.imported for change in apply.changes),
        }
        removed = sum("delete" in change.required for change in applied)
        reported = summary.model_dump()
        if (
            reported.pop("removed") not in range(removed, removed + self.destroyed + not_read + 1)
            or reported != expected
        ):
            raise ValueError("the summary's counts are not what the changes show")


class TerraformIdentityData(StrictModel):
    """Deposed objects in a resource identities document: real cloud resources no resolved identity names."""

    tool: Literal["terraform"]
    """Always ``terraform``, which tells Terraform's own data about the identities apart from another tool's."""
    deposed_deleted: Annotated[int, Field(ge=0, le=MAX_RESOURCES)] | None
    """How many deposed objects the apply destroyed, the same count the apply gives; null when no applied plan was
    read."""
    deposed_remaining: Annotated[int, Field(ge=0, le=MAX_RESOURCES)]
    """How many deposed objects the state after the apply still holds."""


def check_deposed(identity: TerraformIdentityData, apply: TerraformApplyData) -> None:
    """Raise ``ValueError`` unless the identities count exactly the deposed objects the apply destroyed."""
    if identity.deposed_deleted != apply.destroyed:
        raise ValueError("the identities count exactly the deposed objects the apply destroyed")
