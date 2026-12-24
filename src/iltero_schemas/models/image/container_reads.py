"""What a reading of a cluster says about each container of a workload."""

from __future__ import annotations

from typing import Annotated, Literal, NamedTuple

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Digest, Identifier
from iltero_schemas.models.common.unknown_markers import NotReported
from iltero_schemas.models.image.naming import ImageReference

__all__ = [
    "ContainerRead",
    "ContainerRole",
    "FileRead",
    "MAX_PODS",
    "PodState",
    "TemplateContainer",
    "TemplateRole",
]

# More pods than one workload runs: a daemon set on the largest cluster Kubernetes supports, with room for a rollout.
MAX_PODS = 10_000


# What a container is to its pod: one of its containers, an init container that runs to completion first, a sidecar
# (an init container that keeps running), or a debugging container added to the running pod.
TemplateRole = Literal["app", "init", "sidecar"]


ContainerRole = Literal["app", "init", "sidecar", "ephemeral"]


# A pod being deleted is terminating; one whose containers all stopped is finished; any other is live.
PodState = Literal["live", "terminating", "finished"]


class FileRead(NamedTuple):
    """One file a reading was taken from: the field that names it, what it is, and its name in the evidence
    register."""

    field: str
    description: str
    ref_id: str


class TemplateContainer(StrictModel):
    """One container of the workload's pod template: what it is to the pod, the image it names, with its repository
    written in full, and whether the reading compares what it runs."""

    name: Identifier
    """The container's name in the workload's pod template."""
    role: TemplateRole
    """What the container is to its pod: ``app``, an app container; ``init``, an init container that runs to
    completion first; ``sidecar``, an init container that keeps running."""
    image_reference: ImageReference
    """The image the template's container names, with its repository written in full: its registry host, ``docker.io``
    for Docker Hub, then its path, with Docker Hub's ``library/`` namespace for an official image, in lower case."""
    compared: bool
    """Whether the check that the workload runs the deployed image looks at this container; true for every container
    whose image is from the deployed image's repository."""


class ContainerRead(StrictModel):
    """One container as the pods listed ran it: those pods share its name, role, image, digest, state and revision.

    The image reference is the pod's own, which can differ from the template's. The digest is the image the
    container runs, from its status; it is the unknown marker when the status names no registry digest.
    """

    name: Identifier
    """The container's name in the listed pods."""
    role: ContainerRole
    """What the container is to its pod: ``app``, ``init`` or ``sidecar`` as in the template, or ``ephemeral``, a
    debugging container added to a running pod."""
    image_reference: ImageReference
    """The image the container names in the listed pods, which can differ from the one the template names."""
    compared: bool
    """Whether the check that the workload runs the deployed image looks at this container; true for every container
    whose image is from the deployed repository, and whenever its template container is compared."""
    digest: Digest | NotReported
    """The digest of the image the container runs, from its status; the not-reported marker when the status names no
    registry digest."""
    pod_state: PodState
    """The state the listed pods are in: ``live``; ``terminating``, being deleted; ``finished``, every container
    stopped."""
    revision: Identifier | None
    """The pod template revision the listed pods run: their ``pod-template-hash`` or ``controller-revision-hash``
    label; null when they have none."""
    pods: Annotated[list[Identifier], Field(min_length=1, max_length=MAX_PODS)]
    """The names of the pods that share these container details, sorted, each once."""

    @model_validator(mode="after")
    def _pods_in_order(self) -> ContainerRead:
        if not sorted_unique(self.pods):
            raise ValueError("pods names each pod once, sorted")
        return self

    def sort_key(self) -> tuple[str, str, str, bool, str, str, str]:
        """The fields an entry is sorted by, in their order; an unknown digest and a null revision sort first."""
        digest = self.digest if isinstance(self.digest, str) else ""
        return (
            self.name,
            self.role,
            self.image_reference,
            self.compared,
            digest,
            self.pod_state,
            self.revision or "",
        )
