"""A Kubernetes workload, and the state of its rollout as one reading of it found.

A reading names the workload by its cluster, kind, namespace, name and uid, and
copies the counts its status reported, each read in the same request as its
pod template; a count the status left out is written as 0. From them the reading
says whether the rollout had finished, by the test ``kubectl rollout status``
applies, and how many live pods the workload should have once it has. Both are
recomputed from the counts and refused when they differ.
"""

from __future__ import annotations

from abc import abstractmethod
from typing import Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.fields import Count, Identifier, Uuid

__all__ = [
    "DaemonSetRollout",
    "DeploymentRollout",
    "KubernetesRollout",
    "KubernetesWorkload",
    "KubernetesWorkloadKind",
    "StatefulSetRollout",
]

# The Kubernetes workload kinds whose running images a reader can read: those whose pods a controller rolls out.
KubernetesWorkloadKind = Literal["deployment", "stateful_set", "daemon_set"]


class KubernetesWorkload(StrictModel):
    """A Kubernetes workload whose pods run the image: the cluster, by the id of its kube-system namespace, and the
    workload's kind, namespace, name and uid in it."""

    platform: Literal["kubernetes"]
    """Always ``kubernetes``, the platform the workload runs on."""
    cluster_id: Identifier
    """The uid of the cluster's ``kube-system`` namespace, as the pipeline names it, used as the cluster's id because
    Kubernetes gives a cluster no id of its own."""
    kind: KubernetesWorkloadKind
    """The kind of workload: ``deployment``, ``stateful_set`` or ``daemon_set``."""
    namespace: Identifier
    """The namespace the workload is in."""
    name: Identifier
    """The workload's name within its namespace."""
    uid: Uuid
    """The workload object's uid, which tells it apart from a workload deleted and created again under the same name."""


class _Rollout(StrictModel):
    """What every kind's rollout state carries: the generation of the workload's spec, the generation its controller
    last acted on, and the two values derived from the counts."""

    resource_version: Identifier
    """The resource version the cluster gave the workload object that was read, which names the state the reading was
    taken from."""
    generation: Count
    """The generation of the workload's specification, a number the cluster raises each time the specification
    changes."""
    observed_generation: Count
    """The generation of the specification the workload's controller last acted on."""
    complete: bool
    """Whether the rollout had finished when it was read, by the test ``kubectl rollout status`` applies; it must agree
    with the counts."""
    expected_live_pods: Count
    """How many live pods the workload has once its rollout has finished: its desired pods, or the nodes a daemon set
    should run a pod on; it must agree with the counts."""

    @abstractmethod
    def complete_by_counts(self) -> bool:
        """Whether the counts show every pod the workload calls for on its current template, and no other."""

    @abstractmethod
    def expected_live_pods_by_counts(self) -> int:
        """The live pods the workload has once its rollout has finished."""

    @model_validator(mode="after")
    def _derived(self) -> _Rollout:
        if self.complete != (self.observed_generation >= self.generation and self.complete_by_counts()):
            raise ValueError("rollout.complete is whether the rollout's counts show it finished")
        if self.expected_live_pods != self.expected_live_pods_by_counts():
            raise ValueError("rollout.expected_live_pods is the live pods the rollout's counts call for")
        return self


class DeploymentRollout(_Rollout):
    """A deployment's rollout: finished when every desired pod runs the current template and is available, and no
    pod of an older template is left."""

    kind: Literal["deployment"]
    """Always ``deployment``, which tells this rollout apart from those of other workload kinds."""
    desired_replicas: Count
    """The number of pods the deployment is set to run (its ``spec.replicas``, 1 when unset)."""
    replicas: Count
    """The number of pods the deployment's status counts, whatever template they run (``status.replicas``)."""
    updated_replicas: Count
    """The number of pods that run the deployment's current pod template (``status.updatedReplicas``)."""
    available_replicas: Count
    """The number of pods that are ready and have stayed ready long enough to count as available
    (``status.availableReplicas``)."""
    paused: bool
    """Whether the deployment's rollout is paused; a paused rollout is never counted as finished."""
    strategy: Literal["rolling_update", "recreate"]
    """How the deployment replaces its pods: gradually (``rolling_update``) or by stopping the old ones first
    (``recreate``)."""

    def complete_by_counts(self) -> bool:
        return (
            not self.paused
            and self.updated_replicas == self.desired_replicas
            and self.replicas == self.updated_replicas
            and self.available_replicas == self.updated_replicas
        )

    def expected_live_pods_by_counts(self) -> int:
        return self.desired_replicas


class StatefulSetRollout(_Rollout):
    """A stateful set's rollout: finished when every desired pod runs the update revision and is available. A
    partitioned or on-delete rollout leaves pods on the old revision on purpose, so it never finishes by itself."""

    kind: Literal["stateful_set"]
    """Always ``stateful_set``, which tells this rollout apart from those of other workload kinds."""
    desired_replicas: Count
    """The number of pods the stateful set is set to run (its ``spec.replicas``, 1 when unset)."""
    replicas: Count
    """The number of pods the stateful set's status counts (``status.replicas``)."""
    updated_replicas: Count
    """The number of pods that run the update revision (``status.updatedReplicas``)."""
    available_replicas: Count
    """The number of pods that are ready and have stayed ready long enough to count as available
    (``status.availableReplicas``)."""
    current_revision: Identifier | None
    """The revision the stateful set's status says its current pods run (``currentRevision``); null when the status
    names none."""
    update_revision: Identifier | None
    """The revision of the stateful set's current pod template (its status's ``updateRevision``), which new and updated
    pods run; null when the status names none."""
    strategy: Literal["rolling_update", "on_delete"]
    """How the stateful set replaces its pods: gradually (``rolling_update``) or only when a pod is deleted by hand
    (``on_delete``)."""
    partition: Count
    """The number of pods a rolling update leaves on the old revision on purpose
    (``spec.updateStrategy.rollingUpdate.partition``); 0 when none are held back."""

    def complete_by_counts(self) -> bool:
        return (
            self.strategy == "rolling_update"
            and self.partition == 0
            and self.updated_replicas == self.desired_replicas
            and self.update_revision is not None
            and self.current_revision == self.update_revision
            and self.available_replicas == self.desired_replicas
        )

    def expected_live_pods_by_counts(self) -> int:
        return self.desired_replicas


class DaemonSetRollout(_Rollout):
    """A daemon set's rollout: finished when every node it should run on runs the current template, available, and no
    pod is left on a node it no longer selects. An on-delete rollout never finishes by itself."""

    kind: Literal["daemon_set"]
    """Always ``daemon_set``, which tells this rollout apart from those of other workload kinds."""
    desired_number_scheduled: Count
    """The number of nodes the daemon set should run a pod on (``status.desiredNumberScheduled``)."""
    current_number_scheduled: Count
    """The number of nodes that run a pod of the daemon set and should (``status.currentNumberScheduled``)."""
    updated_number_scheduled: Count
    """The number of nodes whose pod runs the current pod template (``status.updatedNumberScheduled``)."""
    number_available: Count
    """The number of nodes whose pod of the daemon set is ready and available (``status.numberAvailable``)."""
    number_misscheduled: Count
    """The number of nodes that run a pod of the daemon set although they should not (``status.numberMisscheduled``)."""
    strategy: Literal["rolling_update", "on_delete"]
    """How the daemon set replaces its pods: gradually (``rolling_update``) or only when a pod is deleted by hand
    (``on_delete``)."""

    def complete_by_counts(self) -> bool:
        return (
            self.strategy == "rolling_update"
            and self.updated_number_scheduled == self.desired_number_scheduled
            and self.number_available == self.desired_number_scheduled
            and self.number_misscheduled == 0
        )

    def expected_live_pods_by_counts(self) -> int:
        return self.desired_number_scheduled


# A workload's rollout state, told apart by the workload's kind.
KubernetesRollout = Annotated[DeploymentRollout | StatefulSetRollout | DaemonSetRollout, Field(discriminator="kind")]
