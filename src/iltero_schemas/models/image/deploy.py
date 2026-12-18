"""What a deployment of a built image to one environment reports: the build it used, the image it deployed, and what
was running afterwards.

The server finds the build of the image by its digest and accepts it against
the environment's accepted build sources; the record keeps what the server
served (``AcceptedBuild``: the build's run, record, platform images, the
commit its source was verified from, and the vulnerability scans of its
platform images, ``cited_scans``), never a build the pipeline named. An image whose build Iltero did not record has
no build: the environment may have accepted it by its digest instead (``AcceptedExternalImage``). In a run no server
opened, an evaluation input holds the unknown marker in their place, since only
the server can say whether it accepted either. The deployed image
and the reading of the workload afterwards are the pipeline's word, and so is
when each happened: neither names a time. The stage that reports each was
observed no earlier than the pipeline reported it.
"""

from __future__ import annotations

from typing import Annotated, Literal, NamedTuple, Protocol

from pydantic import Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import Commit, Count, Digest, Identifier, Uuid
from iltero_schemas.models.common.git import GitRepository
from iltero_schemas.models.common.scanners import MAX_SCANNER_REQUIREMENTS, ScannerRequirement
from iltero_schemas.models.common.unknown_markers import NotReported, NotSuppliedByTheServer
from iltero_schemas.models.image.cited_scans import PlatformImageScans, check_scanned_platform_images
from iltero_schemas.models.image.external_images import AcceptedExternalImage, check_external_image_of
from iltero_schemas.models.image.images_an_exception_covers import (
    BuildsOfASourceRepository,
    ExternalImagesOfAnImageRepository,
    ImagesAnExceptionCovers,
)
from iltero_schemas.models.image.kubernetes import KubernetesRollout, KubernetesWorkload, StatefulSetRollout
from iltero_schemas.models.image.naming import (
    MAX_PLATFORM_DIGESTS,
    ImageReference,
    ImageRepository,
    PlatformOfImage,
    check_platform_digests,
    check_platforms,
    repository_of,
)
from iltero_schemas.models.image.vulnerability_scans import (
    MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS,
    check_requirement_groups,
)

__all__ = [
    "Accepted",
    "AcceptedBuild",
    "AcceptedImageScans",
    "CITED_BY_THE_BUILD",
    "CITED_BY_THE_SCAN_RUN",
    "ChangeOfAnImage",
    "ContainerRead",
    "ContainerRole",
    "DeployedImageRef",
    "FileRead",
    "ImageChange",
    "ImageDeployment",
    "ImageDriftCheck",
    "MAX_CONTAINERS",
    "MAX_CONTAINERS_READ",
    "MAX_PODS",
    "MAX_POD_CONTAINERS",
    "PodState",
    "Rollout",
    "THE_ACCEPTED_BUILD",
    "THE_SCAN_RUN_OF_THE_ACCEPTED_EXTERNAL_IMAGE",
    "TemplateContainer",
    "TemplateRole",
    "VulnerabilityScanSettings",
    "Workload",
    "accepted_image_scans",
    "accepted_of",
    "accepted_scans",
    "check_accepted_build",
    "check_compared",
]

# More containers than one pod template lists.
MAX_CONTAINERS = 256
# More pods than one workload runs: a daemon set on the largest cluster Kubernetes supports, with room for a rollout.
MAX_PODS = 10_000
# More containers of pods than one reading lists: every pod's every container, counted once per pod.
MAX_POD_CONTAINERS = 100_000
# More groups of containers than one reading finds: pods whose container shares every field but pods share a group.
MAX_CONTAINERS_READ = 1024
# What a container is to its pod: one of its containers, an init container that runs to completion first, a sidecar
# (an init container that keeps running), or a debugging container added to the running pod.
TemplateRole = Literal["app", "init", "sidecar"]
ContainerRole = Literal["app", "init", "sidecar", "ephemeral"]
# A pod being deleted is terminating; one whose containers all stopped is finished; any other is live.
PodState = Literal["live", "terminating", "finished"]


class AcceptedBuild(StrictModel):
    """The build of the image the server accepted for the environment: its run, its record, its platform digests, and
    the commit and repository its source was verified from.

    ``verified_commit`` is the ``verified_source.commit`` the server served in the build's evaluation input, and
    ``repository`` the git host's identity of the repository that verified source names; the server maps the CI
    system's repository to the git host's.
    ``build_commit`` is the commit the image's build metadata names, null when it names none. Accepting a build does
    not require the two commits to agree, so a review of the verified commit speaks for the image only when they do.
    ``vulnerability_scans`` is the build's scans of each platform image (``cited_scans``), and ``scanner_pin_digest``
    the scanner pin they ran under, as the build's record names it; both null when the build names no scans.
    """

    run_id: Uuid
    record_digest: Digest
    platform_digests: Annotated[list[Digest], Field(max_length=MAX_PLATFORM_DIGESTS)]
    # The platform the build's image index names for each of ``platform_digests``, in the same order; empty for an
    # image pushed as a single manifest.
    platforms: Annotated[list[PlatformOfImage], Field(max_length=MAX_PLATFORM_DIGESTS)]
    verified_commit: Commit
    build_commit: Commit | None
    repository: GitRepository
    # One entry per platform image, sorted by its digest: those ``platform_digests`` lists, or the image itself for an
    # image pushed as a single manifest (``check_accepted_build``).
    vulnerability_scans: (
        Annotated[list[PlatformImageScans], Field(min_length=1, max_length=MAX_PLATFORM_DIGESTS)] | None
    )
    # The digest of the scanner pin and every runs file the build's scans ran under (``scanners.scanner_pin_digest``):
    # set exactly when ``vulnerability_scans`` is.
    scanner_pin_digest: Digest | None

    @model_validator(mode="after")
    def _in_order(self) -> AcceptedBuild:
        if not sorted_unique(self.platform_digests):
            raise ValueError("platform_digests are named once each, in order")
        check_platforms(self.platform_digests, self.platforms)
        if (self.scanner_pin_digest is None) != (self.vulnerability_scans is None):
            raise ValueError(
                "an accepted build names the scanner pin its vulnerability scans ran under exactly when it names them"
            )
        if self.vulnerability_scans is not None:
            check_scanned_platform_images(self.platform_digests, self.vulnerability_scans, None)
        return self


def check_accepted_build(image_digest: str, build: AcceptedBuild) -> None:
    """Raise ``ValueError`` unless ``build`` is a build of the image of ``image_digest``: its platform digests are the
    image's (``check_platform_digests``), and its vulnerability scans name the image itself when it was pushed as a
    single manifest."""
    check_platform_digests(image_digest, build.platform_digests)
    if build.vulnerability_scans is not None:
        check_scanned_platform_images(build.platform_digests, build.vulnerability_scans, image_digest)


# Where an image deploy's record names the scans its accepted build, or the scan run of its accepted external image,
# cites.
CITED_BY_THE_BUILD = "change.build.vulnerability_scans"
CITED_BY_THE_SCAN_RUN = "change.accepted_external_image.scan.vulnerability_scans"
# What a sentence calls each, where it says the databases and scanner pin a run statement signs.
THE_ACCEPTED_BUILD = "the accepted build"
THE_SCAN_RUN_OF_THE_ACCEPTED_EXTERNAL_IMAGE = "the scan run of the accepted external image"


class AcceptedImageScans(NamedTuple):
    """What the server accepted for an image deploy that names the scans its vulnerability checks read: where the
    record names them (``cited_at``), what a sentence calls it (``described_as``), the platform images of the accepted
    build or external image, the scans cited for each (None when none are named), the scanner pin they ran under, and
    the images an exception about their findings covers: the builds of the source repository the accepted build was
    verified from (``AcceptedBuild.repository``), or the external images of the accepted image repository
    (``AcceptedExternalImage.repository``), never what the pipeline names."""

    cited_at: str
    described_as: str
    platform_digests: list[str]
    vulnerability_scans: list[PlatformImageScans] | None
    scanner_pin_digest: str | None
    images_an_exception_covers: ImagesAnExceptionCovers


# What the server accepted for an image deploy: a build, an external image in its place, the unknown marker in a run no
# server opened, or none.
Accepted = AcceptedBuild | AcceptedExternalImage | NotSuppliedByTheServer | None


def accepted_scans(accepted: Accepted) -> AcceptedImageScans | None:
    """The scans of ``accepted``: the build's, or those of the scan run the acceptance of an external image names (none
    when it names no scan run); None when the server accepted neither, or when a run no server opened holds the unknown
    marker."""
    if isinstance(accepted, AcceptedBuild):
        return AcceptedImageScans(
            CITED_BY_THE_BUILD,
            THE_ACCEPTED_BUILD,
            accepted.platform_digests,
            accepted.vulnerability_scans,
            accepted.scanner_pin_digest,
            BuildsOfASourceRepository(kind="builds", source_repository=accepted.repository),
        )
    if isinstance(accepted, AcceptedExternalImage):
        scan = accepted.scan
        return AcceptedImageScans(
            CITED_BY_THE_SCAN_RUN,
            THE_SCAN_RUN_OF_THE_ACCEPTED_EXTERNAL_IMAGE,
            accepted.platform_digests,
            scan.vulnerability_scans if scan is not None else None,
            scan.scanner_pin_digest if scan is not None else None,
            ExternalImagesOfAnImageRepository(kind="external_images", image_repository=accepted.repository),
        )
    return None


class ChangeOfAnImage(Protocol):
    """What the image deploy's change, and an evaluation input's, name of what the server accepted."""

    @property
    def build(self) -> AcceptedBuild | NotSuppliedByTheServer | None: ...

    @property
    def accepted_external_image(self) -> AcceptedExternalImage | NotSuppliedByTheServer | None: ...


def accepted_of(change: ChangeOfAnImage) -> Accepted:
    """What the server accepted for the image deploy ``change``: its build, else its external image; the unknown marker
    exactly when ``change.build`` is."""
    return change.build if change.build is not None else change.accepted_external_image


def accepted_image_scans(change: ChangeOfAnImage) -> AcceptedImageScans | None:
    """The scans of the build or external image the server accepted for the image deploy ``change`` (see
    ``accepted_scans``): the one place the readers of an accepted build's scans read them from."""
    return accepted_scans(accepted_of(change))


class VulnerabilityScanSettings(StrictModel):
    """What the environment's policy holds an image deploy's vulnerability checks to, as the record states it: the
    groups of scanners each platform image's scans must meet, and how many days old a database may be at the deploy. A
    reader compares them with the run statement's settings."""

    # Sorted, each scanner in one group at most.
    scanner_requirements: Annotated[list[ScannerRequirement], Field(max_length=MAX_SCANNER_REQUIREMENTS)]
    vulnerability_database_age_limit_days: Annotated[int, Field(ge=1, le=MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS)]

    @model_validator(mode="after")
    def _groups(self) -> VulnerabilityScanSettings:
        check_requirement_groups(self.scanner_requirements)
        return self


class DeployedImageRef(StrictModel):
    """An image by its repository and digest."""

    repository: ImageRepository
    digest: Digest


class ImageChange(StrictModel):
    """A deployment of an image, as an evaluation input carries it: its change digest, the image, and its build."""

    digest: Digest
    image: DeployedImageRef
    # Null when the server accepted no build of the image; the unknown marker when no server opened the run.
    build: AcceptedBuild | NotSuppliedByTheServer | None
    # The acceptance the server served for an image whose build Iltero did not record: null when it served none, which
    # it never does beside an accepted build; the unknown marker exactly when ``build`` holds it.
    accepted_external_image: AcceptedExternalImage | NotSuppliedByTheServer | None
    # The digest of each platform's image, as the server read them: those of the accepted build, or of the accepted
    # external image; null when it accepted neither, and the unknown marker exactly when ``build`` holds it. The check
    # that the workload runs the deployed image reads them here, whichever the server accepted.
    platform_digests: Annotated[list[Digest], Field(max_length=MAX_PLATFORM_DIGESTS)] | NotSuppliedByTheServer | None

    @model_validator(mode="after")
    def _platforms(self) -> ImageChange:
        if isinstance(self.build, AcceptedBuild):
            check_accepted_build(self.image.digest, self.build)
        if isinstance(self.build, NotSuppliedByTheServer) != isinstance(
            self.accepted_external_image, NotSuppliedByTheServer
        ):
            raise ValueError(
                "change.build and change.accepted_external_image hold the unknown marker together: both hold it only "
                "in a run no server opened"
            )
        if isinstance(self.accepted_external_image, AcceptedExternalImage):
            if self.build is not None:
                raise ValueError("an image deploy names an accepted build or an accepted external image, never both")
            check_external_image_of(self.image.repository, self.image.digest, self.accepted_external_image)
        if self.platform_digests != self._accepted_platform_digests():
            raise ValueError(
                "change.platform_digests are those of the accepted build or of the accepted external image, null when "
                "the server accepted neither, and the unknown marker exactly when change.build is"
            )
        return self

    def _accepted_platform_digests(self) -> list[str] | NotSuppliedByTheServer | None:
        """The platform digests of whichever of the build and the external image the change names."""
        if isinstance(self.build, AcceptedBuild):
            return self.build.platform_digests
        if isinstance(self.accepted_external_image, AcceptedExternalImage):
            return self.accepted_external_image.platform_digests
        return self.build


class ImageDeployment(StrictModel):
    """The image the pipeline reports it deployed, on its word. The post-deploy stage was observed no earlier than the
    pipeline reported it."""

    repository: ImageRepository
    digest: Digest
    reported_by: Literal["pipeline"]


# The workload a reading read, and the state of its rollout, told apart by the platform that runs it; another
# platform adds its own shapes.
Workload = KubernetesWorkload
Rollout = KubernetesRollout


class FileRead(NamedTuple):
    """One file a reading was taken from: the field that names it, what it is, and its name in the evidence
    register."""

    field: str
    description: str
    ref_id: str


class TemplateContainer(StrictModel):
    """One container of the workload's pod template: what it is to the pod, the image it names, with its repository
    in its one spelling, and whether the reading compares what it runs."""

    name: Identifier
    role: TemplateRole
    image_reference: ImageReference
    compared: bool


class ContainerRead(StrictModel):
    """One container as the pods listed ran it: those pods share its name, role, image, digest, state and revision.

    The image reference is the pod's own, which can differ from the template's. The digest is the image the
    container runs, from its status; it is the unknown marker when the status names no registry digest.
    """

    name: Identifier
    role: ContainerRole
    image_reference: ImageReference
    compared: bool
    digest: Digest | NotReported
    pod_state: PodState
    # The pod's template revision: its pod-template-hash or controller-revision-hash label; null when it has none.
    revision: Identifier | None
    pods: Annotated[list[Identifier], Field(min_length=1, max_length=MAX_PODS)]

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


class _Pod:
    """One pod as containers_read lists it: its state, its revision, and its containers by name and role."""

    def __init__(self, entry: ContainerRead) -> None:
        self.state = entry.pod_state
        self.revision = entry.revision
        self.containers: dict[str, str] = {}


class ImageDriftCheck(StrictModel):
    """What one reading of the workload, after the deployment, found: the state of its rollout, its pod template,
    and what every container of every pod it owns ran, with the raw files the reading was taken from."""

    run_id: Uuid
    change_digest: Digest
    workload: Workload
    rollout: Rollout
    # Every container of the pod template, by name, whether or not it is compared.
    template_containers: Annotated[list[TemplateContainer], Field(min_length=1, max_length=MAX_CONTAINERS)]
    containers_read: Annotated[list[ContainerRead], Field(max_length=MAX_CONTAINERS_READ)]
    # The live pods read; recomputed from containers_read.
    live_pods_read: Count
    # The version the cluster gave the pod list read.
    pods_resource_version: Identifier
    # The files the reading was taken from, each by its name in the record's evidence register: the workload object
    # read before and again after the pods were listed, the pod list, and the objects between the workload and its
    # pods (a deployment's replica sets), null for a workload that owns its pods.
    workload_before_pods_listing_evidence_ref: Identifier
    workload_after_pods_listing_evidence_ref: Identifier
    pods_evidence_ref: Identifier
    pod_owners_evidence_ref: Identifier | None

    def files_read(self) -> list[FileRead]:
        """Each file the reading was taken from, in the order its fields are written."""
        files = [
            FileRead(
                "workload_before_pods_listing_evidence_ref",
                "the workload read before the pods were listed",
                self.workload_before_pods_listing_evidence_ref,
            ),
            FileRead(
                "workload_after_pods_listing_evidence_ref",
                "the workload read after the pods were listed",
                self.workload_after_pods_listing_evidence_ref,
            ),
            FileRead("pods_evidence_ref", "the pod list read", self.pods_evidence_ref),
        ]
        if self.pod_owners_evidence_ref is not None:
            files.append(FileRead("pod_owners_evidence_ref", "the pod owners read", self.pod_owners_evidence_ref))
        return files

    @model_validator(mode="after")
    def _read(self) -> ImageDriftCheck:
        if self.rollout.kind != self.workload.kind:
            raise ValueError("rollout is the state of the workload's kind of rollout")
        if not sorted_unique([container.name for container in self.template_containers]):
            raise ValueError("template_containers lists each container of the pod template once, sorted by name")
        keys = [entry.sort_key() for entry in self.containers_read]
        if keys != sorted(set(keys)):
            raise ValueError("containers_read lists each group once, sorted")
        if sum(len(entry.pods) for entry in self.containers_read) > MAX_POD_CONTAINERS:
            raise ValueError(f"a reading lists at most {MAX_POD_CONTAINERS} containers of pods")
        pods = self._pods()
        if len(pods) > MAX_PODS:
            raise ValueError(f"a reading lists at most {MAX_PODS} pods")
        live = [pod for pod in pods.values() if pod.state == "live"]
        if self.live_pods_read != len(live):
            raise ValueError("live_pods_read is the number of live pods containers_read lists")
        if self.rollout.complete:
            self._check_finished_rollout(live)
        if (self.pod_owners_evidence_ref is not None) != (self.workload.kind == "deployment"):
            raise ValueError("pod_owners_evidence_ref names a deployment's replica sets, and only a deployment's")
        names = [file.ref_id for file in self.files_read()]
        if len(set(names)) != len(names):
            raise ValueError("the files a reading was taken from are each a different file")
        return self

    def _pods(self) -> dict[str, _Pod]:
        """Each pod read, by name; a pod lists each container once, in one state and revision, and compares a
        container its template compares."""
        compared = {container.name for container in self.template_containers if container.compared}
        pods: dict[str, _Pod] = {}
        for entry in self.containers_read:
            if entry.name in compared and not entry.compared:
                raise ValueError("a pod's container is compared when its template container is")
            for name in entry.pods:
                pod = pods.setdefault(name, _Pod(entry))
                if (pod.state, pod.revision) != (entry.pod_state, entry.revision):
                    raise ValueError("each pod has one state and one revision")
                if entry.name in pod.containers:
                    raise ValueError("a pod lists each of its containers once")
                pod.containers[entry.name] = entry.role
        return pods

    def _check_finished_rollout(self, live: list[_Pod]) -> None:
        """Once the rollout has finished, every live pod is of the current template: it lists every template
        container in its role, and all are of one revision, a stateful set's update revision."""
        template = {container.name: container.role for container in self.template_containers}
        if any(pod.containers.get(name) != role for pod in live for name, role in template.items()):
            raise ValueError("once the rollout has finished, every live pod lists every template container")
        revisions = {pod.revision for pod in live}
        current = self.rollout.update_revision if isinstance(self.rollout, StatefulSetRollout) else None
        if len(revisions) > 1 or (live and current is not None and revisions != {current}):
            raise ValueError("once the rollout has finished, every live pod is of its current revision")


def check_compared(check: ImageDriftCheck, repository: str) -> None:
    """Raise ``ValueError`` unless the reading compares every container, of the template or of a pod, that names an
    image of ``repository``, the deployed one."""
    named = [(c.compared, c.image_reference) for c in check.template_containers] + [
        (c.compared, c.image_reference) for c in check.containers_read
    ]
    if any(not compared and repository_of(reference) == repository for compared, reference in named):
        raise ValueError("a reading compares every container whose image is from the deployed repository")
