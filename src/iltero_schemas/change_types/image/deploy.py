"""The ``image_deploy`` activity: a built container image deployed to one environment.

A record of it starts at the pre-deploy stage, where the change is approved:
the image, by its repository and digest, in the record's unit and
environment, which its change digest names. The build of the image is the one
the server found by the digest and accepted for the environment; the record
keeps what the server served, and a run the tool opened names none. The
pre-deploy stage checks that there is one: it fails without it in a run the
server opened, and is unknown in a run the tool opened. When the accepted
build names the vulnerability scans of its platform images, or the acceptance
of an external image names the scan run the server chose (``ExternalImageScanRun``), the pre-deploy
stage cites their files (``cited_scan_checks``) and works out what they found
at the deploy (``cited_scan_problems``). After the
deployment the pipeline reports the image it deployed, and at post-verify what
the workload ran when it was read.
"""

from __future__ import annotations

from types import MappingProxyType
from typing import TYPE_CHECKING, Literal

from pydantic import model_validator

from iltero_schemas.assertions.paths import (
    BUILD_ACCEPTED_FOR_ENVIRONMENT_ID,
    EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT_ID,
    REPORTED_IMAGE_MATCHES_CHECKED_IMAGE_ID,
    RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE_ID,
)
from iltero_schemas.canonical import change_digest
from iltero_schemas.change_types.common.activity import (
    Activity,
    event_decided_at_its_own_stage,
    no_project_exception_results,
    no_requirement_places,
)
from iltero_schemas.change_types.common.bindings import bound_to_change_digest_problems
from iltero_schemas.change_types.common.evidence import JSON_MEDIA_TYPE, given_file_digest
from iltero_schemas.change_types.image.build import ImageRef
from iltero_schemas.change_types.image.cited_scan_checks import check_cited_scans, recorded_cited_scanner_runs
from iltero_schemas.change_types.image.cited_scan_problems import cited_scan_problems
from iltero_schemas.change_types.image.excepted_findings import findings_failures_covered
from iltero_schemas.change_types.image.pipelines_word import pipelines_word_in_words
from iltero_schemas.change_types.image.scanner_reports_results import deploy_scanner_reports_results
from iltero_schemas.change_types.image.stage_rules import check_image_stage
from iltero_schemas.change_types.image.stated_scan_settings import deploy_stated_scan_settings
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import IMAGE_DEPLOY_ACTIVITY, IMAGE_RELEASE_TYPE
from iltero_schemas.models.common.checked_content import CheckedImage, checked_image
from iltero_schemas.models.common.event_reasons import EVALUATOR_FAULT_REASONS
from iltero_schemas.models.common.fields import Digest
from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
from iltero_schemas.models.image.deploy import (
    AcceptedBuild,
    ImageDeployment,
    ImageDriftCheck,
    VulnerabilityScanSettings,
    check_accepted_build,
    check_compared,
)
from iltero_schemas.models.image.external_images import AcceptedExternalImage, check_external_image_of
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.scanners.image.runs import IMAGE_SCANNER_RUNS

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from iltero_schemas.models.common.car import CAR, StageRecord
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.served_exceptions import ServedException
    from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
    from iltero_schemas.models.common.verification_states import VerificationState
    from iltero_schemas.models.image.vulnerability_exceptions import ExceptedFindingsFailure

__all__ = ["ACCEPTANCE_CHECK_IDS", "IMAGE_DEPLOY", "ImageDeploy", "platform_digests_of", "running_image_status"]

# The two built-in checks of how the environment accepted the image: a build Iltero recorded, or an external image
# accepted by its digest. In a run the server opened, exactly one applies.
ACCEPTANCE_CHECK_IDS = frozenset({BUILD_ACCEPTED_FOR_ENVIRONMENT_ID, EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT_ID})


class ImageDeploy(StrictModel):
    """One deployment of a built image: the image, the build the server accepted, and what the pipeline reported."""

    activity: Literal["image_deploy"]
    """Always ``image_deploy``, which tells this body apart from the bodies of the other activities."""
    digest: Digest
    """The change digest: the digest of the change type, the unit, the environment and the image deployed, which an
    approval binds to."""
    image: ImageRef
    """The image being deployed: its repository, its digest and the tag the pipeline gave, if any."""
    build: AcceptedBuild | None
    """The build of the image the server accepted for the environment, as it served it; null in a local run, or when the
    server accepted no build of the image for the environment."""
    accepted_external_image: AcceptedExternalImage | None
    """The server's acceptance of an image whose build Iltero did not record, as it served it; null in a local run, when
    the server served none, and whenever the record names an accepted build."""
    vulnerability_scan_settings: VulnerabilityScanSettings | None
    """The scanner groups and database age limit the environment holds the deploy's vulnerability checks to, as the
    record states them; a reader compares them with the run statement's settings. Set exactly in a tracked run whose
    server accepted a build of the image or an external image, whether or not it names vulnerability scans."""
    deployment: ImageDeployment | None
    """What the pipeline reports it deployed; set exactly when the post-deploy stage has reported, null before."""
    drift_check: ImageDriftCheck | None
    """What reading the workload after the deployment found; set exactly when the post-verify stage has reported, null
    before."""

    @model_validator(mode="after")
    def _build_of_the_image(self) -> ImageDeploy:
        if self.build is not None:
            check_accepted_build(self.image.digest, self.build)
        if self.accepted_external_image is not None:
            if self.build is not None:
                raise ValueError("an image deploy names an accepted build or an accepted external image, never both")
            check_external_image_of(self.image.repository, self.image.digest, self.accepted_external_image)
        return self


def _body(car: CAR) -> ImageDeploy:
    """The record's change, which this activity's rules are only ever called on."""
    if not isinstance(car.change, ImageDeploy):
        raise TypeError(f"an image_deploy rule was called on a record of {car.change.activity}")
    return car.change


def _checked_content(car: CAR) -> CheckedImage:
    image = _body(car).image
    return checked_image(image.repository, image.digest)


def _counted(stage: StageRecord, part: StrictModel, what: str) -> None:
    """``stage`` counts the one deployment by the digest of ``part``."""
    if not stage.coverage.subjects_in_scope.counts_one(part):
        raise ValueError(f"the {stage.stage.value} stage must count the one deployment by {what}")


def _check_tag(car: CAR, deploy: ImageDeploy) -> None:
    """A tag the pipeline gave was tied to the digest by a file the record keeps, before the change was approved."""
    resolution = deploy.image.tag_resolution
    if resolution is None:
        return
    if resolution.read_from_evidence_ref not in {ref.ref_id for ref in car.evidence_refs}:
        raise ValueError(
            "change.image.tag_resolution.read_from_evidence_ref names a file of the record's evidence register"
        )


def _check_deployment(car: CAR, deploy: ImageDeploy) -> None:
    """The post-deploy stage counts the one deployment."""
    deployment = deploy.deployment
    stage = car.stages.get(Stage.POST_DEPLOY)
    if (deployment is None) != (stage is None):
        raise ValueError("a record describes the deployment exactly when its post-deploy stage has reported")
    if deployment is None or stage is None:
        return
    _counted(stage, deployment, "its digest")


def _check_drift_check(car: CAR, deploy: ImageDeploy) -> None:
    """The reading of the workload is of this record's run, and counted by its stage."""
    check = deploy.drift_check
    stage = car.stages.get(Stage.POST_VERIFY)
    if (check is None) != (stage is None):
        raise ValueError("a record carries its drift check exactly when its post-verify stage has reported")
    if check is None or stage is None:
        return
    if check.run_id != car.run.id:
        raise ValueError("the drift check names the record's run")
    check_compared(check, deploy.image.repository)
    _check_files_read(car, deploy, check)
    _counted(stage, check, "the drift check that read it")


def _check_files_read(car: CAR, deploy: ImageDeploy, check: ImageDriftCheck) -> None:
    """The files the reading was taken from are JSON files of the record's evidence register,
    redacted under the record's redaction policy, and named by no other part of the record."""
    refs = {ref.ref_id: ref for ref in car.evidence_refs}
    tag = deploy.image.tag_resolution
    for field, what, ref_id in check.files_read():
        ref = refs.get(ref_id)
        if ref is None:
            raise ValueError(f"change.drift_check.{field} names a file of the record's evidence register")
        if ref.media_type != JSON_MEDIA_TYPE:
            raise ValueError(f"{what} is a file of type {JSON_MEDIA_TYPE}")
        if ref.redaction_policy is None:
            raise ValueError(f"{what} names the redaction policy that ran over it")
        given_file_digest(ref, what)
        if tag is not None and ref_id == tag.read_from_evidence_ref:
            raise ValueError(f"{what} is not the tag's metadata file")


def _opened_by_server(car: CAR) -> bool:
    return car.run.opened_by == "server"


def _check_accepted_build_checks(car: CAR) -> None:
    """The two checks of how the environment accepted the image (``_expected_statuses``) did not run, or ended in an
    error, only for a fault of the evaluator, since they always have the change; on a run the tool opened each is
    unknown for want of the server's reply."""
    opened_by_tool = not _opened_by_server(car)
    for event in car.listed_events:
        assertion_id = event.assertion.id
        if assertion_id not in ACCEPTANCE_CHECK_IDS:
            continue
        status, reason = event.evaluation.status, event.evaluation.status_reason
        if status in EVALUATOR_FAULT_REASONS:
            if reason not in EVALUATOR_FAULT_REASONS[status]:
                raise ValueError(
                    f"{assertion_id} is {status} only for a fault of the evaluator, "
                    "never for want of the change or its reply"
                )
        elif opened_by_tool and (status, reason) != ("unknown", "not_supplied_by_the_server"):
            raise ValueError(
                f"{assertion_id} is unknown with reason not_supplied_by_the_server on a run the "
                "tool opened: only the server accepts a build or an external image for the environment"
            )


def _check_record(car: CAR) -> None:
    deploy = _body(car)
    check_image_stage(car, (Stage.PRE_DEPLOY,))
    if not _opened_by_server(car) and (deploy.build is not None or deploy.accepted_external_image is not None):
        raise ValueError(
            "a run the tool opened names no build and no accepted external image: only the server accepts one for the "
            "environment"
        )
    _check_accepted_build_checks(car)
    _check_tag(car, deploy)
    _check_deployment(car, deploy)
    _check_drift_check(car, deploy)
    check_cited_scans(car, deploy, IMAGE_DEPLOY)


def _change_digest_problems(car: CAR) -> list[tuple[str, str]]:
    """The change digest is the digest of the unit's image in the record's environment, and every part bound to the
    change names it."""
    deploy = _body(car)
    problems: list[tuple[str, str]] = []
    checked = _checked_content(car).model_dump(mode="json")
    if deploy.digest != change_digest(IMAGE_RELEASE_TYPE, car.unit, car.subject.environment_name, checked):
        problems.append(("change.digest", "is not the digest of the change type, unit, environment and image"))
    if deploy.drift_check is not None and deploy.drift_check.change_digest != deploy.digest:
        problems.append(("change.drift_check.change_digest", "is not change.digest"))
    return problems + bound_to_change_digest_problems(car, deploy.digest)


def running_image_status(image_digest: str, platform_digests: list[str] | None, check: ImageDriftCheck) -> str:
    """The status ``RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE`` must give, given the deployed image's digest and the accepted
    build's or accepted external image's platform digests (None without either).

    Fail when the rollout had not finished, the live pods read are not the ones it calls for, the template compares
    no container, no live pod has a compared container, or one runs an image the change does not name; unknown when
    such a digest is not known or there is no accepted build or external image to name the platform images.
    """
    live = [entry for entry in check.containers_read if entry.pod_state == "live" and entry.compared]
    digests = {entry.digest for entry in live if isinstance(entry.digest, str)} - {image_digest}
    platforms = set(platform_digests) if platform_digests is not None else None
    if (
        not check.rollout.complete
        or check.live_pods_read != check.rollout.expected_live_pods
        or not any(container.compared for container in check.template_containers)
        or not live
        or (platforms is not None and digests - platforms)
    ):
        return "fail"
    if any(not isinstance(entry.digest, str) for entry in live) or (platforms is None and digests):
        return "unknown"
    return "pass"


def platform_digests_of(deploy: ImageDeploy) -> list[str] | None:
    """The platform images the deployed image has by the server's word: the accepted build's or the accepted external
    image's; None when the server accepted neither."""
    if deploy.build is not None:
        return deploy.build.platform_digests
    return deploy.accepted_external_image.platform_digests if deploy.accepted_external_image is not None else None


def _expected_statuses(car: CAR) -> dict[str, str]:
    """The status each built-in check must have, recomputed from what the record holds: in a run the server opened,
    whether it accepted a build of the image (a run the tool opened is held to unknown by its structure); whether the
    deployed image is the checked one; and whether the workload's live pods run it."""
    deploy = _body(car)
    expected: dict[str, str] = {}
    if _opened_by_server(car):
        accepted = deploy.accepted_external_image is not None
        expected[BUILD_ACCEPTED_FOR_ENVIRONMENT_ID] = (
            "not_applicable" if accepted else "pass" if deploy.build is not None else "fail"
        )
        expected[EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT_ID] = "pass" if accepted else "not_applicable"
    if deploy.deployment is not None:
        deployed = (deploy.deployment.repository, deploy.deployment.digest)
        expected[REPORTED_IMAGE_MATCHES_CHECKED_IMAGE_ID] = (
            "pass" if deployed == (deploy.image.repository, deploy.image.digest) else "fail"
        )
    if deploy.drift_check is not None:
        platforms = platform_digests_of(deploy)
        expected[RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE_ID] = running_image_status(
            deploy.image.digest, platforms, deploy.drift_check
        )
    return expected


def _kept_scanner_report_problems(car: CAR, files: KeptFiles) -> list[tuple[str, str]]:
    return cited_scan_problems(car, _body(car), files)


def _recorded_scanner_runs(car: CAR) -> tuple[RecordedScannerRun, ...]:
    return recorded_cited_scanner_runs(_body(car))


def _served_exception_coverage(
    car: CAR, stage: Stage, exceptions: Sequence[ServedException], files: KeptFiles
) -> list[ExceptedFindingsFailure]:
    return findings_failures_covered(car, _body(car), stage, exceptions, files)


def _scanner_reports_results(
    car: CAR, problems: list[tuple[str, str]]
) -> Mapping[tuple[VerificationState, str], str | None]:
    return deploy_scanner_reports_results(car, _body(car), problems)


def _stated_scan_settings(car: CAR, stage: Stage) -> StatedScanSettings | None:
    return deploy_stated_scan_settings(_body(car), stage)


def _no_problems(_car: CAR) -> list[tuple[str, str]]:
    """A deploy's recomputable values beyond its counts are its built-in checks' statuses (``expected_statuses``)."""
    return []


IMAGE_DEPLOY = Activity(
    name=IMAGE_DEPLOY_ACTIVITY,
    change_type=IMAGE_RELEASE_TYPE,
    run_type="change",
    stages=(Stage.PRE_DEPLOY, Stage.POST_DEPLOY, Stage.POST_VERIFY),
    project_may_leave_out=frozenset({Stage.POST_VERIFY}),
    environment_policy_may_leave_out=frozenset({Stage.POST_VERIFY}),
    stages_that_need_the_server=frozenset(),
    # The workload the image runs in may be of a kind no reader reads, such as one a cloud's own service runs.
    not_supported=lambda _car: frozenset({Stage.POST_VERIFY}),
    required_documents=MappingProxyType(
        {Stage.PRE_DEPLOY: ("record",), Stage.POST_DEPLOY: ("record",), Stage.POST_VERIFY: ("record",)}
    ),
    named_documents=lambda _car: MappingProxyType({}),
    documents_a_stage_may_send=MappingProxyType({}),
    checked_content=_checked_content,
    input_parts_of_the_record=lambda _car, _stage: MappingProxyType({}),
    check_record=_check_record,
    change_digest_problems=_change_digest_problems,
    integrity_problems=_no_problems,
    reads_a_state_after_the_apply=False,
    scanner_tools=frozenset(IMAGE_SCANNER_TOOLS),
    scanner_runs=IMAGE_SCANNER_RUNS,
    recorded_scanner_runs=_recorded_scanner_runs,
    stages_that_keep_scanner_reports=frozenset({Stage.PRE_DEPLOY}),
    kept_scanner_report_problems=_kept_scanner_report_problems,
    scanner_reports_results=_scanner_reports_results,
    drift_check_results=None,
    stated_scan_settings=_stated_scan_settings,
    requirement_places=no_requirement_places,
    stage_decided_at=event_decided_at_its_own_stage,
    vulnerability_database_settings="age_limit_only",
    stages_whose_checks_scanner_results_decide=frozenset(),
    stages_whose_reports_only_the_pipeline_runs=frozenset(),
    stages_that_apply_project_exceptions=frozenset(),
    # The pre-deploy stage applies served exceptions to the failed checks of the deployed image's findings, at the
    # server's time.
    stage_that_applies_served_exceptions=Stage.PRE_DEPLOY,
    served_exception_coverage=_served_exception_coverage,
    project_exception_results=no_project_exception_results,
    served_exception_scope_kind="vulnerability_findings",
    server_reference_times=MappingProxyType({Stage.PRE_DEPLOY: "reply_issued_at"}),
    inputs_the_pipeline_vouches_for=lambda stages: pipelines_word_in_words(IMAGE_DEPLOY_ACTIVITY, stages),
    upload_tokens_name_a_unit=False,
    carried_out_matches_checked=(REPORTED_IMAGE_MATCHES_CHECKED_IMAGE_ID, Stage.POST_DEPLOY),
    always_evaluated=MappingProxyType(
        {
            Stage.PRE_DEPLOY: ACCEPTANCE_CHECK_IDS,
            Stage.POST_DEPLOY: frozenset({REPORTED_IMAGE_MATCHES_CHECKED_IMAGE_ID}),
            Stage.POST_VERIFY: frozenset({RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE_ID}),
        }
    ),
    expected_statuses=_expected_statuses,
    enforced_in_advisory_mode=frozenset(),
)
