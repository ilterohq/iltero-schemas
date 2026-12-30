"""The ``external_image_scan`` activity, the third of the ``image_release`` change type: a run that scans an image
another party built, such as a vendor's.

A record of it names the image the run scanned, by its repository and digest; the digest of each platform's image when
the image is an index; and the vulnerability scans of each platform image, which the plan stage kept as an image
build's plan stage keeps them (``models.image.vulnerability_scans``), so the same rules read them
(``change_types.image.scan_body``). The run builds and deploys nothing and belongs to no environment, so its
record has no change digest and nothing to approve.

The record names no tag, no build tool's metadata file, no commit, no attestation and no test report: it says what
the scanners found in one digest, never who built the image or from what. Its plan stage evaluates no built-in
assertion, so the activity has no check that ties its evaluations to its checked content
(``Activity.carried_out_matches_checked`` is None): a reader shows that check as not applicable, never as passed.
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types.common.activity import (
    Activity,
    event_decided_at_its_own_stage,
    no_project_exception_results,
)
from iltero_schemas.change_types.image.pipelines_word import pipelines_word_in_words
from iltero_schemas.change_types.image.scan_files import check_raw_index
from iltero_schemas.change_types.image.scanner_reports_results import build_scanner_reports_results
from iltero_schemas.change_types.image.stage_rules import check_image_stage
from iltero_schemas.change_types.image.stated_scan_settings import (
    build_stated_scan_settings,
    scanned_requirement_places,
)
from iltero_schemas.change_types.image.vulnerability_scan_checks import (
    SCAN_DOCUMENTS,
    check_vulnerability_scans,
    named_scan_documents,
    recorded_image_scanner_runs,
    scanner_pin_of_the_scans,
)
from iltero_schemas.change_types.image.vulnerability_scan_problems import image_scan_problems
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.base import StrictModel
from iltero_schemas.models.common.change_type import EXTERNAL_IMAGE_SCAN_ACTIVITY, IMAGE_RELEASE_TYPE
from iltero_schemas.models.common.checked_content import CheckedImage, checked_image
from iltero_schemas.models.common.fields import Digest, Identifier
from iltero_schemas.models.common.scanner_run_details import RecordedScannerRun
from iltero_schemas.models.common.scanners import RequirementPlace
from iltero_schemas.models.image.deploy import DeployedImageRef
from iltero_schemas.models.image.naming import IMAGE_INDEX, MAX_PLATFORM_DIGESTS, check_platform_digests
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityScans
from iltero_schemas.scanners.image.runs import IMAGE_SCANNER_RUNS

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.document_names import DocumentName
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
    from iltero_schemas.models.common.verification_states import VerificationState

__all__ = ["EXTERNAL_IMAGE_SCAN", "ExternalImageScan"]


class ExternalImageScan(StrictModel):
    """The image one scan run scanned, and the vulnerability scans of each of its platform images.

    ``image`` names no tag: nothing ties a tag to a digest without the build tool's own file, which the record never
    has. ``platform_digests`` and ``index_evidence_ref`` are those of an image build's record, and follow the same
    rules. ``vulnerability_scans`` is always present: a run that ran no scanner still lists each platform image as not
    scanned.
    """

    activity: Literal["external_image_scan"]
    """Always ``external_image_scan``, which tells this body apart from the bodies of the other activities."""
    image: DeployedImageRef
    """The image that another party built and the run scanned, named by its repository and digest."""
    platform_digests: Annotated[list[Digest], Field(max_length=MAX_PLATFORM_DIGESTS)]
    """The digest of each platform's image the index lists, without attestation manifests; empty exactly for an image
    pushed as a single manifest."""
    index_evidence_ref: Identifier | None
    """The name, in the record's evidence register, of the image's raw index as the pipeline gave it, whose digest is
    the image's; null exactly for an image pushed as a single manifest."""
    vulnerability_scans: VulnerabilityScans
    """The vulnerability scans of each platform image; always present, and a platform image no scanner ran on is listed
    as not scanned."""

    @model_validator(mode="after")
    def _platforms_come_from_the_index(self) -> ExternalImageScan:
        check_platform_digests(self.image.digest, self.platform_digests)
        if (self.index_evidence_ref is None) != (not self.platform_digests):
            raise ValueError(
                "an image pushed as an index names both its raw index and its platform digests; "
                "an image pushed as one manifest names neither"
            )
        return self


def _body(car: CAR) -> ExternalImageScan:
    """The record's change, which this activity's rules are only ever called on."""
    if not isinstance(car.change, ExternalImageScan):
        raise TypeError(f"an external_image_scan rule was called on a record of {car.change.activity}")
    return car.change


def _checked_content(car: CAR) -> CheckedImage:
    image = _body(car).image
    return checked_image(image.repository, image.digest)


def _check_index(car: CAR, scan: ExternalImageScan) -> None:
    """The raw index the scan names is an entry of the record's evidence register, kept as the pipeline gave it."""
    if scan.index_evidence_ref is None:
        return
    refs = {ref.ref_id: ref for ref in car.evidence_refs}
    if scan.index_evidence_ref not in refs:
        raise ValueError("change.index_evidence_ref names a file of the record's evidence register")
    check_raw_index(refs[scan.index_evidence_ref], scan.image.digest)


def _check_served_by(car: CAR) -> None:
    """The scan reads no part only the server holds besides the verified source of its job, which the server gives
    exactly when it opened the run: every evaluation names where its reply came from accordingly."""
    opened_by = car.run.opened_by
    expected_source = "server" if opened_by == "server" else "none"
    if any(event.provenance.served_by != expected_source for event in car.listed_events):
        raise ValueError(
            f"every evaluation of a scan whose run was opened by {opened_by} names served_by {expected_source}"
        )


def _named_documents(car: CAR) -> Mapping[Stage, Mapping[DocumentName, tuple[str, ...]]]:
    """The raw index the scan names, which its plan stage must keep, and, in a tracked run, the files of its
    vulnerability scans (``named_scan_documents``)."""
    scan = _body(car)
    index = {IMAGE_INDEX: (scan.index_evidence_ref,)} if scan.index_evidence_ref else {}
    return MappingProxyType({Stage.PLAN: MappingProxyType({**index, **named_scan_documents(car, scan)})})


def _check_record(car: CAR) -> None:
    """A scan is of no environment, and its plan stage counts the one image it scanned."""
    scan = _body(car)
    check_image_stage(car, (Stage.PLAN,))
    if car.subject.environment is not None:
        raise ValueError("a scan of an external image belongs to no environment")
    _check_index(car, scan)
    _check_served_by(car)
    scope = car.stages[Stage.PLAN].coverage.subjects_in_scope
    if scope.source_digest != digest_of(scan.model_dump(mode="json", by_alias=True)):
        raise ValueError("the plan stage counts the one image the scan describes, by its digest")
    check_vulnerability_scans(car, scan, EXTERNAL_IMAGE_SCAN)


def _recorded_scanner_runs(car: CAR) -> tuple[RecordedScannerRun, ...]:
    return recorded_image_scanner_runs(_body(car))


def _kept_scanner_report_problems(car: CAR, files: KeptFiles) -> list[tuple[str, str]]:
    return image_scan_problems(car, _body(car), files)


def _scanner_reports_results(
    car: CAR, problems: list[tuple[str, str]]
) -> Mapping[tuple[VerificationState, str], str | None]:
    return build_scanner_reports_results(car, _body(car), problems)


def _requirement_places(car: CAR) -> list[RequirementPlace]:
    return scanned_requirement_places(_body(car))


def _stated_scan_settings(car: CAR, stage: Stage) -> StatedScanSettings | None:
    return build_stated_scan_settings(_body(car), stage)


def _no_problems(_car: CAR) -> list[tuple[str, str]]:
    return []


EXTERNAL_IMAGE_SCAN = Activity(
    name=EXTERNAL_IMAGE_SCAN_ACTIVITY,
    change_type=IMAGE_RELEASE_TYPE,
    run_type="scan",
    stages=(Stage.PLAN,),
    project_may_leave_out=frozenset(),
    environment_policy_may_leave_out=frozenset(),
    stages_that_need_the_server=frozenset(),
    not_supported=lambda _car: frozenset(),
    required_documents=MappingProxyType({Stage.PLAN: ("record",)}),
    named_documents=_named_documents,
    documents_a_stage_may_send=MappingProxyType({Stage.PLAN: frozenset({IMAGE_INDEX, *SCAN_DOCUMENTS})}),
    # The scan changes nothing, so no check ties its evaluations to what was carried out.
    carried_out_matches_checked=None,
    always_evaluated=MappingProxyType({}),
    expected_statuses=lambda _car: MappingProxyType({}),
    enforced_in_advisory_mode=frozenset(),
    checked_content=_checked_content,
    input_parts_of_the_record=lambda _car, _stage: MappingProxyType({}),
    check_record=_check_record,
    change_digest_problems=_no_problems,
    integrity_problems=_no_problems,
    reads_a_state_after_the_apply=False,
    scanner_tools=frozenset(IMAGE_SCANNER_TOOLS),
    scanner_runs=IMAGE_SCANNER_RUNS,
    recorded_scanner_runs=_recorded_scanner_runs,
    scanner_pins_by_stage=lambda car: scanner_pin_of_the_scans(_body(car)),
    stages_that_keep_scanner_reports=frozenset({Stage.PLAN}),
    kept_scanner_report_problems=_kept_scanner_report_problems,
    scanner_reports_results=_scanner_reports_results,
    drift_check_results=None,
    stated_scan_settings=_stated_scan_settings,
    requirement_places=_requirement_places,
    stage_decided_at=event_decided_at_its_own_stage,
    vulnerability_database_settings="databases_and_age_limit",
    stages_whose_checks_scanner_results_decide=frozenset(),
    stages_whose_reports_only_the_pipeline_runs=frozenset(),
    stages_that_apply_project_exceptions=frozenset(),
    stage_that_applies_served_exceptions=None,
    served_exception_coverage=None,
    project_exception_results=no_project_exception_results,
    served_exception_scope_kind=None,
    server_reference_times=MappingProxyType({Stage.PLAN: "token_issued_at"}),
    inputs_the_pipeline_vouches_for=lambda stages: pipelines_word_in_words(EXTERNAL_IMAGE_SCAN_ACTIVITY, stages),
    upload_tokens_name_a_unit=False,
)
