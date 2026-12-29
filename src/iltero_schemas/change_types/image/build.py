"""The ``image_build`` activity, the first of the ``image_release`` change type: a build run of one unit.

A record of it names the image the build pushed, by its digest; the digest of
each platform's image when the build pushed an index; the commit the build
tool's own provenance names, when it names one; and the build's attestation
file when the pipeline gave one. A build is checked at its ``plan`` stage,
where the image is produced and checked before any deployment uses it. It
belongs to no environment and deploys nothing, so it has no change digest and
nothing to approve.

The record keeps what the pipeline reported: a tag is tied to the digest by
the build tool's metadata file, the platform digests are read from the raw
index the pipeline gave, and an attestation is kept as a file, not verified.
The vulnerability scans of each platform image the plan stage kept are named
in ``vulnerability_scans`` (``models.image.vulnerability_scans``).
"""

from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType
from typing import TYPE_CHECKING, Annotated, Literal

from pydantic import Field, model_validator

from iltero_schemas.assertions.paths import BUILT_FROM_RUN_COMMIT_ID, SIGNED_FOR_RUN_ID
from iltero_schemas.canonical import digest_of
from iltero_schemas.change_types.common.activity import (
    Activity,
    event_decided_at_its_own_stage,
    no_project_exception_results,
)
from iltero_schemas.change_types.common.evidence import JSON_MEDIA_TYPE, given_file_digest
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
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.change_type import IMAGE_BUILD_ACTIVITY, IMAGE_RELEASE_TYPE
from iltero_schemas.models.common.checked_content import CheckedImage, checked_image
from iltero_schemas.models.common.document_names import DocumentName
from iltero_schemas.models.common.fields import Commit, Digest, Identifier
from iltero_schemas.models.common.scanners import RequirementPlace
from iltero_schemas.models.common.server_held_parts import AttestationNotSent, AttestationOutcome
from iltero_schemas.models.image.build_reports import (
    MAX_REPORTS,
    REPORT_MEDIA_TYPES_OF,
    ReportFormat,
    TestCounts,
    TestReport,
)
from iltero_schemas.models.image.buildx import build_metadata_of
from iltero_schemas.models.image.naming import (
    ATTESTATION_MEDIA_TYPES,
    IMAGE_INDEX,
    MAX_PLATFORM_DIGESTS,
    ImageRepository,
    ImageTag,
    check_platform_digests,
    in_one_spelling,
    repository_of,
)
from iltero_schemas.models.image.scanner_tools import IMAGE_SCANNER_TOOLS
from iltero_schemas.models.image.vulnerability_scans import VulnerabilityScans
from iltero_schemas.scanners.image.runs import IMAGE_SCANNER_RUNS

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.record_files import EvidenceRef
    from iltero_schemas.models.common.stated_scan_settings import StatedScanSettings
    from iltero_schemas.models.common.verification_states import VerificationState

__all__ = [
    "AttestationRef",
    "BuildCommit",
    "IMAGE_BUILD",
    "ImageBuild",
    "ImageRef",
    "ReportRef",
    "TagResolution",
    "check_attestation_outcome",
    "check_build_metadata",
    "reports_of_the_build",
]


class TagResolution(StrictModel):
    """The tag the pipeline gave, and where the record's link from it to the digest came from.

    The link is the pipeline's own: the build tool's metadata file, which the record keeps.
    """

    tag: ImageTag
    """The tag the pipeline gave the image."""
    read_from: Literal["pipeline_metadata_file"]
    """Always ``pipeline_metadata_file``: the link from the tag to the image digest was read from the build tool's
    metadata file, which the pipeline gave."""
    read_from_evidence_ref: Identifier
    """The name, in the record's evidence register, of the build tool's metadata file the link was read from; no
    registry was asked."""


class ImageRef(StrictModel):
    """An image: the repository it was pushed to, its digest, and the tag the pipeline gave, if any."""

    repository: ImageRepository
    """The repository the image is in."""
    digest: Digest
    """The image's digest: the index digest for an image built for several platforms, the manifest digest for an image
    pushed as a single manifest."""
    tag_resolution: TagResolution | None
    """The tag the pipeline gave the image and where its link to the digest was read; null when the pipeline gave no
    tag."""


class AttestationRef(StrictModel):
    """The build's attestation file, named by its digest as the pipeline gave it.

    The record keeps the file's digest, not its bytes: the pipeline keeps the file. ``verification`` is the tool's own
    view, which never checks the signature; the server's answer is the build's ``attestation_outcome``.
    """

    evidence_ref: Identifier
    """The name, in the record's evidence register, of the build's attestation file."""
    verification: Literal["not_verified"]
    """Always ``not_verified``: the Iltero CLI never checks the attestation's signature itself."""
    sent_to_server: bool
    """Whether the attestation file was sent to the server for checking, whatever its answer; always false in a local
    run."""


class BuildCommit(StrictModel):
    """The commit the build tool's own provenance says the image was built from, and the file it was read from.

    The file is the build tool's metadata file, which the pipeline gave and the record keeps as given; the commit is
    what the build tool wrote there, not a commit anyone verified.
    """

    commit: Commit
    """The commit the build tool's own provenance says the image was built from; it is not verified."""
    read_from: Literal["buildx_provenance"]
    """Always ``buildx_provenance``: the commit was read from the build tool's provenance in its metadata file."""
    evidence_ref: Identifier
    """The name, in the record's evidence register, of the build tool's metadata file the commit was read from."""
    verification: Literal["not_verified"]
    """Always ``not_verified``: the commit is only what the build tool wrote."""


class ReportRef(StrictModel):
    """One test report the build was given: its file, format, the image it is about and the counts the pipeline read."""

    evidence_ref: Identifier
    """The name, in the record's evidence register, of the test report file."""
    format: ReportFormat
    """The format of the test report file: ``junit``."""
    image_digest: Digest
    """The digest of the image the report is about: the image's own digest, or one of its platform digests."""
    counts: TestCounts
    """The test counts as the pipeline gave them: the pipeline's own word, read from the report named by
    ``evidence_ref``. Anyone holding that file can count again. The counts are of the report's ``<testcase>`` elements:
    the totals a ``<testsuite>`` states are ignored, a test case nested inside another is ignored, and each test case
    ends one way only, checked in the order error, then failure, then skipped."""


class ImageBuild(StrictModel):
    """The image one build of a unit pushed, the commit its provenance names, and the files that describe it."""

    activity: Literal["image_build"]
    """Always ``image_build``, which tells this body apart from the bodies of the other activities."""
    image: ImageRef
    """The image the build pushed: its repository, its digest and the tag the pipeline gave, if any."""
    platform_digests: Annotated[list[Digest], Field(max_length=MAX_PLATFORM_DIGESTS)]
    """The digest of each platform's image the index lists, without the build's attestation manifests; empty exactly
    for an image pushed as a single manifest."""
    index_evidence_ref: Identifier | None
    """The name, in the record's evidence register, of the raw index the pipeline pushed, whose digest is the image's;
    null exactly for an image pushed as a single manifest."""
    reports: Annotated[list[ReportRef], Field(max_length=MAX_REPORTS)]
    """The test reports the build was given, sorted by their names in the record's evidence register, each once; each
    report an evaluation reads is one of them, by the digest of the file as the pipeline gave it."""
    build_commit: BuildCommit | None
    """The commit the build tool's provenance says the image was built from, and the file it was read from; null when
    the provenance names no commit."""
    attestation: AttestationRef | None
    """The build's attestation file as the pipeline gave it; null when the pipeline gave none."""
    vulnerability_scans: VulnerabilityScans | None
    """The vulnerability scans the plan stage kept, one per scanner and platform image; null for a stage that kept no
    scan and requires none."""

    @model_validator(mode="after")
    def _platforms_come_from_the_index(self) -> ImageBuild:
        check_platform_digests(self.image.digest, self.platform_digests)
        if not sorted_unique([report.evidence_ref for report in self.reports]):
            raise ValueError("reports names each report once, sorted by its evidence_ref")
        if any(report.image_digest not in {self.image.digest, *self.platform_digests} for report in self.reports):
            raise ValueError("a report is about the image or one of its platform images")
        if (self.index_evidence_ref is None) != (not self.platform_digests):
            raise ValueError(
                "an image pushed as an index names both its raw index and its platform digests; "
                "an image pushed as one manifest names neither"
            )
        return self


def _body(car: CAR) -> ImageBuild:
    """The record's change, which this activity's rules are only ever called on."""
    if not isinstance(car.change, ImageBuild):
        raise TypeError(f"an image_build rule was called on a record of {car.change.activity}")
    return car.change


def _sent_to_server(build: ImageBuild) -> bool:
    """Whether the record keeps an attestation it sent the server."""
    return build.attestation is not None and build.attestation.sent_to_server


def _checked_content(car: CAR) -> CheckedImage:
    image = _body(car).image
    return checked_image(image.repository, image.digest)


def _check_evidence(car: CAR, build: ImageBuild) -> None:
    """Every file the build names is a different entry of the record's evidence register, of the type its role needs,
    and the raw index is the image's; the build tool's metadata file may give both the tag and the commit."""
    refs = {ref.ref_id: ref for ref in car.evidence_refs}
    tag_file = build.image.tag_resolution.read_from_evidence_ref if build.image.tag_resolution else None
    commit_file = build.build_commit.evidence_ref if build.build_commit else None
    named = {
        "index_evidence_ref": build.index_evidence_ref,
        "attestation.evidence_ref": build.attestation.evidence_ref if build.attestation else None,
        "image.tag_resolution.read_from_evidence_ref": tag_file,
        "build_commit.evidence_ref": commit_file,
    }
    for where, ref_id in named.items():
        if ref_id is not None and ref_id not in refs:
            raise ValueError(f"change.{where} names a file of the record's evidence register")
    if any(report.evidence_ref not in refs for report in build.reports):
        raise ValueError("change.reports names files of the record's evidence register")
    metadata = {ref_id for ref_id in (tag_file, commit_file) if ref_id is not None}
    if len(metadata) > 1:
        raise ValueError("the tag and the build's commit are read from one build tool's metadata file")
    others = (build.index_evidence_ref, build.attestation.evidence_ref if build.attestation else None)
    files = [ref_id for ref_id in (*others, *metadata) if ref_id is not None]
    files += [report.evidence_ref for report in build.reports]
    if len(set(files)) != len(files):
        raise ValueError(
            "the raw index, the attestation, the build tool's metadata file and each report are different files"
        )
    for ref_id, media_types, what in (
        (build.attestation.evidence_ref if build.attestation else None, ATTESTATION_MEDIA_TYPES, "attestation"),
        (next(iter(metadata), None), frozenset({JSON_MEDIA_TYPE}), "build tool's metadata file"),
    ):
        if ref_id is not None and refs[ref_id].media_type not in media_types:
            raise ValueError(f"the {what} is a file of type {' or '.join(sorted(media_types))}")
    if build.index_evidence_ref is not None:
        check_raw_index(refs[build.index_evidence_ref], build.image.digest)
    for ref_id in metadata:
        ref = refs[ref_id]
        if ref.redaction_policy is not None or given_file_digest(ref, "the build tool's metadata file") != ref.digest:
            raise ValueError("the build tool's metadata file is kept as the pipeline gave it")
    if build.attestation is not None:
        ref = refs[build.attestation.evidence_ref]
        if ref.redaction_policy is not None or given_file_digest(ref, "the attestation") != ref.digest:
            raise ValueError("the attestation is kept as the pipeline gave it, so its signature can be checked again")
    _check_reports(build, refs)


def _check_reports(build: ImageBuild, refs: Mapping[str, EvidenceRef]) -> None:
    """Each report is a file of its format's type, kept as the pipeline gave it, so named by the stored file's own
    digest, and no other report's."""
    read: set[str | None] = set()
    for report in build.reports:
        ref = refs[report.evidence_ref]
        if ref.redaction_policy is not None:
            raise ValueError("a test report is kept as the pipeline gave it, with nothing redacted")
        source = given_file_digest(ref, "a report")
        media_types = REPORT_MEDIA_TYPES_OF[report.format]
        if ref.media_type not in media_types:
            raise ValueError(f"a {report.format} report is a file of type {' or '.join(sorted(media_types))}")
        if source in read:
            raise ValueError("each report is a different file as the pipeline gave it")
        read.add(source)


def reports_of_the_build(car: CAR, build: ImageBuild) -> list[TestReport]:
    """The test reports of ``build`` as its evaluation inputs carry them, in the record's order: the file as the
    pipeline gave it (as kept, when redacted in a run the tool opened), its format, image and counts."""
    refs = {ref.ref_id: ref for ref in car.evidence_refs}
    return [
        TestReport(
            format=report.format,
            file_digest=given_file_digest(refs[report.evidence_ref], "a report") or refs[report.evidence_ref].digest,
            image_digest=report.image_digest,
            counts=report.counts,
        )
        for report in build.reports
    ]


def _check_served_by(car: CAR, build: ImageBuild) -> None:
    """A build's verified commit and attestation come only from the server: its evaluations say the server gave their
    parts only the server holds exactly when the server opened the run, and that none were given otherwise. On a run
    the tool opened, no attestation was sent to the server, and the signed provenance check is unknown for want of the
    server's reply; on any run, it passes only for an attestation the record keeps and sent the server. The commit check
    never passes or fails without a build commit to compare, or on a run the tool opened. When it was evaluated, it is
    unknown for want of the server's reply on a run the tool opened, whether or not the build names a commit; on a run
    the server opened, for want of the build commit, or of the server's reply when the server did not answer."""
    opened_by = car.run.opened_by
    expected_source = "server" if opened_by == "server" else "none"
    if any(event.provenance.served_by != expected_source for event in car.listed_events):
        raise ValueError(
            f"every evaluation of a build whose run was opened by {opened_by} names served_by {expected_source}"
        )
    if expected_source == "none" and _sent_to_server(build):
        raise ValueError("a run the tool opened sent the server no attestation")
    provenance = [event for event in car.listed_events if event.assertion.id == SIGNED_FOR_RUN_ID]
    if expected_source == "none" and any(
        event.evaluation.status in ("pass", "fail", "not_applicable")
        or (event.evaluation.status == "unknown" and event.evaluation.status_reason != "not_supplied_by_the_server")
        for event in provenance
    ):
        raise ValueError(
            f"{SIGNED_FOR_RUN_ID} is unknown with reason not_supplied_by_the_server, never pass, "
            "fail or not_applicable, on a run the tool opened: only the server checks an attestation"
        )
    if not _sent_to_server(build) and any(event.evaluation.status == "pass" for event in provenance):
        raise ValueError(
            f"{SIGNED_FOR_RUN_ID} passes only for a build whose record keeps the attestation it sent the server"
        )
    reasons, why = {"not_supplied_by_the_server"}, "on a run the tool opened: only the server verifies the commit"
    if expected_source == "server":
        if build.build_commit is not None:
            return
        reasons, why = {"not_supplied_by_the_server", "not_reported_by_tool"}, "when the build names no commit"
    if any(
        event.evaluation.status in ("pass", "fail")
        or (event.evaluation.status == "unknown" and event.evaluation.status_reason not in reasons)
        for event in car.listed_events
        if event.assertion.id == BUILT_FROM_RUN_COMMIT_ID
    ):
        named = " or ".join(sorted(reasons))
        raise ValueError(f"{BUILT_FROM_RUN_COMMIT_ID} is unknown with reason {named}, never pass or fail, {why}")


def _repository_and_tag(name: str) -> tuple[str, str] | None:
    """The repository, in its one spelling, and the tag an image name the build tool was given names; None for a
    name with no tag, or one that is no repository."""
    reference = name.partition("@")[0]
    repository = repository_of(reference)
    if repository == reference:
        return None
    try:
        return in_one_spelling(repository), reference[len(repository) + 1 :]
    except ValueError:
        return None


def check_build_metadata(build: ImageBuild, metadata: bytes) -> None:
    """Raise ``ValueError`` unless the Buildx metadata file ``metadata`` the record names is the build's.

    It names the image's digest, the image's repository with the tag the record gives, and the record's build
    commit, or no commit when the record names none. The tool that writes the record runs it, and so does any reader
    given the file from the pipeline's store.
    """
    named = build_metadata_of(metadata)
    if named.image_digest != build.image.digest:
        raise ValueError("the build tool's metadata file names the image's digest")
    tag = build.image.tag_resolution.tag if build.image.tag_resolution else None
    names = {_repository_and_tag(name) for name in named.image_names}
    if tag is not None and (build.image.repository, tag) not in names:
        raise ValueError("the build tool's metadata file names the image's repository with its tag")
    if named.commit != (build.build_commit.commit if build.build_commit else None):
        raise ValueError("the build commit is the one the build tool's metadata file names, and only that")


def check_attestation_outcome(car: CAR, outcome: AttestationOutcome) -> None:
    """Raise ``ValueError`` unless ``outcome``, the server's answer about a build's attestation in the build's
    evaluation input, is about the attestation the build's record keeps.

    No attestation was sent exactly when the record keeps none, or keeps one it says it did not send; otherwise the
    server checked that file, by its digest. A reader that holds the record and the evaluation input runs it.
    """
    build = _body(car)
    if _sent_to_server(build) == isinstance(outcome, AttestationNotSent):
        raise ValueError(
            "the server was sent an attestation exactly when the build's record says it sent the one it keeps"
        )
    if build.attestation is not None and not isinstance(outcome, AttestationNotSent):
        (kept,) = [ref for ref in car.evidence_refs if ref.ref_id == build.attestation.evidence_ref]
        if outcome.attestation_digest != kept.digest:
            raise ValueError("the server checked the attestation the build's record keeps")


def _named_documents(car: CAR) -> Mapping[Stage, Mapping[DocumentName, tuple[str, ...]]]:
    """The raw index the build names, which its plan stage must keep: the one file a reader checks the record's platform
    images against (``read_image_index``); and, in a tracked run, the files of its vulnerability scans
    (``named_scan_documents``)."""
    build = _body(car)
    index = {IMAGE_INDEX: (build.index_evidence_ref,)} if build.index_evidence_ref else {}
    return MappingProxyType({Stage.PLAN: MappingProxyType({**index, **named_scan_documents(car, build)})})


def _check_record(car: CAR) -> None:
    """A build is of no environment, and its plan stage counts the one image it built."""
    build = _body(car)
    check_image_stage(car, (Stage.PLAN,))
    if car.subject.environment is not None:
        raise ValueError("a build belongs to no environment")
    _check_evidence(car, build)
    _check_served_by(car, build)
    scope = car.stages[Stage.PLAN].coverage.subjects_in_scope
    if scope.source_digest != digest_of(build.model_dump(mode="json", by_alias=True)):
        raise ValueError("the plan stage counts the one image the build describes, by its digest")
    check_vulnerability_scans(car, build, IMAGE_BUILD)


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


IMAGE_BUILD = Activity(
    name=IMAGE_BUILD_ACTIVITY,
    change_type=IMAGE_RELEASE_TYPE,
    run_type="build",
    stages=(Stage.PLAN,),
    project_may_leave_out=frozenset(),
    environment_policy_may_leave_out=frozenset(),
    stages_that_need_the_server=frozenset(),
    not_supported=lambda _car: frozenset(),
    required_documents=MappingProxyType({Stage.PLAN: ("record",)}),
    named_documents=_named_documents,
    documents_a_stage_may_send=MappingProxyType({Stage.PLAN: frozenset({IMAGE_INDEX, *SCAN_DOCUMENTS})}),
    carried_out_matches_checked=(BUILT_FROM_RUN_COMMIT_ID, Stage.PLAN),
    always_evaluated=MappingProxyType({Stage.PLAN: frozenset({BUILT_FROM_RUN_COMMIT_ID})}),
    # The build's commit check is held to its status by the build's own rules, not by an expected status.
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
    recorded_scanner_runs=lambda car: recorded_image_scanner_runs(_body(car)),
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
    inputs_the_pipeline_vouches_for=lambda stages: pipelines_word_in_words(IMAGE_BUILD_ACTIVITY, stages),
    upload_tokens_name_a_unit=False,
)
