"""Reading the files of an image's vulnerability scans, as the image activities do: the plan stage of an image build or
of an external image scan, which keeps them, and an image deploy's pre-deploy stage, which cites the accepted build's.

``check_raw_index``, ``check_kept_document`` and ``check_kept_manifest`` are the register rules the raw index, a kept
report, a package counts document and a platform image's manifest hold. ``ScanReader`` reads each file as the stage sent
it, within its limits and against the record's redaction policy, noting each problem it meets. ``input_problems``
lists each kept evaluation input of a stage whose part ``vulnerability_findings`` is not the one the files give.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from iltero_schemas.canonical.common.encoding import CANONICALIZATION, canonical_bytes
from iltero_schemas.change_types.common.evidence import JSON_MEDIA_TYPE, given_file_digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.fields import OPENED_BY_THE_SERVER, nanoseconds_between
from iltero_schemas.models.common.kept_input_reader import read_kept_input
from iltero_schemas.models.image.naming import INDEX_MEDIA_TYPES
from iltero_schemas.models.image.package_counts import PackageCounts, PackageCountsError, read_package_counts
from iltero_schemas.models.image.platform_manifest import (
    MANIFEST_MEDIA_TYPES,
    PlatformManifest,
    PlatformManifestError,
    read_platform_manifest,
)
from iltero_schemas.models.image.scan_outcome import ToolScan
from iltero_schemas.models.image.scanner_reports.common import ReportError
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.models.image.scanner_reports.readers import KeptReportAlreadyRead, read_kept_image_report
from iltero_schemas.models.image.scanner_reports.trivy import TrivyReport
from iltero_schemas.models.image.scanner_reports.trivy_database import read_trivy_database_metadata
from iltero_schemas.models.image.scanner_tools import TRIVY, ImageScannerTool
from iltero_schemas.models.image.vulnerability_findings_input import FindingsMarker, PlatformImageFindings, part_dump
from iltero_schemas.models.image.vulnerability_scans import (
    JAVA_DATABASE,
    VULNERABILITY_DATABASE,
    BuildTimeNotStated,
    VulnerabilityDatabase,
)
from iltero_schemas.redaction.common.policy import RedactionPolicy, policy_from_document

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.common.record_files import EvidenceRef

__all__ = [
    "NOT_GIVEN",
    "OTHER_DATABASE",
    "OTHER_SCANNER",
    "Problems",
    "ScanReader",
    "check_kept_document",
    "check_kept_manifest",
    "check_raw_index",
    "input_problems",
    "same_time",
    "tool_scan_of",
]

NOT_GIVEN = "names a file that is not given, or one whose bytes are not its register entry's"
OTHER_DATABASE = "names a database whose schema version or build time is not the one the scan's kept files name"
OTHER_SCANNER = "is a kept report of another scanner than the scan's"
Problems = list[tuple[str, str]]


def check_kept_document(ref: EvidenceRef, what: str) -> None:
    """Raise ``ValueError`` unless ``ref``, the register entry of ``what``, is a document the stage kept as canonical
    JSON."""
    if ref.media_type != JSON_MEDIA_TYPE or ref.canonicalization != CANONICALIZATION:
        raise ValueError(f"{what} is kept as canonical JSON ({CANONICALIZATION}), a file of type {JSON_MEDIA_TYPE}")


def check_raw_index(ref: EvidenceRef, image_digest: str) -> None:
    """Raise ``ValueError`` unless ``ref``, the register entry of the raw index of the image whose digest is
    ``image_digest``, is an index file kept as the pipeline gave it, whose digest is the image's."""
    if ref.media_type not in INDEX_MEDIA_TYPES:
        raise ValueError(f"the raw index is a file of type {' or '.join(sorted(INDEX_MEDIA_TYPES))}")
    if ref.digest != image_digest:
        raise ValueError("the raw index's digest is the image's digest")
    if ref.redaction_policy is not None:
        raise ValueError("the raw index is kept as the pipeline gave it, so its digest is the image's own")


def check_kept_manifest(ref: EvidenceRef, platform_digest: str) -> None:
    """Raise ``ValueError`` unless ``ref``, the register entry of a platform image's manifest, keeps the manifest of the
    platform image of ``platform_digest`` as the registry gave it."""
    if ref.media_type not in MANIFEST_MEDIA_TYPES:
        raise ValueError(f"a platform image's manifest is a file of type {' or '.join(sorted(MANIFEST_MEDIA_TYPES))}")
    if ref.redaction_policy is not None or given_file_digest(ref, "a platform image's manifest") != ref.digest:
        raise ValueError("a platform image's manifest is kept as the registry gave it, with nothing redacted")
    if ref.digest != platform_digest:
        raise ValueError("a scan names the manifest of the platform image it scanned, whose digest is the image's own")


def _is_read_as(held: object, ref: EvidenceRef, policy: RedactionPolicy) -> bool:
    """Whether ``held`` is a report already read as the register entry ``ref`` under ``policy``."""
    return (
        isinstance(held, KeptReportAlreadyRead)
        and held.digest == ref.digest
        and held.size_bytes == ref.size_bytes
        and held.policy == policy
    )


def same_time(first: str, second: str) -> bool:
    """Whether two timestamps are the same instant, to the nanosecond."""
    return nanoseconds_between(first, second) == 0


def _database_problem(database: VulnerabilityDatabase, schema_version: str, built: str) -> bool:
    stated = None if isinstance(database.built, BuildTimeNotStated) else database.built
    return database.schema_version != schema_version or stated is None or not same_time(stated, built)


def tool_scan_of(
    tool: ImageScannerTool,
    report: TrivyReport | GrypeReport,
    manifest: PlatformManifest | None,
    counts: PackageCounts | None,
    databases: Sequence[VulnerabilityDatabase],
    *,
    package_counts_refused: bool,
) -> ToolScan:
    """The scan by ``tool`` as ``scan_outcome`` reads it: a Trivy scan with the build times ``databases`` state, a Grype
    scan with none, since its report names its own database's; ``package_counts_refused`` when the reader refused the
    package list given beside a Grype report."""
    built = {database.database: database.built for database in databases if tool == TRIVY}
    stated = [built.get(role) for role in (VULNERABILITY_DATABASE, JAVA_DATABASE)]
    vulnerability, java = (value if isinstance(value, str) else None for value in stated)
    return ToolScan(tool, report, manifest, counts, vulnerability, java, False, package_counts_refused)


class ScanReader:
    """Reads the files of one record's scans, noting each problem it meets."""

    def __init__(self, car: CAR, files: KeptFiles, problems: Problems) -> None:
        self.refs = {ref.ref_id: ref for ref in car.evidence_refs}
        self.policy: RedactionPolicy = policy_from_document(car.redaction_policy)
        self.files = files
        self.tracked = car.run.opened_by == OPENED_BY_THE_SERVER
        self.problems = problems
        self._read: dict[tuple[str, str], object] = {}

    def _held(self, field: str, ref: EvidenceRef) -> object:
        """What the kept files ``field`` hold under the digest of ``ref``; each is looked up once, however many scans
        name it."""
        key = (field, ref.digest)
        if key not in self._read:
            self._read[key] = getattr(self.files, field).get(ref.digest)
        return self._read[key]

    def _given(self, field: str, ref: EvidenceRef) -> bytes | None:
        """The bytes the kept files ``field`` hold of ``ref``: None when they hold none of its size."""
        held = self._held(field, ref)
        return held if isinstance(held, bytes) and len(held) == ref.size_bytes else None

    def report(self, ref: EvidenceRef, where: str) -> TrivyReport | GrypeReport | None:
        """The kept report of ``ref``, read; None, noting why, when it is not given or does not read. The kept files
        may hold it as the ``KeptReportAlreadyRead`` that ``check_sent_document`` gave, which counts only when its
        digest, size and policy are the entry's and the record's; any other is not given."""
        held = self._held("reports", ref)
        if isinstance(held, KeptReportAlreadyRead):
            if _is_read_as(held, ref, self.policy):
                return held.report
            self.problems.append((where, NOT_GIVEN))
            return None
        data = self._given("reports", ref)
        if data is None:
            self.problems.append((where, NOT_GIVEN))
            return None
        try:
            return read_kept_image_report(data, size_bytes=ref.size_bytes, named_digest=ref.digest, policy=self.policy)
        except ReportError as error:
            self.problems.append((where, str(error)))
            return None

    def manifest(self, ref: EvidenceRef, where: str) -> PlatformManifest | None:
        """The platform image's manifest of ``ref``, read; None, noting why, when it is not given or does not read."""
        data = self._given("platform_manifests", ref)
        if data is None:
            self.problems.append((where, NOT_GIVEN))
            return None
        try:
            return read_platform_manifest(data, size_bytes=ref.size_bytes, named_digest=ref.digest, policy=self.policy)
        except PlatformManifestError as error:
            self.problems.append((where, str(error)))
            return None

    def counts(self, ref: EvidenceRef, where: str) -> PackageCounts | None:
        """The package counts document of ``ref``, read; None, noting why, when it is not given or does not read."""
        data = self._given("package_counts", ref)
        if data is None:
            self.problems.append((where, NOT_GIVEN))
            return None
        try:
            return read_package_counts(data, size_bytes=ref.size_bytes, named_digest=ref.digest, policy=self.policy)
        except PackageCountsError as error:
            self.problems.append((where, str(error)))
            return None

    def databases(
        self, databases: Sequence[VulnerabilityDatabase], report: TrivyReport | GrypeReport, where: str
    ) -> bool:
        """Whether ``databases``, those a scan names, are those its kept files name: a Grype database is its report's, a
        Trivy database its kept metadata file's when it names one; False when such a metadata file does not read."""
        held = True
        for number, database in enumerate(databases):
            at = f"{where}.databases.{number}"
            if isinstance(report, GrypeReport):
                stated = (report.database.schema_version, report.database.built)
            elif database.metadata_evidence_ref is not None:
                ref = self.refs[database.metadata_evidence_ref]
                data = self._given("vulnerability_database_metadata", ref)
                if data is None:
                    self.problems.append((f"{at}.metadata_evidence_ref", NOT_GIVEN))
                    held = False
                    continue
                try:
                    metadata = read_trivy_database_metadata(data, size_bytes=ref.size_bytes, named_digest=ref.digest)
                except ReportError as error:
                    self.problems.append((f"{at}.metadata_evidence_ref", str(error)))
                    held = False
                    continue
                stated = (str(metadata.schema_version), metadata.built)
            else:
                continue
            if _database_problem(database, *stated):
                self.problems.append((at, OTHER_DATABASE))
        return held


def input_problems(
    car: CAR, files: KeptFiles, expected: list[PlatformImageFindings] | FindingsMarker, stage: Stage, what: str
) -> Problems:
    """Each kept evaluation input of ``stage`` whose part ``vulnerability_findings`` is not ``expected``, as (where,
    ``what``) pairs. Each input is read as ``kept_input_problems`` reads it; an input it refuses, such as one without
    the part, is that check's to list."""
    written = canonical_bytes(part_dump(expected))
    problems: Problems = []
    for index, event in enumerate(car.listed_events):
        named = event.provenance.input_digest
        if named is None or event.evaluation.stage is not stage or event.provenance.scanner_checks is not None:
            continue
        context = read_kept_input(files.inputs.get(named), named)
        if isinstance(context, str):
            continue
        # An input of a stage that reads the part always carries it: one without it is not an input.
        part = context.vulnerability_findings
        if part is None or canonical_bytes(part_dump(part)) != written:
            problems.append((f"events.{index}.provenance.input_digest", what))
    return problems
