"""The files a record's stages kept, as a reader gives them to the checks that read them."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

__all__ = ["KeptFiles", "NO_EVALUATION_FILES", "NO_RESOLUTION_FILES"]

# The files of evaluations and of resolutions a reader gives when the record is not a runtime check's, which keeps none.
NO_EVALUATION_FILES: Mapping[str, bytes] = MappingProxyType({})
NO_RESOLUTION_FILES: Mapping[str, bytes] = MappingProxyType({})


@dataclass(frozen=True)
class KeptFiles:
    """The files a record's stages kept that a reader checks the record against, each as read from its JSON or YAML.

    ``scanner_check_mappings`` and ``observations`` are keyed by the path the stage names them at; ``reports`` and
    ``plans`` by the digest of the file as the stage kept it, redacted (``ScannerReport.report_digest``,
    ``ScannerObservations.kept_plan_digest``), each an entry of the record's evidence register, a kept report of a scan
    of a container image (``ImageScan.report_evidence_ref``) as its bytes, or as the ``KeptReportAlreadyRead`` that
    ``check_sent_document`` gave for those same bytes of the same record; a reader of files received from outside gives
    bytes; ``plan_readings`` by the digest a change made with an IaC tool names its plan stage's reading of the plan by
    (``change.plan.context_digest``), as its bytes; ``platform_manifests``, ``package_counts`` and
    ``vulnerability_database_metadata`` by the digest of the register entry an image build's scan names
    (``models.image.vulnerability_scans``), or an image deploy's accepted build cites (``models.image.cited_scans``),
    and ``image_indexes`` by the digest of the raw index an image build names (``ImageBuild.index_evidence_ref``), each
    as its bytes; ``assertions`` by the digest of the assertion's document (``AssertionRef.digest``), or for a rule
    written by hand in Rego, of its policy entry; ``local_exceptions`` by the digest of the project's exceptions file a
    stage applied (``LocalExceptionsUsed.digest``), ``served_exceptions`` by the digest of the exceptions the server
    served a stage (``ServedExceptionsUsed.digest``), ``inputs`` by the digest each evaluation names its evaluation
    input by (``Provenance.input_digest``), ``identities`` by the digest of the resource identities document the
    post-verify stage kept (``models.iac.post_verify_identities``), ``build_metadata`` by the digest of the build tool's
    metadata file an image build kept (``ImageBuild.build_commit`` and the tag's ``read_from_evidence_ref``),
    ``attestations`` by the digest of the attestation an image build kept (``ImageBuild.attestation``), and
    ``served_bundles`` by the digest of the tarball of each served bundle a stage kept (``models.common.kept_bundles``),
    each the bytes of the stage's copy, unparsed, so the contract checks the digest and reads the file one way for every
    reader; ``evaluation_files`` and ``resolution_files`` by the digest the record's body lists each file of a runtime
    check's evaluations and resolutions by, each as its bytes.

    ``evaluation_files`` and ``resolution_files`` may be mappings that open a file only when it is asked for. The
    contract asks for each of them once in each call of ``kept_file_problems``, ``kept_file_findings`` or
    ``verification_report`` (``runtime_file_checks.runtime_file_problems``), never twice, and not at all when what the
    record lists is refused first. It asks in the order the record lists them, keeps none of the bytes it is given, lets
    go of a file before it asks for the next, and lets every error other than ``KeyError`` pass through. What a reader
    gives for a file:

    * a file the record lists that is truly not there (a regular file that does not exist): leave it out, so the
      mapping raises ``KeyError``; the report then says the file is not given, never that its digest differs;
    * a file that cannot be opened (a permission or a read error): raise the error, so nothing is reported for a file
      that may be there;
    * a link, a folder, or a file of another size than the register gives: give the bytes that are there, at most the
      size the register gives plus one byte, so the digest check refuses it;
    * never more than the register's size plus one byte of any file.
    """

    scanner_check_mappings: Mapping[str, object]
    observations: Mapping[str, object]
    reports: Mapping[str, object]
    plans: Mapping[str, object]
    plan_readings: Mapping[str, bytes]
    assertions: Mapping[str, object]
    local_exceptions: Mapping[str, bytes]
    served_exceptions: Mapping[str, bytes]
    inputs: Mapping[str, bytes]
    identities: Mapping[str, bytes]
    build_metadata: Mapping[str, bytes]
    attestations: Mapping[str, bytes]
    served_bundles: Mapping[str, bytes]
    platform_manifests: Mapping[str, bytes]
    package_counts: Mapping[str, bytes]
    vulnerability_database_metadata: Mapping[str, bytes]
    image_indexes: Mapping[str, bytes]
    evaluation_files: Mapping[str, bytes]
    resolution_files: Mapping[str, bytes]
