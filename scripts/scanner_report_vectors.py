"""The generated files of ``scanner_reports``: the kept documents of the image reports and the Prowler report's."""

from __future__ import annotations

import json
from pathlib import Path

from prowler_report_vector_cases import CASES as PROWLER_CASES

from iltero_schemas.vectors.prowler_report_cases import prowler_vectors
from iltero_schemas.vectors.scanner_report_cases import file_digests, kept_vectors


def scanner_report_vectors(vectors: Path) -> dict[Path, bytes]:
    """Every kept document of ``scanner_reports/image``, kept from the file its case reads, and the folder's
    ``digests.json``; and the kept report, observations, reading and cases of ``scanner_reports/iac/prowler``."""
    image = vectors / "scanner_reports" / "image"
    kept = kept_vectors()
    digests = json.dumps(file_digests(kept), indent=2).encode("utf-8") + b"\n"
    prowler = vectors / "scanner_reports" / "iac" / "prowler"
    return (
        {image / path: data for path, data in kept.items()}
        | {image / "digests.json": digests}
        | {prowler / path: data for path, data in prowler_vectors(PROWLER_CASES).items()}
    )
