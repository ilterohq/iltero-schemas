"""The names of the documents a stage sends the server with its record (``Activity.named_documents``).

A leaf module: it imports nothing from the package, so any module may name a document without an import cycle.
"""

from __future__ import annotations

from typing import Literal

__all__ = ["DocumentName"]

# A document a stage sends the server: the record itself, the resource identities document that lists the deployed
# resources, the raw index of a container image built for several platforms, and, for a stage that reads scanner
# reports in a run the server opened, the redacted plan they were read against, each report as the stage kept it and the
# observations it read from each; for a stage that scans a container image in a run the server opened, each kept
# report of a scan, each platform image's manifest and each package counts document; for a runtime check, the one
# document of the resources it read that resolve to no unit, and each numbered file of its evaluations and of its
# resolved resources. Every other file a record names stays in the pipeline's own store; the record keeps its digest.
DocumentName = Literal[
    "record",
    "resource_identities",
    "image_index",
    "redacted_plan",
    "scanner_report",
    "scanner_observations",
    "image_scanner_report",
    "platform_manifest",
    "package_counts",
    "unresolved_resources",
    "runtime_evaluations",
    "runtime_resolutions",
]
