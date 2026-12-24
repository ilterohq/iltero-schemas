"""The JSON Schema of each document kind a model reads, as the files shipped in ``json_schemas/``.

A JSON Schema is a standard description of the shape of a JSON document. Each file is generated from the model that
reads the document, so a model change that is not followed by a refreshed file is caught by ``scripts/refresh_vectors.py
--check``.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from iltero_schemas.models.common.assertion import TechnicalAssertion
from iltero_schemas.models.common.bundle import BundleDescriptor
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.context import AssuranceContext
from iltero_schemas.models.common.display_words import DisplayWords
from iltero_schemas.models.common.policy_source import PolicySource
from iltero_schemas.models.common.served_exceptions import ServedExceptions
from iltero_schemas.models.common.verification import VerificationReport
from iltero_schemas.models.iac.local_exceptions import LocalExceptions
from iltero_schemas.models.iac.resource_identities import ResourceIdentities
from iltero_schemas.models.iac.runtime_evaluation_files import RuntimeEvaluationFile
from iltero_schemas.models.iac.runtime_resolution_files import RuntimeResolutionFile
from iltero_schemas.models.iac.scanner_check_mapping import ScannerCheckMapping
from iltero_schemas.models.iac.scanner_check_mapping_descriptor import ScannerCheckMappingDescriptor
from iltero_schemas.models.iac.scanner_observations import ScannerObservations
from iltero_schemas.models.iac.unresolved_resources import UnresolvedResources
from iltero_schemas.models.image.package_counts import PackageCounts
from iltero_schemas.models.image.scanner_reports.grype import GrypeReport
from iltero_schemas.models.image.scanner_reports.trivy import TrivyReport
from iltero_schemas.models.image.scanner_reports.trivy_database import TrivyDatabaseMetadata

__all__ = ["JSON_SCHEMA_DIALECT", "SCHEMA_FILE_MODELS", "SCHEMA_FOLDER", "schema_files"]

# The folder the schema files are kept in, inside the package.
SCHEMA_FOLDER = Path(__file__).parent / "json_schemas"

# The JSON Schema version (dialect) every file is written in.
JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"

# Each file's name, without ``.schema.json``, and the model that reads the documents it describes. A document kind
# that two scanners write has one file for each scanner.
SCHEMA_FILE_MODELS: dict[str, type[BaseModel]] = {
    "AssertionBundleDescriptor": BundleDescriptor,
    "AssuranceContext": AssuranceContext,
    "ChangeAssuranceRecord": CAR,
    "DisplayWords": DisplayWords,
    "ImageScannerReport.grype": GrypeReport,
    "ImageScannerReport.trivy": TrivyReport,
    "LocalExceptions": LocalExceptions,
    "PackageCounts": PackageCounts,
    "PolicySource": PolicySource,
    "ResourceIdentities": ResourceIdentities,
    "RuntimeEvaluations": RuntimeEvaluationFile,
    "RuntimeResolutions": RuntimeResolutionFile,
    "ScannerCheckMapping": ScannerCheckMapping,
    "ScannerCheckMappingDescriptor": ScannerCheckMappingDescriptor,
    "ScannerObservations": ScannerObservations,
    "ServedExceptions": ServedExceptions,
    "TechnicalAssertion": TechnicalAssertion,
    "TrivyDatabaseMetadata": TrivyDatabaseMetadata,
    "UnresolvedResources": UnresolvedResources,
    "VerificationReport": VerificationReport,
}

# A line break inside a paragraph is only the source's wrapping; a blank line between paragraphs is kept, and so is
# the break before a line that starts a bulleted list item.
_WRAPPED_LINE_BREAK = re.compile(r"(?<!\n)\n(?!\n|[*-] ) *")
# reStructuredText marks code with double backticks; Markdown uses single ones.
_DOUBLE_BACKTICKS = re.compile(r"``([^`]+)``")
# What every file says about itself, after the sentence that names its kind.
_WHAT_A_SCHEMA_CANNOT_HOLD = (
    "A document that passes this schema can still be refused: the contract's models and conformance vectors also check "
    "rules a JSON Schema cannot hold, such as rules across fields and strict JSON reading."
)


def _unwrapped(schema: Any) -> Any:
    """``schema`` with every description's wrapped lines joined and its code marks in Markdown."""
    if isinstance(schema, dict):
        return {
            key: _DOUBLE_BACKTICKS.sub(r"`\1`", _WRAPPED_LINE_BREAK.sub(" ", value))
            if key == "description" and isinstance(value, str)
            else _unwrapped(value)
            for key, value in schema.items()
        }
    if isinstance(schema, list):
        return [_unwrapped(item) for item in schema]
    return schema


def _schema_file_bytes(model: type[BaseModel]) -> bytes:
    """The JSON Schema of the documents ``model`` reads: sorted keys, two-space indent, one trailing newline."""
    schema = _unwrapped(model.model_json_schema(mode="validation"))
    schema["$schema"] = JSON_SCHEMA_DIALECT
    paragraphs = [f"The shape of the {schema['properties']['kind']['const']} document.", _WHAT_A_SCHEMA_CANNOT_HOLD]
    if "description" in schema:
        paragraphs.insert(1, schema["description"])
    schema["description"] = "\n\n".join(paragraphs)
    return (json.dumps(schema, indent=2, sort_keys=True) + "\n").encode("utf-8")


def schema_files() -> dict[str, bytes]:
    """Each schema file's name (``<kind>.schema.json``) and its bytes."""
    return {f"{name}.schema.json": _schema_file_bytes(model) for name, model in sorted(SCHEMA_FILE_MODELS.items())}
