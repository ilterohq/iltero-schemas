"""The wheel check of the numbered files of a runtime check's evaluations and resolutions: the sample files, the files
that are refused, and the cuts and sequences of numbered files."""

from __future__ import annotations

from typing import Any

from wheel_check_support import cases, read_vector, require

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.numbered_files import FileProblem, read_numbered_file
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATION_FILES, RuntimeEvaluationFile
from iltero_schemas.models.iac.runtime_resolution_files import RESOLUTION_FILES, RuntimeResolutionFile
from iltero_schemas.vectors import runtime_resolution_file_cases as resolution_cases
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.runtime_evaluation_file_cases import (
    FILES,
    INVALID_FILES,
    NUMBERED,
    invalid_file_case,
    listing_case,
    sequence_case,
    split_case,
)


def check_runtime_evaluation_files() -> None:
    """Each sample file is a file of its list and the one its digest names; each file of the refused cases is read or
    refused as its case says; each list is cut and checked as its case says."""
    digests = read_vector(FILES, "digests.json")
    samples: dict[str, Any] = {}
    for name, named in digests.items():
        document = read_vector(FILES, name)
        RuntimeEvaluationFile.model_validate(document)
        data = canonical_bytes(document)
        require(digest(data) == named, f"{FILES}/{name}")
        identity = {key: document[key] for key in ("checks_digest", "reading_digest", "run", "unit")}
        require(
            not isinstance(read_numbered_file(EVALUATION_FILES, identity, data, digest(data), 1), FileProblem),
            f"{FILES}/{name}",
        )
        samples[name] = document
    require(bool(samples) and (VECTORS / FILES).is_dir(), FILES)
    for path, case in cases(INVALID_FILES, key="cases"):
        inputs = {key: value for key, value in case.items() if key != "problem"}
        require(invalid_file_case(inputs, samples) == case, path)
    for path, case in cases(NUMBERED, key="cases"):
        inputs = {key: value for key, value in case.items() if key not in ("cut_files", "problems")}
        made = {"split": split_case, "sequence": sequence_case, "listing": listing_case}
        require(made[case["kind"]](inputs) == case, path)


def check_runtime_resolution_files() -> None:
    """Each sample file is a file of its list and the one its digest names; each file of the refused cases is read or
    refused as its case says."""
    digests = read_vector(resolution_cases.FILES, "digests.json")
    samples: dict[str, Any] = {}
    for name, named in digests.items():
        document = read_vector(resolution_cases.FILES, name)
        RuntimeResolutionFile.model_validate(document)
        data = canonical_bytes(document)
        require(digest(data) == named, f"{resolution_cases.FILES}/{name}")
        identity = {key: document[key] for key in ("identities_digest", "reading_digest", "run", "unit")}
        require(
            not isinstance(read_numbered_file(RESOLUTION_FILES, identity, data, digest(data), 1), FileProblem),
            f"{resolution_cases.FILES}/{name}",
        )
        samples[name] = document
    require(bool(samples) and (VECTORS / resolution_cases.FILES).is_dir(), resolution_cases.FILES)
    for path, case in cases(resolution_cases.INVALID_FILES, key="cases"):
        inputs = {key: value for key, value in case.items() if key != "problem"}
        require(resolution_cases.invalid_file_case(inputs, samples) == case, path)
