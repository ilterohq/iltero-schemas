"""The list of a build's secret ids that BuildKit writes in its provenance, and the shape every reader requires of it.

BuildKit lists each secret a build was given, such as ``GIT_AUTH_TOKEN``, by its id alone, with whether the secret was
optional; it never writes a secret's value there. The list sits in a Buildx metadata file at
``["buildx.build.provenance"].invocation.parameters.secrets``, and in the statement of a build's attestation at
``predicate.invocation.parameters.secrets`` when the statement is SLSA (Supply-chain Levels for Software Artifacts)
provenance 0.2 written by BuildKit. A tool that keeps either file lets this list through its redaction policy, so
every reader refuses a file whose list holds anything but ids: at most 64 entries, each an object holding only an
``id`` of 1 to 128 letters, digits, ``_``, ``.`` or ``-`` that starts with a letter or digit, and an optional boolean
``optional``.
"""

from __future__ import annotations

import re
from typing import Any

from iltero_schemas.models.common.nested_value import value_at

__all__ = [
    "BUILDKIT_BUILD_TYPE",
    "MAX_BUILD_SECRET_IDS",
    "METADATA_SECRET_IDS_KEYS",
    "SLSA_PROVENANCE_V0_2",
    "STATEMENT_SECRET_IDS_KEYS",
    "check_build_secret_ids",
    "is_buildkit_provenance_v0_2",
]

# The keys that lead to the list in a Buildx metadata file; the first is one key whose name holds dots.
METADATA_SECRET_IDS_KEYS = ("buildx.build.provenance", "invocation", "parameters", "secrets")
# The keys that lead to the list in the statement of a build's attestation.
STATEMENT_SECRET_IDS_KEYS = ("predicate", "invocation", "parameters", "secrets")
# A statement holds the list only when it says it is this provenance, written by this builder.
SLSA_PROVENANCE_V0_2 = "https://slsa.dev/provenance/v0.2"
BUILDKIT_BUILD_TYPE = "https://mobyproject.org/buildkit@v1"
# More secrets than a build is given.
MAX_BUILD_SECRET_IDS = 64
_SECRET_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
_ENTRY_KEYS = frozenset({"id", "optional"})


def is_buildkit_provenance_v0_2(statement: Any) -> bool:
    """Whether the decoded statement ``statement`` says it is SLSA provenance 0.2 written by BuildKit."""
    return bool(
        value_at(statement, ("predicateType",)) == SLSA_PROVENANCE_V0_2
        and value_at(statement, ("predicate", "buildType")) == BUILDKIT_BUILD_TYPE
    )


def _is_secret_id_entry(entry: Any) -> bool:
    """Whether ``entry`` holds a secret's id and, at most, whether the secret was optional."""
    return (
        isinstance(entry, dict)
        and "id" in entry
        and set(entry) <= _ENTRY_KEYS
        and isinstance(entry["id"], str)
        and _SECRET_ID.fullmatch(entry["id"]) is not None
        and isinstance(entry.get("optional", False), bool)
    )


def check_build_secret_ids(listed: Any, where: str) -> None:
    """Raise ``ValueError`` unless ``listed``, the value found at ``where``, is absent (None) or a list of at most
    ``MAX_BUILD_SECRET_IDS`` secret ids."""
    if listed is None:
        return
    if not isinstance(listed, list) or len(listed) > MAX_BUILD_SECRET_IDS:
        raise ValueError(f"{where} is a list of at most {MAX_BUILD_SECRET_IDS} secret ids")
    if not all(_is_secret_id_entry(entry) for entry in listed):
        raise ValueError(
            f"each entry of {where} holds only a secret's id, 1 to 128 letters, digits, '_', '.' or '-' starting "
            "with a letter or digit, and an optional boolean 'optional'"
        )
