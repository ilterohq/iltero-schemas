"""Where an evaluation input names a Git branch or tag.

Redaction does not read text such as ``token=refresh`` in these names as a credential
(``policy.GIT_NAMES_NOT_TESTED_FOR_AN_ASSIGNMENT``). A tool that redacts an input, and a check of a redacted input, both
take the places from here, so they judge the same names the same way.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from iltero_schemas.redaction.common.paths import TreePath
from iltero_schemas.redaction.common.value_change import present_at

__all__ = ["evaluation_input_git_names"]

_ALLOWED_DEFINITIONS: Final = ("organization_scope", "environment", "allowed_pipeline_definitions")
# Where an input holds a source the server verified: its own, or that of the accepted scan of an external image.
_VERIFIED_SOURCES: Final[tuple[TreePath, ...]] = (
    ("verified_source",),
    ("change", "accepted_external_image", "scan", "verified_source"),
)
_VERIFIED_PIPELINE_DEFINITIONS: Final = (
    "pipeline_definition",
    "job_definition",
    "job_definition_admitted_by_protected_tag",
)


def evaluation_input_git_names(document: Mapping[str, Any]) -> list[TreePath]:
    """Where the evaluation input ``document`` names a Git branch or tag: the ``git_names`` that ``redact`` is given for
    an input. They are, in this order: the name of the branch or tag in ``source``; the Git reference of each pipeline
    definition the environment allows; the one of each pipeline definition a verified source names; and the one a
    build's verified attestation names. Only a place that holds text is listed.

    The workflow addresses a verified attestation names (``signer_identity``, ``build_config``) also end in a Git
    reference. They are addresses, not names, and are not listed, so they are judged as any text is."""
    places: list[TreePath] = [("source", "ref", "name")]
    allowed = present_at(document, _ALLOWED_DEFINITIONS)[1]
    # A list the server did not supply is the unknown marker, an object.
    if isinstance(allowed, list):
        places += [(*_ALLOWED_DEFINITIONS, index, "ref") for index in range(len(allowed))]
    places += [
        (*source, definition, "ref") for source in _VERIFIED_SOURCES for definition in _VERIFIED_PIPELINE_DEFINITIONS
    ]
    places.append(("attestation_outcome", "source_ref"))
    return [place for place in places if isinstance(present_at(document, place)[1], str)]
