"""The digest of the parts a pre-deploy stage was given.

These are the parts of a pre-deploy evaluation input that the stage's evaluation inputs hold as the server supplied
them, or as the unknown marker where the stage has none, and, for an infrastructure change, the apply job's timing
worked out from them. The timing is never the whole-part marker: it is an object whose values are markers where the
apply job's details or the approvals are. The digest is of one JSON object keyed by part name, each value taken as it
stands in the input's canonical JSON. It is the digest the stage's redaction report names for its input: the report
names the canonical digest of the tree redaction returns, every input holds that tree, and a pre-deploy stage's report
hides nothing.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import digest_of

__all__ = ["pre_deploy_given_parts_digest", "pre_deploy_given_parts_of"]


def pre_deploy_given_parts_of(document: Mapping[str, Any], parts: Iterable[str]) -> dict[str, Any]:
    """The given parts an input's canonical JSON ``document`` holds, as one object keyed by the names in ``parts``."""
    return {name: document[name] for name in sorted(parts)}


def pre_deploy_given_parts_digest(given_parts: Mapping[str, Any]) -> str:
    """The digest of the parts a pre-deploy stage was given, as ``pre_deploy_given_parts_of`` builds them."""
    return digest_of(dict(given_parts))
