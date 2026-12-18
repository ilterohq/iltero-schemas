"""The scanner pin's digest: one digest of the pinned releases, of every change type's reviewed runs, and of the
publisher locations a served vulnerability database must name.

``scanner_pin_digest`` is the digest of one object, ``{"pin": <PIN.json>, "runs": {"iac": <RUNS.json>, "image":
<RUNS.json>}, "database_publishers": <DATABASE_PUBLISHERS.json>}``, each document read strictly
(``models.common.strict_json``), so it changes whenever a release, a run or a publisher location changes.
``SCANNER_PIN_DIGEST`` is the digest of the files this package ships. A run statement names the digest of the scanner
pin the server held the run to (``RunSettings.scanner_pin_digest``).
"""

from __future__ import annotations

from collections.abc import Mapping
from importlib import resources
from typing import Any

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.strict_json import strict_json

__all__ = ["SCANNER_PIN_DIGEST", "scanner_pin_digest"]


def scanner_pin_digest(pin: Any, runs: Mapping[str, Any], database_publishers: Any) -> str:
    """The digest of the pin document ``pin``, of each change type's runs document in ``runs``, keyed by the change
    type's folder (``iac``, ``image``), and of the database publishers document ``database_publishers``."""
    return digest_of({"pin": pin, "runs": dict(runs), "database_publishers": database_publishers})


def _shipped(package: str, name: str) -> Any:
    return strict_json(resources.files(package).joinpath(name).read_bytes(), name)


SCANNER_PIN_DIGEST: str = scanner_pin_digest(
    _shipped("iltero_schemas.scanners.common", "PIN.json"),
    {
        "iac": _shipped("iltero_schemas.scanners.iac", "RUNS.json"),
        "image": _shipped("iltero_schemas.scanners.image", "RUNS.json"),
    },
    _shipped("iltero_schemas.scanners.image", "DATABASE_PUBLISHERS.json"),
)
