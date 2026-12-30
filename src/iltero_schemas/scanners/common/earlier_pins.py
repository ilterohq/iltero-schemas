"""The digests of the scanner pins earlier releases of the contract shipped.

``EARLIER_PINS.json`` is a list of scanner pin digests (``pin_digest.scanner_pin_digest``). A record whose stage names
a scanner pin that is neither the one this release of the contract ships (``SCANNER_PIN_DIGEST``) nor one of these is
unknown: neither this release nor an earlier one shipped it. The list is empty until the first release. From the
first release it is append-only: a release adds the digest of the pin it replaces and never removes one.

A record under an earlier pin has its scanner release and run left uncompared, but its kept reports are still read by
the same rules. A Grype report states its own settings, and one made with other settings than the reviewed ones
(``scanners.image.grype_settings``) cannot be relied on, whatever pin its record names. So a release whose pin changes
a reviewed Grype setting keeps accepting the values the earlier pins ran with, and one that changes Trivy's ignore file
or a database publisher's locations keeps accepting the earlier ones.
"""

from __future__ import annotations

import re
from importlib import resources
from typing import Any

from iltero_schemas.models.common.fields import DIGEST_PATTERN
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.scanners.common.pin_digest import SCANNER_PIN_DIGEST

__all__ = ["EARLIER_SCANNER_PIN_DIGESTS", "parse_earlier_scanner_pin_digests"]

_FILE = "EARLIER_PINS.json"


def parse_earlier_scanner_pin_digests(raw: Any, shipped_digest: str) -> frozenset[str]:
    """The digests in ``raw``, the parsed list file. Raises ``ValueError`` when ``raw`` is not a list, holds a digest
    that is not ``sha256:`` and 64 lowercase hexadecimal characters, holds one twice, or holds ``shipped_digest``,
    which is the pin this package ships, not an earlier one."""
    if not isinstance(raw, list):
        raise ValueError(f"{_FILE} is a list of scanner pin digests")
    for each in raw:
        if not isinstance(each, str) or not re.fullmatch(DIGEST_PATTERN, each):
            raise ValueError(f"{_FILE} holds only digests of the form sha256: and 64 lowercase hexadecimal characters")
    if len(set(raw)) != len(raw):
        raise ValueError(f"{_FILE} names each scanner pin digest once")
    if shipped_digest in raw:
        raise ValueError(f"{_FILE} does not name the scanner pin this package ships")
    return frozenset(raw)


EARLIER_SCANNER_PIN_DIGESTS: frozenset[str] = parse_earlier_scanner_pin_digests(
    strict_json(resources.files("iltero_schemas.scanners.common").joinpath(_FILE).read_bytes(), _FILE),
    SCANNER_PIN_DIGEST,
)
