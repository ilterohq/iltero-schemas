"""What a kept-bundle case reads: its record with the case's values set, the tarballs it names and its trust set."""

from __future__ import annotations

import base64
import copy
import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical import digest
from iltero_schemas.trust import SigningKey
from iltero_schemas.vectors.kept_files import kept_files_of, kept_served_bundles
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.vector_trust_sets import KEPT_BUNDLE_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS

# The trust sets the cases name, as the vectors define them.
TRUST_SETS = vector_trust_sets(KEPT_BUNDLE_TRUST_SETS)


def case_inputs(case: dict[str, Any]) -> tuple[dict[str, Any], dict[str, bytes], Mapping[str, SigningKey]]:
    """What the check reads for ``case``: its record with ``set`` applied, the tarballs ``tarballs`` names (the record's
    kept ones, none, or the kept ones and the bytes it holds, under their own digest or under the ``digest`` it names)
    and the trust set it names (``trust_set``)."""
    record = json.loads((VECTORS / "records" / case["vector"]).read_text(encoding="utf-8"))
    bundles = dict(kept_served_bundles(record, kept_files_of(case["vector"])))
    for pointer, value in case["set"].items():
        set_pointer(record, pointer, copy.deepcopy(value))
    given = case["tarballs"]
    if given == "none":
        bundles = {}
    elif given != "kept":
        data = base64.b64decode(given["base64"])
        bundles[given.get("digest", digest(data))] = data
    return record, bundles, TRUST_SETS[case["trust_set"]]
