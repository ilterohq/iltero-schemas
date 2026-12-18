"""The trust sets the conformance vectors' cases name, as their trust sets files define them.

A trust sets file maps each set's name to its definition: ``trust_files``, the paths under the vectors folder of the
development trust files whose keys the set holds, and ``set_on_keys``, the fields set on a key, by its key id, before
its file is read. Each file is read as a development trust file, so every key is a ``dev-`` key.
``KEPT_BUNDLE_TRUST_SETS``, ``RUN_STATEMENT_TRUST_SETS``, ``AUDIT_PACKAGE_TRUST_SETS`` and ``RUN_LIST_TRUST_SETS`` are
the four files;
``vector_trust_sets`` reads one.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from importlib.resources.abc import Traversable
from typing import Any

from iltero_schemas.trust import SigningKey, parse_signing_keys
from iltero_schemas.vectors.kept_files import is_inside_its_folder
from iltero_schemas.vectors.paths import VECTORS

__all__ = [
    "AUDIT_PACKAGE_TRUST_SETS",
    "DEFINITION_FIELDS",
    "KEPT_BUNDLE_TRUST_SETS",
    "RUN_LIST_TRUST_SETS",
    "RUN_STATEMENT_TRUST_SETS",
    "vector_trust_sets",
]

# The trust sets the kept-bundle cases name, those the run statement cases name, those the audit package statements are
# checked under, and those the run lists are.
KEPT_BUNDLE_TRUST_SETS = VECTORS / "kept_bundles" / "trust_sets.json"
RUN_STATEMENT_TRUST_SETS = VECTORS / "run_statements_valid" / "trust_sets.json"
AUDIT_PACKAGE_TRUST_SETS = VECTORS / "audit_packages" / "trust_sets.json"
RUN_LIST_TRUST_SETS = VECTORS / "run_lists" / "trust_sets.json"
# The fields of a trust set's definition.
DEFINITION_FIELDS = frozenset({"trust_files", "set_on_keys"})


def _trust_set(name: str, defined: Any, trust_files: Mapping[str, bytes]) -> Mapping[str, SigningKey]:
    if not isinstance(defined, dict) or set(defined) != DEFINITION_FIELDS:
        raise ValueError(f"the trust set {name} holds exactly the fields trust_files and set_on_keys")
    paths, fields = defined["trust_files"], defined["set_on_keys"]
    if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
        raise ValueError(f"the trust set {name} lists its trust files as a list of paths")
    if not all(is_inside_its_folder(path) for path in paths):
        raise ValueError(f"the trust set {name} names a trust file by a path that leaves the vectors folder")
    if not isinstance(fields, dict) or not all(isinstance(each, dict) for each in fields.values()):
        raise ValueError(f"the trust set {name} gives the fields set on each key as an object, by key id")
    changed: dict[str, Any] = dict(fields)
    keys: dict[str, SigningKey] = {}
    for path in paths:
        raw = trust_files[path] if path in trust_files else (VECTORS / path).read_bytes()
        document = json.loads(raw)
        for key in document["keys"]:
            key.update(changed.pop(key["key_id"], {}))
        read = parse_signing_keys(json.dumps(document).encode("utf-8"), development=True)
        if set(read) & set(keys):
            raise ValueError(f"the trust set {name} names a key in two of its trust files")
        keys.update(read)
    if changed:
        raise ValueError(f"the trust set {name} sets fields on a key none of its trust files holds")
    return keys


def vector_trust_sets(
    definitions: Traversable, trust_files: Mapping[str, bytes] | None = None
) -> dict[str, Mapping[str, SigningKey]]:
    """Each trust set the trust sets file ``definitions`` defines, by name. ``trust_files`` gives, by path, the bytes to
    read in place of a trust file of the vectors, for a signer that has not written its trust file yet. Raises
    ``ValueError`` for a definition with other fields, trust files that are not a list of paths inside the vectors
    folder, fields that are not an object of objects by key id, a key in two of a set's files, or fields set on a key
    its files do not hold."""
    given = trust_files or {}
    defined = json.loads(definitions.read_text(encoding="utf-8"))
    return {name: _trust_set(name, each, given) for name, each in defined.items()}
