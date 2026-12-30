"""The trust sets the conformance vectors' cases name, as their trust sets files define them.

A trust sets file maps each set's name to its definition: ``signing_keys_files``, the paths under the vectors folder of
the development signing keys files whose keys the set holds, and ``set_on_keys``, the fields set on a key, by its key
id, before its file is read; ``server`` is not a field of the file's keys, so it is set on the key after it, and a
date set on a key that is later than the file's ``issued_at`` moves that date to it, since no file lists a later one.
Each file is read as a development signing keys file, so every key is a ``dev-`` key. ``KEPT_BUNDLE_TRUST_SETS``,
``RUN_STATEMENT_TRUST_SETS``, ``AUDIT_PACKAGE_TRUST_SETS`` and ``RUN_LIST_TRUST_SETS`` are the four files;
``vector_trust_sets`` reads one.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from importlib.resources.abc import Traversable
from typing import Any

from iltero_schemas.trust import SigningKey, read_signing_keys_file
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
DEFINITION_FIELDS = frozenset({"signing_keys_files", "set_on_keys"})
_DATES = ("retired_at", "revoked_at")


def _trust_set(name: str, defined: Any) -> Mapping[str, SigningKey]:
    if not isinstance(defined, dict) or set(defined) != DEFINITION_FIELDS:
        raise ValueError(f"the trust set {name} holds exactly the fields signing_keys_files and set_on_keys")
    paths, fields = defined["signing_keys_files"], defined["set_on_keys"]
    if not isinstance(paths, list) or not all(isinstance(path, str) for path in paths):
        raise ValueError(f"the trust set {name} lists its signing keys files as a list of paths")
    if not all(is_inside_its_folder(path) for path in paths):
        raise ValueError(f"the trust set {name} names a signing keys file by a path that leaves the vectors folder")
    if not isinstance(fields, dict) or not all(isinstance(each, dict) for each in fields.values()):
        raise ValueError(f"the trust set {name} gives the fields set on each key as an object, by key id")
    changed: dict[str, Any] = dict(fields)
    keys: dict[str, SigningKey] = {}
    for path in paths:
        document = json.loads((VECTORS / path).read_bytes())
        servers: dict[str, str] = {}
        for key in document["keys"]:
            given = dict(changed.pop(key["key_id"], {}))
            if "server" in given:
                servers[key["key_id"]] = given.pop("server")
            key.update(given)
            # A file never lists a date later than its own.
            document["issued_at"] = max([document["issued_at"], *(given[name] for name in _DATES if name in given)])
        listed = read_signing_keys_file(json.dumps(document).encode("utf-8"), development=True).keys
        read = {
            key_id: replace(key, server=servers[key_id]) if key_id in servers else key for key_id, key in listed.items()
        }
        if set(read) & set(keys):
            raise ValueError(f"the trust set {name} names a key in two of its signing keys files")
        keys.update(read)
    if changed:
        raise ValueError(f"the trust set {name} sets fields on a key none of its signing keys files holds")
    return keys


def vector_trust_sets(definitions: Traversable) -> dict[str, Mapping[str, SigningKey]]:
    """Each trust set the trust sets file ``definitions`` defines, by name. Raises ``ValueError`` for a
    definition with other fields, signing keys files that are not a list of paths inside the vectors folder, fields that
    are not an object of objects by key id, a key in two of a set's files, or fields set on a key its files do not
    hold."""
    defined = json.loads(definitions.read_text(encoding="utf-8"))
    return {name: _trust_set(name, each) for name, each in defined.items()}
