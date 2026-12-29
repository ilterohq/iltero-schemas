"""The trust sets files of the vectors: each set holds exactly its signing keys files and the fields set on its keys,
and reads as the keys of those files with those fields set."""

from __future__ import annotations

import dataclasses
import json
from importlib.resources.abc import Traversable
from pathlib import Path

import pytest

from iltero_schemas.trust import read_signing_keys_file
from iltero_schemas.vectors.vector_run_statements import run_statement_vector_keys
from iltero_schemas.vectors.vector_signing_keys import ANOTHER_SERVER_KEYS_FILE, SERVER_KEY_ID, vector_signing_keys
from iltero_schemas.vectors.vector_trust_sets import (
    DEFINITION_FIELDS,
    KEPT_BUNDLE_TRUST_SETS,
    RUN_STATEMENT_TRUST_SETS,
    vector_trust_sets,
)

BUNDLE_KEY_ID = "dev-signing-key-vectors"
TRUST_SETS_FILES = [KEPT_BUNDLE_TRUST_SETS, RUN_STATEMENT_TRUST_SETS]


@pytest.mark.parametrize("path", TRUST_SETS_FILES, ids=lambda path: path.parent.name)
def test_every_trust_set_holds_exactly_its_signing_keys_files_and_the_fields_set_on_its_keys(path: Traversable) -> None:
    for defined in json.loads(path.read_text(encoding="utf-8")).values():
        assert set(defined) == DEFINITION_FIELDS


def test_the_kept_bundle_trust_sets_are_the_development_keys_as_they_are_or_revoked() -> None:
    keys = vector_signing_keys()
    another = read_signing_keys_file(ANOTHER_SERVER_KEYS_FILE.read_bytes(), development=True)
    assert vector_trust_sets(KEPT_BUNDLE_TRUST_SETS) == {
        "development_key_not_held": another.keys,
        "development": keys,
        "development_key_revoked": {
            **keys,
            BUNDLE_KEY_ID: dataclasses.replace(
                keys[BUNDLE_KEY_ID],
                status="revoked",
                revoked_at="2026-11-01T00:00:00Z",
                revocation_reason="key_compromised",
            ),
        },
    }


def test_the_run_statement_trust_sets_retire_or_revoke_only_the_servers_key() -> None:
    keys = run_statement_vector_keys()
    sets = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
    assert sets["development"] == keys
    for name, status in (("development_key_retired", "retired"), ("development_key_revoked", "revoked")):
        changed = {key_id for key_id in keys if sets[name][key_id] != keys[key_id]}
        assert changed == {SERVER_KEY_ID}
        assert sets[name][SERVER_KEY_ID].status == status


def _written(tmp_path: Path, defined: object) -> Path:
    path = tmp_path / "trust_sets.json"
    path.write_text(json.dumps({"named": defined}), encoding="utf-8")
    return path


def test_a_trust_set_with_another_field_is_refused(tmp_path: Path) -> None:
    defined = {"signing_keys_files": ["signing_keys/development.json"], "set_on_keys": {}, "comment": "more"}
    with pytest.raises(ValueError, match="holds exactly the fields signing_keys_files and set_on_keys"):
        vector_trust_sets(_written(tmp_path, defined))


def test_a_trust_set_that_sets_fields_on_a_key_its_files_do_not_hold_is_refused(tmp_path: Path) -> None:
    defined = {"signing_keys_files": ["signing_keys/another_server.json"], "set_on_keys": {SERVER_KEY_ID: {}}}
    with pytest.raises(ValueError, match="sets fields on a key none of its signing keys files holds"):
        vector_trust_sets(_written(tmp_path, defined))


def test_a_trust_set_naming_a_key_in_two_of_its_files_is_refused(tmp_path: Path) -> None:
    defined = {"signing_keys_files": ["signing_keys/development.json"] * 2, "set_on_keys": {}}
    with pytest.raises(ValueError, match="names a key in two of its signing keys files"):
        vector_trust_sets(_written(tmp_path, defined))


@pytest.mark.parametrize(
    ("signing_keys_files", "set_on_keys", "message"),
    [
        ("signing_keys/development.json", {}, "lists its signing keys files as a list of paths"),
        ([7], {}, "lists its signing keys files as a list of paths"),
        (["/signing_keys/development.json"], {}, "names a signing keys file by a path that leaves the vectors folder"),
        (
            ["../vectors/signing_keys/development.json"],
            {},
            "names a signing keys file by a path that leaves the vectors folder",
        ),
        (["signing_keys/development.json"], [], "gives the fields set on each key as an object, by key id"),
        (["signing_keys/development.json"], {SERVER_KEY_ID: "revoked"}, "gives the fields set on each key"),
    ],
    ids=["paths not a list", "a path not a string", "absolute path", "path with ..", "fields a list", "fields a word"],
)
def test_a_trust_set_whose_files_or_fields_have_another_form_is_refused(
    tmp_path: Path, signing_keys_files: object, set_on_keys: object, message: str
) -> None:
    defined = {"signing_keys_files": signing_keys_files, "set_on_keys": set_on_keys}
    with pytest.raises(ValueError, match=message):
        vector_trust_sets(_written(tmp_path, defined))
