"""The development keys that sign the vectors are the same on every run, so signing again changes nothing unchanged."""

from __future__ import annotations

import base64
import json

import pytest

from iltero_schemas.trust import read_signing_keys_file
from tests.common.test_scripts import _load
from tests.conftest import VECTORS

vector_keys = _load("vector_keys.py")
builders = _load("run_statement_vector_builders.py")
KEY_ID = "dev-server-signing-key"
# The signing keys files whose every key signs vectors by its key id.
SIGNING_KEYS_FILES = ["another_server.json", "development.json"]
# The key of the sample served bundles, whose private half was not kept.
BUNDLE_KEY_ID = "dev-signing-key-vectors"


@pytest.mark.parametrize("name", SIGNING_KEYS_FILES)
def test_each_key_of_the_signed_vectors_is_worked_out_from_its_key_id(name: str) -> None:
    keys = read_signing_keys_file((VECTORS / "signing_keys" / name).read_bytes(), development=True).keys
    assert keys
    for key_id, key in keys.items():
        if key_id == BUNDLE_KEY_ID:
            continue
        assert vector_keys.VectorKey(key_id).public_der == key.public_key_der


def test_signing_each_sample_run_statement_again_gives_the_committed_envelope() -> None:
    folder = VECTORS / "run_statements"
    signed = [path for path in folder.rglob("*.json") if path.name != "digests.json"]
    assert signed
    signer = builders.Signer(KEY_ID)
    for path in signed:
        committed = json.loads(path.read_text(encoding="utf-8"))
        assert signer.envelope(base64.b64decode(committed["payload"])) == committed, path.name


def test_signing_the_same_bytes_again_gives_the_same_signature() -> None:
    data = json.dumps({"signed": "twice"}).encode()
    assert vector_keys.VectorKey(KEY_ID).sign(data) == vector_keys.VectorKey(KEY_ID).sign(data)


def test_two_key_ids_give_two_keys() -> None:
    assert vector_keys.VectorKey(KEY_ID).public_der != vector_keys.VectorKey("dev-operator-signing-key").public_der


def test_a_key_that_is_not_a_development_key_is_never_made() -> None:
    with pytest.raises(ValueError, match="only a development key"):
        vector_keys.VectorKey("run-statements")
