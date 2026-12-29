"""A server signs every kind of statement with one key, so a statement of one kind signed with that key is refused where
another kind is expected: what is signed names its kind.
The same for assertion bundles and scanner check mappings is in ``test_signing_signature.py`` and
``test_bundle_read_back.py``."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

from iltero_schemas.audit_package import verify_audit_package_statement
from iltero_schemas.run_list import verify_run_list
from iltero_schemas.signing.envelope import EnvelopeError
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_signing_keys import SERVER_KEY_ID, vector_signing_keys
from tests.server_runs import verify_es256

# Each kind of statement: a sample signed with the server's key, its verifier, and its code for another kind's payload.
KINDS: dict[str, tuple[str, Callable[..., Any], str]] = {
    "run statement": (
        "run_statements/iac/tracked_run_deployed.json",
        verify_run_statement,
        "payload_not_a_run_statement",
    ),
    "run list": ("run_lists/2026-10.json", verify_run_list, "payload_not_a_run_list"),
    "audit package": (
        "audit_packages/statements/valid.json",
        verify_audit_package_statement,
        "payload_not_an_audit_package",
    ),
}


@pytest.mark.parametrize("given", KINDS)
@pytest.mark.parametrize("expected", KINDS)
def test_a_statement_verifies_only_as_the_kind_it_names(given: str, expected: str) -> None:
    data = (VECTORS / KINDS[given][0]).read_bytes()
    _, verify, code = KINDS[expected]
    keys = vector_signing_keys()
    if given == expected:
        assert verify(data, keys, verify_es256).key.key_id == SERVER_KEY_ID
        return
    with pytest.raises(EnvelopeError) as refused:
        verify(data, keys, verify_es256)
    assert refused.value.reason == code
