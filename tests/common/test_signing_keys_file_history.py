"""The rules between two issues of a server's signing keys file: its history only moves forward."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.trust import SigningKeysFile, file_history_problems
from iltero_schemas.vectors.vector_signing_keys import LATER_VECTOR_SIGNING_KEYS_FILE, VECTOR_SIGNING_KEYS_FILE
from tests.common.test_trust_keys import ISSUED_AT, KEY_A, KEY_B, keys_file, keys_file_entry, read

RETIRED = {"status": "retired", "retired_at": "2026-10-01T00:00:00Z"}
REVOKED = {"status": "revoked", "revoked_at": "2026-11-01T00:00:00Z", "revocation_reason": "compromised"}
LATER = "2026-12-31T00:00:00Z"
Entries = tuple[dict[str, Any], ...]


def _key(public_key: str = KEY_A, *, key_id: str = "k1", **fields: Any) -> dict[str, Any]:
    return keys_file_entry(key_id, public_key, **fields)


def _issue(*entries: dict[str, Any], **top: Any) -> SigningKeysFile:
    return read(keys_file(*sorted(entries, key=lambda entry: str(entry["key_id"])), **top))


def _history(old: Entries, new: Entries, **top: Any) -> list[str]:
    """The problems of the file of ``new``, issued a month after the file of ``old``."""
    return file_history_problems(_issue(*old), _issue(*new, **{"issued_at": LATER, **top}))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ((_key(),), (_key(),)),
        ((_key(),), (_key(**RETIRED),)),
        ((_key(),), (_key(**REVOKED),)),
        ((_key(**RETIRED),), (_key(**{**RETIRED, **REVOKED}),)),
        ((_key(),), (_key(), _key(KEY_B, key_id="k2"))),
    ],
    ids=["only issued again", "retired", "revoked", "retired then revoked", "another key added"],
)
def test_a_forward_change_is_accepted(old: Entries, new: Entries) -> None:
    assert _history(old, new) == []


def _retired_then_revoked(**fields: Any) -> dict[str, Any]:
    return _key(**{**RETIRED, **REVOKED, **fields})


@pytest.mark.parametrize(
    ("old", "new", "problem"),
    [
        ((_key(), _key(KEY_B, key_id="k2")), (_key(),), "key k2 was removed"),
        ((_key(),), (_key(KEY_B),), "key k1: public_key_der changed"),
        ((_key(),), (_key(valid_from="2026-08-01T00:00:00Z"),), "key k1: valid_from changed"),
        ((_key(**RETIRED),), (_key(),), "key k1: status moved from retired to active"),
        ((_key(**REVOKED),), (_key(),), "key k1: status moved from revoked to active"),
        ((_key(**REVOKED),), (_key(**RETIRED),), "key k1: status moved from revoked to retired"),
        (
            (_key(**RETIRED),),
            (_key(status="retired", retired_at="2026-10-02T00:00:00Z"),),
            "key k1: retired_at changed after it was written",
        ),
        (
            (_retired_then_revoked(),),
            (_retired_then_revoked(revoked_at="2026-11-02T00:00:00Z"),),
            "key k1: revoked_at changed after it was written",
        ),
        (
            (_retired_then_revoked(),),
            (_retired_then_revoked(revocation_reason="lost"),),
            "key k1: revocation_reason changed after it was written",
        ),
    ],
    ids=[
        "a key removed",
        "a key's public key swapped",
        "valid_from moved",
        "retired back to active",
        "revoked back to active",
        "revoked back to retired",
        "a retirement date rewritten",
        "a revocation date rewritten",
        "a revocation reason rewritten",
    ],
)
def test_a_change_that_rewrites_history_is_refused(old: Entries, new: Entries, problem: str) -> None:
    assert problem in _history(old, new)


def test_a_file_for_another_server_does_not_follow() -> None:
    assert _history((_key(),), (_key(),), server="another.example") == [
        "the file is for the server another.example, and the earlier file is for iltero.example"
    ]


@pytest.mark.parametrize("issued_at", [ISSUED_AT, "2026-11-30T00:00:00Z"], ids=["the same date", "older"])
def test_a_changed_file_has_a_later_issue_date(issued_at: str) -> None:
    assert _history((_key(),), (_key(**RETIRED),), issued_at=issued_at) == [
        f"issued_at {issued_at} is not later than {ISSUED_AT}, the earlier file's"
    ]


def test_the_same_file_follows_itself() -> None:
    assert file_history_problems(_issue(_key()), _issue(_key())) == []


def test_the_later_development_file_follows_the_one_the_records_name() -> None:
    earlier = read(VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True)
    later = read(LATER_VECTOR_SIGNING_KEYS_FILE.read_bytes(), development=True)
    assert file_history_problems(earlier, later) == []
    assert len(later.keys) == len(earlier.keys) + 1


def test_an_earlier_issue_does_not_replace_a_later_one_and_so_brings_no_revoked_key_back() -> None:
    held = _issue(_key(**REVOKED), issued_at=LATER)
    problems = file_history_problems(held, _issue(_key()))
    assert "key k1: status moved from revoked to active" in problems
    assert any("must be issued later" in problem or "not later than" in problem for problem in problems)
