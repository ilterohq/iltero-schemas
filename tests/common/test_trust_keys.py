"""A server's signing keys file: how it is read, and every rule that refuses what breaks it."""

from __future__ import annotations

import base64
import json
import re
from collections.abc import Mapping
from typing import Any

import pytest

from iltero_schemas.canonical import digest
from iltero_schemas.trust import (
    API_VERSION,
    KEY_ID_PATTERN,
    MAX_OPERATOR_NAME_LENGTH,
    MAX_SERVER_NAME_LENGTH,
    MAX_SIGNING_KEYS_FILE_BYTES,
    SERVER_NAME_PATTERN,
    SIGNING_KEYS_FILE_KIND,
    KeyNotHeldError,
    SigningKey,
    SigningKeysFile,
    SigningKeysFileError,
    held_key,
    key_valid_at,
    read_signing_keys_file,
)
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_signing_keys import VECTOR_SIGNING_KEYS_FILE

SELF_HOSTED = VECTORS / "signing_keys" / "self_hosted_server.json"
# Two P-256 public keys made for these tests; their private halves were never kept.
KEY_A = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEi9AB0NG9vP6rFJMlTsN6H0ZeJoH8"
    "DTPKYdVyHrQ0mqH66RJe6qQPNTR14YFUEbJN+4UHNlNB3evM08/IBp7wJg=="
)
KEY_B = (
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAELYdhqTRItDY+Uel9sFQ4vedNPgv7"
    "03TXMI8P8lDpf7t8+Uo/jqFJwrTpSwcxNu39IUjNXu/7Z7PgZZJQhV7/Ug=="
)
VALID_FROM = "2026-09-01T00:00:00Z"
ISSUED_AT = "2026-12-01T00:00:00Z"


def keys_file_entry(key_id: str, public_key: str = KEY_A, **fields: Any) -> dict[str, Any]:
    entry = {
        "key_id": key_id,
        "algorithm": "ES256",
        "public_key": public_key,
        "spki_sha256": digest(base64.b64decode(public_key)),
        "status": "active",
        "valid_from": VALID_FROM,
        "retired_at": None,
        "revoked_at": None,
        "revocation_reason": None,
    }
    return {**entry, **fields}


def _with_byte(index: int, value: int) -> str:
    """``KEY_A`` with one byte of its encoding replaced, keeping the length."""
    der = bytearray(base64.b64decode(KEY_A))
    der[index] = value
    return base64.b64encode(bytes(der)).decode("ascii")


def keys_file(*entries: dict[str, Any], **top: Any) -> bytes:
    """A signing keys file of ``iltero.example`` that lists ``entries``, with the top-level fields of ``top``."""
    document = {
        "apiVersion": API_VERSION,
        "kind": SIGNING_KEYS_FILE_KIND,
        "operator": "Example Operator",
        "server": "iltero.example",
        "issued_at": ISSUED_AT,
        "expires_at": None,
        "keys": list(entries),
        **top,
    }
    return json.dumps(document).encode("utf-8")


def read(raw: bytes, *, development: bool = False) -> SigningKeysFile:
    return read_signing_keys_file(raw, development=development)


def _keys(*entries: dict[str, Any], development: bool = False) -> Mapping[str, SigningKey]:
    return read(keys_file(*entries), development=development).keys


def test_the_sample_file_of_a_self_hosted_server_is_read_with_its_digest() -> None:
    raw = SELF_HOSTED.read_bytes()
    found = read(raw)
    assert (found.operator, found.server, found.issued_at, found.expires_at) == (
        "Example Operator",
        "iltero.operator.example",
        "2026-11-24T00:00:00Z",
        None,
    )
    assert list(found.keys) == ["operator-signing-key"]
    assert {key.server for key in found.keys.values()} == {found.server}
    assert found.file_digest == digest(raw)


def test_the_development_file_is_refused_where_real_keys_are_expected() -> None:
    with pytest.raises(SigningKeysFileError, match="is not trusted here"):
        read(VECTOR_SIGNING_KEYS_FILE.read_bytes())


@pytest.mark.parametrize(
    ("moment", "expired"),
    [
        ("2026-12-31T23:59:59.999999999Z", False),
        ("2027-01-01T00:00:00Z", True),
        ("2027-06-01T00:00:00Z", True),
    ],
    ids=["one nanosecond before", "at the moment", "after"],
)
def test_a_file_expires_at_its_expiry_date(moment: str, expired: bool) -> None:
    found = read(keys_file(keys_file_entry("k1"), expires_at="2027-01-01T00:00:00Z"))
    assert found.has_expired(moment) is expired


def test_a_file_with_no_expiry_date_never_expires() -> None:
    assert not read(keys_file(keys_file_entry("k1"))).has_expired("2099-01-01T00:00:00Z")


def test_a_file_larger_than_the_cap_is_refused_before_it_is_read() -> None:
    raw = keys_file(keys_file_entry("k1"))
    padded = raw[:-1] + b" " * (MAX_SIGNING_KEYS_FILE_BYTES - len(raw)) + b"}"
    assert len(padded) == MAX_SIGNING_KEYS_FILE_BYTES
    assert list(read(padded).keys) == ["k1"]
    with pytest.raises(SigningKeysFileError, match=f"at most {MAX_SIGNING_KEYS_FILE_BYTES} bytes"):
        read(padded + b" ")


def test_a_valid_key_is_read_with_its_der_bytes() -> None:
    key = _keys(keys_file_entry("iltero-signing-test"))["iltero-signing-test"]
    assert key.public_key_der == base64.b64decode(KEY_A)
    assert key.algorithm == "ES256" and key.status == "active"
    assert key.server == "iltero.example"


def test_one_public_key_has_one_key_id() -> None:
    with pytest.raises(SigningKeysFileError, match="two key ids"):
        _keys(keys_file_entry("k1"), keys_file_entry("k2"))


def test_a_server_name_as_long_as_the_longest_host_name_is_read() -> None:
    server = ".".join(["a" * 63] * 3 + ["a" * 61])
    assert len(server) == MAX_SERVER_NAME_LENGTH
    assert read(keys_file(keys_file_entry("k1"), server=server)).keys["k1"].server == server


@pytest.mark.parametrize("server", ["development", "iltero.example", "a-1.b2.example", "0.example"])
def test_a_server_name_is_a_lower_case_host_name(server: str) -> None:
    assert read(keys_file(keys_file_entry("k1"), server=server)).keys["k1"].server == server
    # A model field matches its pattern anywhere in the string, so the pattern itself holds the whole name.
    assert re.search(SERVER_NAME_PATTERN, f" {server} ") is None


def test_a_checker_takes_the_key_a_document_names_whatever_its_status() -> None:
    revoked = {"status": "revoked", "revoked_at": "2026-10-01T00:00:00Z", "revocation_reason": "lost"}
    keys = _keys(keys_file_entry("k1", **revoked))
    assert held_key(keys, "k1") is keys["k1"]


def test_a_checker_refuses_a_key_the_trust_set_does_not_hold() -> None:
    with pytest.raises(KeyNotHeldError):
        held_key(_keys(keys_file_entry("k1")), "k2")


@pytest.mark.parametrize(
    ("fields", "can_sign", "can_verify"),
    [
        ({}, True, True),
        ({"status": "retired", "retired_at": "2026-10-01T00:00:00Z"}, False, True),
        (
            {"status": "revoked", "revoked_at": "2026-10-01T00:00:00Z", "revocation_reason": "compromised"},
            False,
            False,
        ),
        (
            {
                "status": "revoked",
                "retired_at": "2026-10-01T00:00:00Z",
                "revoked_at": "2026-10-02T00:00:00Z",
                "revocation_reason": "lost",
            },
            False,
            False,
        ),
    ],
    ids=["active", "retired", "revoked", "revoked after retiring"],
)
def test_the_status_decides_what_a_key_may_do(fields: dict[str, Any], can_sign: bool, can_verify: bool) -> None:
    key = _keys(keys_file_entry("k1", **fields))["k1"]
    assert (key.can_sign, key.can_verify) == (can_sign, can_verify)


def test_the_keys_are_read_only() -> None:
    keys = _keys(keys_file_entry("k1"))
    with pytest.raises(TypeError):
        keys["k2"] = keys["k1"]  # type: ignore[index]


@pytest.mark.parametrize(
    ("development", "key_id", "message"),
    [
        (False, "dev-0a1b2c3d", "is not trusted here"),
        (True, "iltero-signing-test", "only a development key"),
    ],
    ids=["a development key where real keys are expected", "a real key in a development file"],
)
def test_development_keys_and_real_keys_never_mix(development: bool, key_id: str, message: str) -> None:
    with pytest.raises(SigningKeysFileError, match=message):
        _keys(keys_file_entry(key_id), development=development)


def test_a_development_tool_reads_its_own_development_keys() -> None:
    assert list(_keys(keys_file_entry("dev-0a1b2c3d"), development=True)) == ["dev-0a1b2c3d"]


@pytest.mark.parametrize(
    ("entry", "message"),
    [
        (keys_file_entry("k1", spki_sha256="sha256:" + "0" * 64), "is not the digest of public_key"),
        (keys_file_entry("k1", spki_sha256="0" * 64), "sha256: and 64 lowercase hex"),
        ({**keys_file_entry("k1"), "public_key": "not base64!"}, "standard base64"),
        (
            keys_file_entry("k1", public_key=base64.b64encode(base64.b64decode(KEY_A)[:-1]).decode()),
            "uncompressed P-256",
        ),
        (keys_file_entry("k1", algorithm="RS256"), "must be ES256"),
        (keys_file_entry("k1", status="expired"), "must be one of"),
        (keys_file_entry("K1"), "key_id"),
        (keys_file_entry("k1", valid_from="2026-09-01"), "RFC 3339"),
        (keys_file_entry("k1", valid_from="2026-02-30T00:00:00Z"), "real date"),
        (keys_file_entry("k1", status="retired"), "a retired key has a retired_at"),
        (keys_file_entry("k1", retired_at="2026-10-01T00:00:00Z"), "an active key has no retired_at"),
        (keys_file_entry("k1", status="revoked", revoked_at="2026-10-01T00:00:00Z"), "revocation_reason are present"),
        (keys_file_entry("k1", revocation_reason="compromised"), "revocation_reason are present"),
        (
            keys_file_entry("k1", status="revoked", revoked_at="2026-10-01T00:00:00Z", revocation_reason="Key Lost"),
            "short lower-case token",
        ),
        (keys_file_entry("k1", status="retired", retired_at="2026-08-01T00:00:00Z"), "in that order"),
        (
            keys_file_entry("k1", status="revoked", revoked_at="2026-08-01T00:00:00Z", revocation_reason="lost"),
            "in that order",
        ),
        (
            keys_file_entry(
                "k1",
                status="revoked",
                retired_at="2026-10-02T00:00:00Z",
                revoked_at="2026-10-01T00:00:00Z",
                revocation_reason="lost",
            ),
            "in that order",
        ),
        (keys_file_entry("k1", status=["active"]), "must be one of"),
        (keys_file_entry("k1", purpose="run_statement"), "exactly the fields"),
        (
            keys_file_entry("k1", status="revoked", revoked_at="2026-10-01T00:00:00Z", revocation_reason=5),
            "short lower-case token",
        ),
        ({**keys_file_entry("k1"), "public_key": "\u00e9" * 8}, "standard base64"),
        ({**keys_file_entry("k1"), "public_key": 5}, "standard base64"),
        (keys_file_entry("k1", public_key=_with_byte(0, 0x31)), "uncompressed P-256"),
        (keys_file_entry("k1", public_key=_with_byte(20, 0x21)), "uncompressed P-256"),
        (keys_file_entry("k1", public_key=_with_byte(26, 0x02)), "uncompressed P-256"),
        (keys_file_entry("k" * 129), "key_id"),
        (keys_file_entry("-k1"), "key_id"),
        ({**keys_file_entry("k1"), "key_id": 5}, "key_id"),
        ({**keys_file_entry("k1"), "comment": "x"}, "exactly the fields"),
        ({k: v for k, v in keys_file_entry("k1").items() if k != "retired_at"}, "exactly the fields"),
    ],
    ids=[
        "digest of another key",
        "digest without prefix",
        "key not base64",
        "key truncated",
        "another algorithm",
        "unknown status",
        "upper-case key id",
        "date without time",
        "impossible date",
        "retired without a date",
        "active with a retirement date",
        "revoked without a reason",
        "active with a reason",
        "reason not a token",
        "retired before it was valid",
        "revoked before it was valid",
        "revoked before it was retired",
        "status not a string",
        "a purpose, which a key does not have",
        "reason not a string",
        "key not ascii",
        "key not a string",
        "not a SubjectPublicKeyInfo",
        "another curve",
        "compressed point",
        "key id too long",
        "key id starting with a dash",
        "key id not a string",
        "an extra field",
        "a missing field",
    ],
)
def test_a_key_that_breaks_a_rule_is_refused(entry: dict[str, Any], message: str) -> None:
    with pytest.raises(SigningKeysFileError, match=message):
        _keys(entry)


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (keys_file(keys_file_entry("k2"), keys_file_entry("k1", KEY_B)), "key-id order"),
        (keys_file(keys_file_entry("k1"), keys_file_entry("k1", KEY_B)), "no key id twice"),
        (keys_file(keys_file_entry("k1"), keys_file_entry("k2")), "two key ids"),
        (keys_file(apiVersion="iltero.io/signing-keys/v1"), "apiVersion"),
        (keys_file(apiVersion=API_VERSION + "1"), "apiVersion"),
        (keys_file(kind="AssertionBundleDescriptor"), "kind"),
        (keys_file(kind=SIGNING_KEYS_FILE_KIND.lower()), "kind"),
        (keys_file(signature="x"), "exactly the fields"),
        (keys_file(keys={}), "must be a list"),
        (b"{", "is a JSON document in UTF-8"),
        (b"\xef\xbb\xbf" + keys_file(), "no byte order mark"),
        (keys_file().replace(b'"keys": []', b'"keys": NaN'), "holds no NaN"),
        (b"[]", "exactly the fields apiVersion, kind, operator, server, issued_at, expires_at and keys"),
        (json.dumps({"apiVersion": API_VERSION, "keys": []}).encode(), "exactly the fields"),
        (
            keys_file(keys_file_entry("k1")).replace(b'"status": "active"', b'"status": "revoked", "status": "active"'),
            "names each key once",
        ),
        (
            keys_file(keys_file_entry("k1"), server=""),
            "server: must be a lower-case host name of at most 253 characters",
        ),
        (
            keys_file(keys_file_entry("k1"), server=".".join(["a" * 63] * 3 + ["a" * 62])),
            "server: must be a lower-case host name",
        ),
        (keys_file(keys_file_entry("k1"), server=" iltero.example"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="iltero.example\n"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="Iltero.example"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="iltero.example."), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="iltero..example"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="-iltero.example"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="iltero-.example"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="a" * 64 + ".example"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server="iltero_example"), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), server=5), "server: must be a lower-case host name"),
        (keys_file(keys_file_entry("k1"), operator=""), "operator: must be 1 to 253 printable characters"),
        (keys_file(keys_file_entry("k1"), operator="Example "), "operator: must be 1 to 253 printable characters"),
        (keys_file(keys_file_entry("k1"), operator="Example\nOperator"), "operator: must be 1 to 253 printable"),
        (keys_file(keys_file_entry("k1"), operator="Example \u202eOperator"), "operator: must be 1 to 253 printable"),
        (keys_file(keys_file_entry("k1"), operator=None), "operator: must be"),
        (keys_file(keys_file_entry("k1"), operator=" Example Operator"), "with no space at either end"),
        (
            keys_file(keys_file_entry("k1"), operator="o" * (MAX_OPERATOR_NAME_LENGTH + 1)),
            "operator: must be 1 to 253 printable characters",
        ),
        (keys_file(keys_file_entry("k1"), issued_at="2026-09-01"), "issued_at: must be an RFC 3339"),
        (keys_file(keys_file_entry("k1"), issued_at=None), "issued_at: must be an RFC 3339"),
        (keys_file(keys_file_entry("k1"), expires_at="2026-02-30T00:00:00Z"), "expires_at: must be a real date"),
        (keys_file(keys_file_entry("k1"), expires_at=ISSUED_AT), "expires_at: must be later than issued_at"),
        (
            keys_file(keys_file_entry("k1"), expires_at="2026-08-01T00:00:00Z"),
            "expires_at: must be later than issued_at",
        ),
        (keys_file(), "keys: must be a list of at least one key"),
        (keys_file({**keys_file_entry("k1"), "server": "iltero.example"}), "exactly the fields"),
        (
            b'{"apiVersion": "'
            + API_VERSION.encode()
            + b'", "kind": "'
            + SIGNING_KEYS_FILE_KIND.encode()
            + b'", "keys": [], "keys": []}',
            "names each key once",
        ),
    ],
    ids=[
        "out of order",
        "a key id twice",
        "a public key twice",
        "the old name",
        "a longer version",
        "another document's kind",
        "a kind in other case",
        "an extra field",
        "not a list",
        "not JSON",
        "a byte order mark",
        "a constant",
        "not an object",
        "no kind",
        "a field twice in a key",
        "an empty server",
        "a server name too long",
        "a server name with a space at its start",
        "a server name ending in a line break",
        "a server name in upper case",
        "a server name ending in a dot",
        "a server name with an empty label",
        "a label starting with a dash",
        "a label ending with a dash",
        "a label too long",
        "a server name with an underscore",
        "a server name not a string",
        "an empty operator name",
        "an operator name with a space at its end",
        "an operator name with a line break",
        "an operator name with a character that turns its text around",
        "no operator name",
        "an operator name with a space at its start",
        "an operator name too long",
        "an issue date without a time",
        "no issue date",
        "an impossible expiry date",
        "an expiry date at the issue date",
        "an expiry date before the issue date",
        "no key",
        "a key naming a server of its own",
        "keys twice",
    ],
)
def test_a_file_that_breaks_a_rule_is_refused(raw: bytes, message: str) -> None:
    with pytest.raises(SigningKeysFileError, match=message):
        read(raw)


@pytest.mark.parametrize(
    ("key_id", "matches"),
    [
        ("dev-signing-key-vectors", True),
        ("iltero.2026_11", True),
        ("Dev-key", False),
        ("-key", False),
        ("a" * 129, False),
    ],
)
def test_the_published_key_id_pattern_is_the_form_a_signing_keys_file_accepts(key_id: str, matches: bool) -> None:
    assert (re.fullmatch(KEY_ID_PATTERN, key_id) is not None) is matches
    # A model field matches its pattern anywhere in the string, so the pattern itself holds the whole id.
    assert re.search(KEY_ID_PATTERN, f" {key_id} ") is None


_RETIRED_AT = "2026-10-01T00:00:00Z"


def _retired_key() -> Any:
    return _keys(keys_file_entry("k1", status="retired", retired_at=_RETIRED_AT))["k1"]


def test_a_key_is_valid_at_the_moment_its_status_began() -> None:
    assert key_valid_at(_retired_key(), VALID_FROM)


def test_a_key_is_not_valid_one_nanosecond_before_its_status_began() -> None:
    assert not key_valid_at(_retired_key(), "2026-08-31T23:59:59.999999999Z")


def test_a_retired_key_is_valid_at_the_moment_it_was_retired() -> None:
    assert key_valid_at(_retired_key(), _RETIRED_AT)


def test_a_retired_key_is_not_valid_one_nanosecond_after_it_was_retired() -> None:
    assert not key_valid_at(_retired_key(), "2026-10-01T00:00:00.000000001Z")


def test_an_active_key_is_valid_at_any_moment_from_its_start() -> None:
    key = _keys(keys_file_entry("k1"))["k1"]
    assert key_valid_at(key, "2030-01-01T00:00:00Z")


@pytest.mark.parametrize(
    ("fields", "field"),
    [
        ({"status": "retired", "retired_at": "2026-12-01T00:00:00.000000001Z"}, "retired_at"),
        (
            {"status": "revoked", "revoked_at": "2026-12-02T00:00:00Z", "revocation_reason": "lost"},
            "revoked_at",
        ),
    ],
    ids=["retired", "revoked"],
)
def test_a_file_never_lists_a_key_withdrawn_after_it_was_issued(fields: dict[str, Any], field: str) -> None:
    with pytest.raises(SigningKeysFileError, match=f"key k1.{field}: must not be later than the file's issued_at"):
        read(keys_file(keys_file_entry("k1", **fields)))


def test_a_file_lists_a_key_retired_at_the_moment_it_was_issued() -> None:
    found = read(keys_file(keys_file_entry("k1", status="retired", retired_at=ISSUED_AT)))
    assert found.keys["k1"].retired_at == ISSUED_AT


def test_a_file_may_list_a_key_whose_status_begins_after_it_was_issued() -> None:
    assert "k1" in read(keys_file(keys_file_entry("k1", valid_from="2027-01-01T00:00:00Z"))).keys
