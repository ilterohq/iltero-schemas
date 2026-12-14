"""Assertion bundles: built the same from the same sources, checked byte for byte, and verified by the pinned OPA."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import subprocess
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, encode_dss_signature

import iltero_schemas.bundle.build as build_module
from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.bundle import (
    BUNDLE_SIGNING_SCOPE,
    BundleError,
    check_descriptor,
    descriptor,
    normalized_signature,
    signature_of,
    signing_input,
    unsigned_bundle,
)
from iltero_schemas.bundle.build import MANIFEST, signatures_file, tarball
from iltero_schemas.bundle.check import read_tarball
from iltero_schemas.canonical import canonical_bytes, digest_of
from iltero_schemas.compiler import COMPILER_VERSION, package_of
from iltero_schemas.models.common.bundle import BundleDescriptor
from iltero_schemas.opa import CAPABILITIES, CAPABILITIES_DIGEST
from iltero_schemas.signing.signature import P256_ORDER, SignatureError
from iltero_schemas.trust.keys import KeyPurpose
from tests.bundles import (
    BUNDLE,
    DESCRIPTOR,
    KEY_ID,
    MINIMUM_CLI_VERSION,
    PRIVATE_KEY,
    SIGNATURE,
    SIGNED,
    SOURCES,
    TARBALL,
    bundle_keys,
    changed_module,
    high_s_signature,
    raw_signature,
    serving,
    signed_files,
)
from tests.conftest import VECTORS

# --- building -------------------------------------------------------------


def test_the_manifest_names_every_assertion_and_its_revision_is_the_content_digest_of_the_metadata() -> None:
    manifest = json.loads(BUNDLE.files[MANIFEST])
    ids = sorted(SHIPPED_DOCUMENTS)
    assert manifest["roots"] == [f"iltero/assertions/{assertion_id}" for assertion_id in ids]
    assert manifest["rego_version"] == 1
    assert manifest["revision"] == BUNDLE.content_digest == digest_of(manifest["metadata"]["iltero"])
    metadata = manifest["metadata"]["iltero"]
    assert (metadata["apiVersion"], metadata["kind"]) == ("iltero.com/v1", "AssertionBundle")
    assert set(metadata) == {
        "apiVersion",
        "kind",
        "compiler_version",
        "capabilities_digest",
        "minimum_cli_version",
        "assertion_set_digest",
        "assertions",
    }
    assert metadata["compiler_version"] == COMPILER_VERSION
    assert metadata["capabilities_digest"] == CAPABILITIES_DIGEST
    assert [a["id"] for a in metadata["assertions"]] == ids


def test_the_manifest_is_written_in_the_form_opa_hashes() -> None:
    assert BUNDLE.files[MANIFEST] == canonical_bytes(json.loads(BUNDLE.files[MANIFEST]))


def test_the_same_sources_in_any_order_build_the_same_files_and_bytes_to_sign() -> None:
    again = unsigned_bundle(list(reversed(SOURCES)), minimum_cli_version=MINIMUM_CLI_VERSION)
    assert dict(again.files) == dict(BUNDLE.files) and again.content_digest == BUNDLE.content_digest
    assert signing_input(again, key_id=KEY_ID) == SIGNED


def test_the_minimum_tool_version_is_part_of_the_signed_content() -> None:
    assert unsigned_bundle(SOURCES, minimum_cli_version="0.3.0").content_digest != BUNDLE.content_digest


@pytest.mark.parametrize("value", ["0.2", "v0.2.0", "0.2.0-rc1", "0.2.0 "])
def test_the_minimum_tool_version_is_plain_x_y_z(value: str) -> None:
    with pytest.raises(BundleError, match="must be a version"):
        unsigned_bundle(SOURCES, minimum_cli_version=value)


def test_the_signed_bytes_name_every_file_its_digest_the_key_and_the_scope() -> None:
    header, payload = (json.loads(base64.urlsafe_b64decode(p + b"=" * (-len(p) % 4))) for p in SIGNED.split(b"."))
    assert header == {"alg": "ES256", "kid": KEY_ID, "typ": "JWT"}
    assert payload["keyid"] == KEY_ID and payload["scope"] == BUNDLE_SIGNING_SCOPE
    assert {f["name"]: f["hash"] for f in payload["files"]} == {
        name: hashlib.sha256(data).hexdigest() for name, data in BUNDLE.files.items()
    }


def test_a_signature_over_the_digest_of_the_signed_bytes_is_the_same_kind_of_signature() -> None:
    """A signing service handed SHA-256 of the signing input, rather than the bytes, signs the same message."""
    over_digest = raw_signature(PRIVATE_KEY.sign(hashlib.sha256(SIGNED).digest(), ec.ECDSA(Prehashed(hashes.SHA256()))))
    signed, signature = signature_of(descriptor(BUNDLE, key_id=KEY_ID, signature=over_digest))
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    PRIVATE_KEY.public_key().verify(der, signed, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("length", [63, 65, 72])
def test_a_signature_is_64_bytes(length: int) -> None:
    with pytest.raises(BundleError, match="64 bytes"):
        descriptor(BUNDLE, key_id=KEY_ID, signature=b"\0" * length)


def test_a_bundle_holds_at_least_one_assertion_each_id_once_and_a_bounded_number(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(BundleError, match="at least one"):
        unsigned_bundle([], minimum_cli_version=MINIMUM_CLI_VERSION)
    newer = SOURCES[0].replace('version: "1.0.0"', 'version: "1.1.0"')
    with pytest.raises(BundleError, match="each assertion id once"):
        unsigned_bundle([SOURCES[0], newer], minimum_cli_version=MINIMUM_CLI_VERSION)
    monkeypatch.setattr(build_module, "MAX_BUNDLE_ASSERTIONS", 2)
    with pytest.raises(BundleError, match="at most 2"):
        unsigned_bundle(SOURCES[:3], minimum_cli_version=MINIMUM_CLI_VERSION)


def test_the_descriptor_carries_the_sources_and_the_digests() -> None:
    assert DESCRIPTOR.content_digest == BUNDLE.content_digest and DESCRIPTOR.key_id == KEY_ID
    assert [a.source for a in DESCRIPTOR.assertions] == [m.source for m in BUNDLE.members]
    assert read_tarball(TARBALL) == signed_files()


def test_a_bundle_holds_an_assertion_observed_by_scanners_with_its_guard_module() -> None:
    source = (VECTORS / "assertions" / "VEC.IAC.RESOURCE.VEC.THING.SCANNED_GUARDED.yaml").read_text(encoding="utf-8")
    bundle = unsigned_bundle([*SOURCES, source], minimum_cli_version=MINIMUM_CLI_VERSION)
    member = next(m for m in bundle.members if m.id == "VEC.IAC.RESOURCE.VEC.THING.SCANNED_GUARDED")
    compiled = (
        (VECTORS / "compiler" / "VEC.IAC.RESOURCE.VEC.THING.SCANNED_GUARDED.rego.digest")
        .read_text(encoding="utf-8")
        .strip()
    )
    assert (
        member.compiled_digest == compiled
        and bundle.files["VEC.IAC.RESOURCE.VEC.THING.SCANNED_GUARDED.rego"] == member.module
    )


# --- checking ---------------------------------------------------------------


@pytest.mark.parametrize("status", ["active", "retired"])
def test_a_genuine_bundle_passes_under_a_key_that_may_verify(status: str) -> None:
    checked = check_descriptor(DESCRIPTOR, bundle_keys(status))
    assert checked.key.key_id == KEY_ID
    assert dict(checked.files) == signed_files()


def test_the_signed_bytes_and_signature_verify_with_the_trusted_key() -> None:
    signed, signature = signature_of(DESCRIPTOR)
    assert signed == SIGNED
    der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
    PRIVATE_KEY.public_key().verify(der, signed, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("status", [None, "revoked"], ids=["unknown key", "revoked key"])
def test_a_key_the_trust_set_does_not_allow_is_refused(status: str | None) -> None:
    with pytest.raises(BundleError, match="not trusted"):
        check_descriptor(DESCRIPTOR, {} if status is None else bundle_keys(status))


@pytest.mark.parametrize("purpose", ["run_statement", "audit_package"])
@pytest.mark.parametrize("status", ["active", "revoked"])
def test_a_key_of_another_purpose_is_refused(status: str, purpose: KeyPurpose) -> None:
    keys = {KEY_ID: dataclasses.replace(bundle_keys(status)[KEY_ID], purpose=purpose)}
    with pytest.raises(BundleError, match="is not for signing assertion bundles"):
        check_descriptor(DESCRIPTOR, keys)


def _changed(**fields: object) -> BundleDescriptor:
    return BundleDescriptor.model_validate({**DESCRIPTOR.model_dump(by_alias=True), **fields})


def _with_source(index: int, source: str) -> BundleDescriptor:
    document = DESCRIPTOR.model_dump(by_alias=True)
    document["assertions"][index]["source"] = source
    return BundleDescriptor.model_validate(document)


def test_a_bundle_the_compiler_cannot_reproduce_is_refused() -> None:
    with pytest.raises(BundleError, match="compiled by another compiler version"):
        check_descriptor(_changed(compiler_version=COMPILER_VERSION + "0"), bundle_keys())


def test_a_bundle_made_for_another_allowlist_is_refused() -> None:
    with pytest.raises(BundleError, match="built under another allowlist"):
        check_descriptor(_changed(capabilities_digest="sha256:" + "0" * 64), bundle_keys())


def test_a_source_that_is_not_the_one_the_digests_name_is_refused() -> None:
    edited = DESCRIPTOR.assertions[0].source.replace("remediation: ", "remediation: Edited. ")
    assert edited != DESCRIPTOR.assertions[0].source
    with pytest.raises(BundleError, match="not those of its sources"):
        check_descriptor(_with_source(0, edited), bundle_keys())


@pytest.mark.parametrize(
    "source",
    ["apiVersion: [unclosed", SOURCES[0].replace("title:", "titel:")],
    ids=["not YAML", "not an assertion"],
)
def test_a_source_that_does_not_compile_is_refused(source: str) -> None:
    with pytest.raises(BundleError, match="cannot be compiled"):
        check_descriptor(_with_source(0, source), bundle_keys())


def test_a_content_digest_that_is_not_the_metadatas_digest_is_refused() -> None:
    with pytest.raises(BundleError, match="content digest"):
        check_descriptor(_changed(content_digest="sha256:" + "0" * 64), bundle_keys())


def test_a_bundle_made_under_the_names_before_iltero_com_v1_is_refused() -> None:
    """A manifest whose description has the old apiVersion and no kind is not the one these sources rebuild to."""
    files = signed_files()
    manifest = json.loads(files[MANIFEST])
    old = {key: value for key, value in manifest["metadata"]["iltero"].items() if key != "kind"}
    manifest["metadata"]["iltero"] = {**old, "apiVersion": "iltero.io/assertion-bundle/v1"}
    manifest["revision"] = digest_of(manifest["metadata"]["iltero"])
    files[MANIFEST] = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    served = serving(files)
    with pytest.raises(BundleError):
        check_descriptor(served.model_copy(update={"content_digest": manifest["revision"]}), bundle_keys())


def test_a_changed_minimum_tool_version_breaks_the_rebuilt_manifest() -> None:
    with pytest.raises(BundleError, match="content digest"):
        check_descriptor(_changed(minimum_cli_version="0.1.0"), bundle_keys())


# --- under the pinned evaluator ------------------------------------------------------


def _opa(opa: Path, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(opa), *args], input=stdin, capture_output=True, text=True, check=False, timeout=60)


def _opa_verify(
    opa: Path, tmp_path: Path, bundle: bytes, *extra: str, key: ec.EllipticCurvePrivateKey = PRIVATE_KEY
) -> subprocess.CompletedProcess[str]:
    (tmp_path / "bundle.tar.gz").write_bytes(bundle)
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    (tmp_path / "key.pem").write_bytes(public)
    (tmp_path / "capabilities.json").write_bytes(CAPABILITIES)
    return _opa(
        opa,
        "build",
        "--bundle",
        str(tmp_path / "bundle.tar.gz"),
        "--verification-key",
        str(tmp_path / "key.pem"),
        "--signing-alg",
        "ES256",
        "--capabilities",
        str(tmp_path / "capabilities.json"),
        "-o",
        str(tmp_path / "discarded.tar.gz"),
        *extra,
    )


def test_opa_verifies_a_genuine_bundle_under_its_scope(opa: Path, tmp_path: Path) -> None:
    verified = _opa_verify(opa, tmp_path, TARBALL, "--scope", BUNDLE_SIGNING_SCOPE)
    assert verified.returncode == 0, verified.stdout + verified.stderr


def test_a_verified_bundle_evaluates_as_its_modules_do(opa: Path, tmp_path: Path) -> None:
    assert _opa_verify(opa, tmp_path, TARBALL, "--scope", BUNDLE_SIGNING_SCOPE).returncode == 0
    assertion_id = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    context = json.loads((VECTORS / "contexts" / "iac" / "plan_resource.json").read_text(encoding="utf-8"))
    context["evaluation"]["assertion"]["id"] = assertion_id
    evaluated = _opa(
        opa,
        "eval",
        "--format",
        "json",
        "--strict-builtin-errors",
        "--capabilities",
        str(tmp_path / "capabilities.json"),
        "--bundle",
        str(tmp_path / "bundle.tar.gz"),
        "--stdin-input",
        f"data.{package_of(assertion_id)}.evaluate",
        stdin=json.dumps(context),
    )
    assert evaluated.returncode == 0, evaluated.stdout + evaluated.stderr
    assert json.loads(evaluated.stdout)["result"][0]["expressions"][0]["value"][0]["status"] == "pass"


def _changed_manifest() -> dict[str, bytes]:
    files = signed_files()
    return {**files, MANIFEST: files[MANIFEST].replace(BUNDLE.content_digest.encode(), b"sha256:" + b"0" * 64)}


@pytest.mark.parametrize(
    ("files", "extra", "reason"),
    [
        (changed_module(), ("--scope", BUNDLE_SIGNING_SCOPE), "digest mismatch"),
        (_changed_manifest(), ("--scope", BUNDLE_SIGNING_SCOPE), "digest mismatch"),
        (
            {**signed_files(), "extra.rego": b"package extra\n\nallow := true\n"},
            ("--scope", BUNDLE_SIGNING_SCOPE),
            "not included",
        ),
        (signed_files(), (), "scope mismatch"),
        (signed_files(), ("--scope", "another-scope"), "scope mismatch"),
    ],
    ids=["a changed module", "a changed manifest", "an extra unsigned file", "no scope asked", "another scope"],
)
def test_opa_refuses_a_bundle_that_is_not_what_was_signed(
    opa: Path, tmp_path: Path, files: dict[str, bytes], extra: tuple[str, ...], reason: str
) -> None:
    refused = _opa_verify(opa, tmp_path, tarball(files), *extra)
    assert refused.returncode != 0 and reason in refused.stdout + refused.stderr


def test_opa_refuses_a_bundle_under_another_key(opa: Path, tmp_path: Path) -> None:
    refused = _opa_verify(
        opa, tmp_path, TARBALL, "--scope", BUNDLE_SIGNING_SCOPE, key=ec.generate_private_key(ec.SECP256R1())
    )
    assert refused.returncode != 0 and "invalid ECDSA signature" in refused.stdout + refused.stderr


def test_a_signers_high_s_signature_is_written_in_its_low_s_form() -> None:
    """``s`` and ``order - s`` both verify, so the descriptor holds the low one and one signing gives one digest."""
    assert normalized_signature(high_s_signature(SIGNATURE)) == normalized_signature(SIGNATURE) == SIGNATURE
    assert descriptor(BUNDLE, key_id=KEY_ID, signature=high_s_signature(SIGNATURE)) == DESCRIPTOR


def test_the_file_of_signatures_refuses_a_high_s_signature() -> None:
    with pytest.raises(BundleError, match="low-S form"):
        signatures_file(SIGNED, high_s_signature(SIGNATURE))


@pytest.mark.parametrize(
    "signature",
    [
        bytes(32) + SIGNATURE[32:],
        SIGNATURE[:32] + bytes(32),
        SIGNATURE[:32] + P256_ORDER.to_bytes(32, "big"),
        b"\xff" * 32 + SIGNATURE[32:],
    ],
    ids=["r is zero", "s is zero", "s is the curve order", "r above the curve order"],
)
def test_a_signature_outside_the_curve_is_refused_before_it_is_written(signature: bytes) -> None:
    with pytest.raises(SignatureError, match="between 0 and the curve order"):
        normalized_signature(signature)
    with pytest.raises(BundleError, match="between 0 and the curve order"):
        signatures_file(SIGNED, signature)
