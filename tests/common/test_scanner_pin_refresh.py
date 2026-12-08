"""The scanner pin's refresh checks each signed program's signer bindings and its waiting period, with no network."""

from __future__ import annotations

import argparse
import base64
import hashlib
import importlib.util
import json
import sys
from datetime import UTC, datetime, timedelta
from types import ModuleType

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from iltero_schemas.scanners.common import pin
from iltero_schemas.scanners.common.pin import SCANNER_PIN
from tests.conftest import ROOT

SCRIPTS = ROOT / "scripts"


def _load(script: str) -> ModuleType:
    # A script imports its sibling modules, as Python does for a script it runs.
    if str(SCRIPTS) not in sys.path:
        sys.path.insert(0, str(SCRIPTS))
    spec = importlib.util.spec_from_file_location(script.removesuffix(".py"), SCRIPTS / script)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


signatures = _load("scanner_pin_signatures.py")
refresh_scanner_pin = _load("refresh_scanner_pin.py")
NOW = datetime(2026, 11, 25, 12, tzinfo=UTC)


def test_the_signer_bindings_the_pin_records_are_the_ones_the_kept_bundle_s_certificate_states() -> None:
    for release in SCANNER_PIN.programs.values():
        signature = release.signature
        stated = signatures.certificate_bindings(pin._file(signature.bundle_file))
        recorded = {field: getattr(signature, field) for field in stated}
        assert stated == recorded


def test_the_pin_records_every_binding_the_refresh_requires_of_each_signed_program() -> None:
    for tool, release in SCANNER_PIN.programs.items():
        expected = signatures.SIGNED_PROGRAMS[tool].bindings(release.release_tag, release.release_commit)
        assert {field: getattr(release.signature, field) for field in expected} == expected


def test_each_signed_program_is_bound_to_its_repository_ref_trigger_and_token_subject() -> None:
    grype = signatures.SIGNED_PROGRAMS["grype"].bindings("v0.122.1", "8f3ddeddc4a4ed6314248aaf0a7c510f98db8882")
    assert grype == {
        "certificate_identity": "https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main",
        "certificate_oidc_issuer": "https://token.actions.githubusercontent.com",
        "source_repository": "https://github.com/anchore/grype",
        "source_repository_id": "267054247",
        "source_repository_owner_id": "16208487",
        "source_repository_ref": "refs/heads/main",
        "source_commit": "8f3ddeddc4a4ed6314248aaf0a7c510f98db8882",
        "build_signer_digest": "8f3ddeddc4a4ed6314248aaf0a7c510f98db8882",
        "workflow_trigger": "workflow_dispatch",
        "runner_environment": "github-hosted",
        "token_subject": "repo:anchore/grype:environment:release",
    }
    trivy = signatures.SIGNED_PROGRAMS["trivy"].bindings("v0.76.2", "3" * 40)
    assert trivy["source_repository_ref"] == "refs/tags/v0.76.2" and trivy["workflow_trigger"] == "push"
    assert set(signatures.CERTIFICATE_EXTENSIONS) | {"certificate_identity"} == set(grype)


def test_a_certificate_that_states_another_binding_is_refused() -> None:
    release = SCANNER_PIN.programs["trivy"]
    stated = signatures.certificate_bindings(pin._file(release.signature.bundle_file))
    expected = signatures.SIGNED_PROGRAMS["trivy"].bindings(release.release_tag, release.release_commit)
    assert signatures.binding_differences(stated, expected) == []
    other_commit = signatures.SIGNED_PROGRAMS["trivy"].bindings(release.release_tag, "0" * 40)
    assert signatures.binding_differences(stated, other_commit) == [
        f"the certificate states source_commit {release.release_commit!r}, not {'0' * 40!r}",
        f"the certificate states build_signer_digest {release.release_commit!r}, not {'0' * 40!r}",
    ]
    grype_rules = signatures.SIGNED_PROGRAMS["grype"].bindings(release.release_tag, release.release_commit)
    assert any("workflow_trigger" in difference for difference in signatures.binding_differences(stated, grype_rules))


def test_a_bundle_whose_certificate_does_not_state_a_binding_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = pin._file(SCANNER_PIN.programs["trivy"].signature.bundle_file)
    missing = {**signatures.CERTIFICATE_EXTENSIONS, "token_subject": "1.3.6.1.4.1.57264.1.99"}
    monkeypatch.setattr(signatures, "CERTIFICATE_EXTENSIONS", missing)
    with pytest.raises(SystemExit, match="the certificate does not state its token_subject"):
        signatures.certificate_bindings(bundle)


@pytest.mark.parametrize(
    ("age", "reason", "problem"),
    [
        (timedelta(days=14), None, None),
        (timedelta(days=30), None, None),
        (timedelta(days=14) - timedelta(seconds=1), None, "is younger than the 14-day waiting period"),
        (timedelta(days=7), None, "is younger than the 14-day waiting period"),
        (timedelta(days=7), "a fix for a vulnerability in the scanner itself", None),
        (timedelta(days=7), "  ", "a release pinned early gives the reason"),
    ],
    ids=["14 days", "30 days", "a second short", "7 days", "7 days with a reason", "a blank reason"],
)
def test_a_release_younger_than_14_days_is_refused_unless_a_reason_is_given(
    age: timedelta, reason: str | None, problem: str | None
) -> None:
    found = signatures.waiting_period_problem(NOW - age, NOW, reason)
    if problem is None:
        assert found is None
    else:
        assert found is not None and problem in found


def test_each_program_is_named_once_and_each_reason_names_one_of_them() -> None:
    named = ["trivy=0.76.2", "grype=0.122.1"]
    pinned = refresh_scanner_pin.pinned_times([], NOW)
    reasons = refresh_scanner_pin.early_reasons(["grype=a reason"], named)
    requests = refresh_scanner_pin.program_requests(named, reasons, pinned)
    assert [(r.tool, r.version, r.pinned_at, r.pinned_early_reason) for r in requests] == [
        ("grype", "0.122.1", NOW, "a reason"),
        ("trivy", "0.76.2", NOW, None),
    ]
    for programs, given in (
        (["trivy=0.76.2", "trivy=0.76.3"], []),
        (["semgrep=1.0"], []),
        (["trivy"], []),
        (["trivy=0.76.2"], ["grype=a reason"]),
    ):
        with pytest.raises(SystemExit):
            refresh_scanner_pin.program_requests(programs, refresh_scanner_pin.early_reasons(given, programs), pinned)


def test_a_release_left_unchanged_keeps_the_time_it_was_pinned_at() -> None:
    pinned = refresh_scanner_pin.pinned_times(["trivy=2026-11-19T14:59:52Z"], NOW)
    assert pinned["trivy"] == datetime(2026, 11, 19, 14, 59, 52, tzinfo=UTC)
    assert pinned["grype"] == NOW
    with pytest.raises(argparse.ArgumentTypeError, match="must name its time zone"):
        refresh_scanner_pin.pinned_times(["trivy=2026-11-19T14:59:52"], NOW)


def test_each_python_package_is_named_with_its_cut_off() -> None:
    pinned = refresh_scanner_pin.pinned_times([], NOW)
    requests = refresh_scanner_pin.python_package_requests(["checkov=3.4.3@2026-11-05T00:00:00Z"], pinned)
    assert [(r.tool, r.version, r.resolved_before.day, r.pinned_at) for r in requests] == [("checkov", "3.4.3", 5, NOW)]
    for packages in (["checkov=3.4.3"], ["semgrep=1.0@2026-11-05T00:00:00Z"], ["checkov=1@2026-11-05T00:00:00"]):
        with pytest.raises((SystemExit, argparse.ArgumentTypeError)):
            refresh_scanner_pin.python_package_requests(packages, pinned)


def test_the_kept_bundle_signs_the_kept_checksums_file_with_its_certificate_s_key() -> None:
    for release in SCANNER_PIN.programs.values():
        bundle = json.loads(pin._file(release.signature.bundle_file))
        checksums = pin._file(release.checksums_file)
        signed = bundle["messageSignature"]
        assert base64.b64decode(signed["messageDigest"]["digest"]) == hashlib.sha256(checksums).digest()
        certificate = x509.load_der_x509_certificate(
            base64.b64decode(bundle["verificationMaterial"]["certificate"]["rawBytes"])
        )
        key = certificate.public_key()
        assert isinstance(key, ec.EllipticCurvePublicKey)
        signature = base64.b64decode(signed["signature"])
        key.verify(signature, checksums, ec.ECDSA(hashes.SHA256()))
        with pytest.raises(InvalidSignature):
            key.verify(signature, checksums + b"\n", ec.ECDSA(hashes.SHA256()))
