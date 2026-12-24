"""The OPA pin is data every consumer trusts; these tests keep it well-formed."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from importlib import resources
from typing import Any

import pytest

from iltero_schemas.opa import OPA_RELEASE_PIN, OpaBinary, platform_key
from iltero_schemas.opa.pin import parse_opa_pin

RAW: dict[str, Any] = json.loads(resources.files("iltero_schemas.opa").joinpath("PIN.json").read_text("utf-8"))

_PLATFORMS = {"linux-x86_64", "linux-aarch64", "darwin-x86_64", "darwin-aarch64", "windows-x86_64"}


def test_pin_names_one_release() -> None:
    assert OPA_RELEASE_PIN.release_tag == f"v{OPA_RELEASE_PIN.version}"


def _pin_with(**fields: Any) -> dict[str, Any]:
    return {**copy.deepcopy(RAW), **fields}


def test_a_release_pinned_early_records_the_reason_and_one_with_no_reason_waits_to_the_second() -> None:
    published = "2026-12-01T10:00:00Z"
    early = _pin_with(published_at=published, pinned_at="2026-12-02T10:00:00Z", pinned_early_reason="a fix")
    assert parse_opa_pin(early).pinned_early_reason == "a fix"
    waited = _pin_with(published_at=published, pinned_at="2026-12-15T10:00:00Z", pinned_early_reason=None)
    assert parse_opa_pin(waited).pinned_early_reason is None
    a_second_short = _pin_with(published_at=published, pinned_at="2026-12-15T09:59:59Z", pinned_early_reason=None)
    with pytest.raises(ValueError, match="less than 14 days before pinned_at, and no reason is recorded"):
        parse_opa_pin(a_second_short)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (lambda raw: raw.pop("pinned_early_reason"), "the OPA pin holds exactly"),
        (lambda raw: raw.update(pinned_early_reason=""), "pinned_early_reason is a string, not empty"),
        (lambda raw: raw.update(published_at="2026-12-09"), "published_at is a UTC time"),
        (lambda raw: raw.update(pinned_at="2026-12-09"), "pinned_at is a UTC time"),
        (lambda raw: raw.update(binaries=[]), "names the binary of at least one platform"),
        (lambda raw: raw.update(binaries={}), "names the binary of at least one platform"),
        (lambda raw: raw["binaries"]["linux-x86_64"].update(sha256="0"), "sha256 is not 64 lowercase hex"),
        (lambda raw: raw["binaries"]["linux-x86_64"].pop("asset"), "binaries.linux-x86_64 holds exactly"),
    ],
    ids=[
        "no pinned early reason field",
        "an empty pinned early reason",
        "a publication time that is not a UTC time, though a reason is recorded",
        "a pinned time that is not a UTC time",
        "binaries that are not an object",
        "no binary",
        "a digest that is not one",
        "a binary with no asset name",
    ],
)
def test_an_opa_pin_that_is_not_well_formed_is_refused(change: Callable[[dict[str, Any]], Any], message: str) -> None:
    raw = _pin_with(pinned_early_reason="a fix")
    change(raw)
    with pytest.raises(ValueError, match=message):
        parse_opa_pin(raw)


def test_every_supported_platform_is_pinned() -> None:
    assert set(OPA_RELEASE_PIN.binaries) == _PLATFORMS
    for key, binary in OPA_RELEASE_PIN.binaries.items():
        assert isinstance(binary, OpaBinary)
        assert binary.platform == key
        assert len(binary.sha256) == 64


def test_digests_are_distinct_per_asset() -> None:
    """Two different assets never share a digest; two names for one binary may."""
    by_digest: dict[str, set[str]] = {}
    for binary in OPA_RELEASE_PIN.binaries.values():
        by_digest.setdefault(binary.sha256, set()).add(binary.asset)
    for assets in by_digest.values():
        stems = {asset.replace("_static", "") for asset in assets}
        assert len(stems) == 1


def test_pin_is_immutable() -> None:
    with pytest.raises(TypeError):
        OPA_RELEASE_PIN.binaries["linux-x86_64"] = OpaBinary("x", "y", "0" * 64)  # type: ignore[index]


@pytest.mark.parametrize(
    ("system", "machine", "expected"),
    [
        ("Linux", "x86_64", "linux-x86_64"),
        ("Linux", "aarch64", "linux-aarch64"),
        ("Darwin", "arm64", "darwin-aarch64"),
        ("Darwin", "x86_64", "darwin-x86_64"),
        ("Windows", "AMD64", "windows-x86_64"),
    ],
)
def test_platform_key(system: str, machine: str, expected: str) -> None:
    assert platform_key(system, machine) == expected


@pytest.mark.parametrize(("system", "machine"), [("FreeBSD", "x86_64"), ("Windows", "ARM64"), ("Linux", "mips")])
def test_unsupported_host_is_refused(system: str, machine: str) -> None:
    with pytest.raises(KeyError):
        platform_key(system, machine)
