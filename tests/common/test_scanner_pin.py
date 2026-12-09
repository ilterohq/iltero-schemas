"""The scanner pin holds: each release is the one its kept files give, and the loader refuses what breaks it."""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable
from datetime import datetime, timedelta
from typing import Any

import pytest

from iltero_schemas import pin_values
from iltero_schemas.models.common.scanners import SCANNER_TOOLS
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.opa.pin import OPA_RELEASE_PIN
from iltero_schemas.scanners.common import pin, python_packages
from iltero_schemas.scanners.common.pin import SCANNER_PIN, parse_scanner_pin

RAW: dict[str, Any] = strict_json(pin._file("PIN.json"), "PIN.json")
CHECKOV: dict[str, Any] = RAW["python_packages"]["checkov"]
CHECKOV_RELEASE = SCANNER_PIN.python_packages["checkov"]
PYTHON_VERSIONS = ("cp311", "cp312", "cp313", "cp314")
# A signed program's release as the pin would hold one more, here Grype's, built in memory: its checksums file and its
# bundle are files of its own, so nothing here reads a release the pin does not hold.
GRYPE_COMMIT = "8f3ddeddc4a4ed6314248aaf0a7c510f98db8882"
GRYPE_CHECKSUMS = f"{'1' * 64}  grype_0.122.1_linux_amd64.tar.gz\n".encode()
GRYPE_BUNDLE = json.dumps({"verificationMaterial": {"tlogEntries": [{"logIndex": "3970731808"}]}}).encode()
GRYPE: dict[str, Any] = {
    "version": "0.122.1",
    "release_tag": "v0.122.1",
    "release_commit": GRYPE_COMMIT,
    "published_at": "2026-11-18T14:12:41Z",
    "pinned_at": "2026-12-02T14:12:41Z",
    "pinned_early_reason": None,
    "download_url": "https://github.com/anchore/grype/releases/download/v0.122.1",
    "checksums_file": "grype_0.122.1_checksums.txt",
    "signature": {
        "bundle_file": "grype_0.122.1_checksums.txt.sigstore.json",
        "certificate_identity": "https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main",
        "certificate_oidc_issuer": "https://token.actions.githubusercontent.com",
        "source_repository": "https://github.com/anchore/grype",
        "source_repository_id": "267054247",
        "source_repository_owner_id": "16208487",
        "source_repository_ref": "refs/heads/main",
        "source_commit": GRYPE_COMMIT,
        "build_signer_digest": GRYPE_COMMIT,
        "workflow_trigger": "workflow_dispatch",
        "runner_environment": "github-hosted",
        "token_subject": "repo:anchore/grype:environment:release",
        "transparency_log_index": 3970731808,
    },
    "platforms": {
        "linux-x86_64": {
            "archive": "grype_0.122.1_linux_amd64.tar.gz",
            "archive_format": "tar.gz",
            "archive_sha256": "1" * 64,
            "archive_size_bytes": 1,
            "program": "grype",
            "program_sha256": "2" * 64,
            "program_size_bytes": 1,
        }
    },
}


def _read_with_grype(name: str) -> bytes:
    held = {GRYPE["checksums_file"]: GRYPE_CHECKSUMS, GRYPE["signature"]["bundle_file"]: GRYPE_BUNDLE}
    return held[name] if name in held else pin._file(name)


def _pin_with(grype: dict[str, Any], read: Callable[[str], bytes] = _read_with_grype) -> pin.ScannerPin:
    raw = copy.deepcopy(RAW)
    raw["programs"]["grype"] = grype
    return parse_scanner_pin(raw, read)


def _grype_with(change: Callable[[dict[str, Any]], None]) -> dict[str, Any]:
    grype = copy.deepcopy(GRYPE)
    change(grype)
    return grype


def test_every_signed_program_is_pinned_for_every_platform_the_policy_evaluator_is() -> None:
    for release in SCANNER_PIN.programs.values():
        assert set(release.platforms) == set(OPA_RELEASE_PIN.binaries)


def test_each_archive_is_the_one_the_kept_signed_checksums_file_gives() -> None:
    for tool, release in SCANNER_PIN.programs.items():
        signed = pin._file(release.checksums_file).decode("utf-8")
        for program in release.platforms.values():
            assert f"{program.archive_sha256}  {program.archive}" in signed.splitlines()
            assert program.archive_format in pin.ARCHIVE_FORMATS
            assert program.program == (f"{tool}.exe" if program.platform.startswith("windows") else tool)


def test_each_release_tag_names_its_version_and_its_commit() -> None:
    for release in SCANNER_PIN.programs.values():
        assert release.release_tag == f"v{release.version}" and len(release.release_commit) == 40
        assert release.signature.source_commit == release.signature.build_signer_digest == release.release_commit


def test_checkov_is_locked_for_every_platform_and_python_version_the_iltero_cli_supports() -> None:
    covered = {(lock.platform, lock.python_version) for lock in CHECKOV_RELEASE.locks}
    assert covered == {(platform, python) for platform in OPA_RELEASE_PIN.binaries for python in PYTHON_VERSIONS}
    for arch in ("aarch64", "x86_64"):
        linux = {lock.wheel_platform for lock in CHECKOV_RELEASE.locks if lock.platform == f"linux-{arch}"}
        assert linux == {f"manylinux_2_17_{arch}", f"manylinux_2_28_{arch}", f"musllinux_1_2_{arch}"}


def test_each_checkov_lock_names_the_pinned_release_and_only_wheels() -> None:
    for lock in CHECKOV_RELEASE.locks:
        lines = pin._file(lock.file).decode("utf-8").splitlines()
        assert (
            f"checkov=={CHECKOV_RELEASE.version} --hash=sha256:{CHECKOV_RELEASE.wheel_sha256}  # "
            + (CHECKOV_RELEASE.wheel_file)
            in lines
        )
        assert all(line.endswith(".whl") for line in lines)


def test_the_digests_an_evaluation_may_name_are_the_program_or_the_locks_of_its_target() -> None:
    linux = SCANNER_PIN.digests("checkov", "linux-x86_64", "cp312")
    assert len(linux) == 2  # the glibc and the musl lock
    assert SCANNER_PIN.digests("checkov", "linux-x86_64", None) == frozenset()
    assert SCANNER_PIN.digests("trivy", "darwin-aarch64", None) == {
        SCANNER_PIN.programs["trivy"].platforms["darwin-aarch64"].program_sha256
    }


def test_a_signed_program_the_pin_holds_is_looked_up_like_every_other() -> None:
    with_grype = _pin_with(GRYPE)
    assert with_grype.tools == frozenset({"checkov", "grype", "trivy"})
    assert with_grype.version("grype") == "0.122.1"
    assert with_grype.digests("grype", "linux-x86_64", None) == {"2" * 64}
    assert with_grype.digests("grype", "darwin-aarch64", None) == frozenset()
    assert with_grype.programs["grype"].signature.workflow_trigger == "workflow_dispatch"


def test_a_scanner_the_pin_holds_no_release_of_is_a_key_error() -> None:
    for tool in SCANNER_PIN.tools:
        assert SCANNER_PIN.version(tool)
    with pytest.raises(KeyError, match="no release of semgrep is pinned"):
        SCANNER_PIN.version("semgrep")
    with pytest.raises(KeyError, match="no release of semgrep is pinned"):
        SCANNER_PIN.digests("semgrep", "linux-x86_64", None)


def test_every_release_pinned_with_no_reason_was_published_14_days_before_it_was_pinned() -> None:
    def moment(text: str) -> datetime:
        return datetime.fromisoformat(text.replace("Z", "+00:00"))

    for release in SCANNER_PIN.programs.values():
        if release.pinned_early_reason is None:
            assert moment(release.published_at) + timedelta(days=14) <= moment(release.pinned_at)
    checkov = CHECKOV_RELEASE
    assert moment(checkov.published_at) + timedelta(days=14) <= moment(checkov.pinned_at)
    assert moment(checkov.resolved_before) + timedelta(days=14) <= moment(checkov.pinned_at)
    assert pin_values.WAITING_PERIOD == timedelta(days=14)


def test_a_release_pinned_early_records_the_reason_and_one_with_no_reason_waits_to_the_second() -> None:
    reason = "a fix for a vulnerability the scanner itself had"
    early = _grype_with(lambda grype: grype.update(pinned_at="2026-11-25T00:00:00Z", pinned_early_reason=reason))
    assert _pin_with(early).programs["grype"].pinned_early_reason == reason
    assert _pin_with(GRYPE).programs["grype"].pinned_at == "2026-12-02T14:12:41Z"
    a_second_short = _grype_with(lambda grype: grype.update(pinned_at="2026-12-02T14:12:40Z"))
    with pytest.raises(ValueError, match="less than 14 days before pinned_at, and no reason is recorded"):
        _pin_with(a_second_short)


def test_a_python_package_release_or_cut_off_less_than_14_days_before_it_was_pinned_is_refused() -> None:
    pinned_at = datetime.fromisoformat(CHECKOV["pinned_at"].replace("Z", "+00:00"))
    one_day_before = (pinned_at - timedelta(days=1)).isoformat().replace("+00:00", "Z")
    for field in ("published_at", "resolved_before"):
        raw = copy.deepcopy(CHECKOV)
        raw[field] = one_day_before
        with pytest.raises(ValueError, match=f"checkov.{field} is less than 14 days before pinned_at"):
            python_packages.parse_python_package_release("checkov", raw, pin._file)


def test_a_signature_bundle_that_is_not_a_sigstore_bundle_is_refused() -> None:
    for bundle in (b"not json", b"{}", json.dumps({"verificationMaterial": {"tlogEntries": []}}).encode()):

        def read(name: str, bundle: bytes = bundle) -> bytes:
            return bundle if name == GRYPE["signature"]["bundle_file"] else _read_with_grype(name)

        with pytest.raises(ValueError, match="is not a Sigstore bundle with a transparency log entry"):
            _pin_with(GRYPE, read)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (
            lambda g: g["platforms"]["linux-x86_64"].update(archive_sha256="0" * 64),
            "not the digest the signed checksums",
        ),
        (lambda g: g["platforms"]["linux-x86_64"].update(archive_format="rar"), "archive_format is not one of"),
        (lambda g: g["platforms"]["linux-x86_64"].pop("program"), "holds exactly"),
        (lambda g: g.update(platforms={}), "names the program of at least one platform"),
        (lambda g: g.pop("pinned_early_reason"), "holds exactly"),
        (lambda g: g.update(pinned_early_reason=""), "pinned_early_reason is a string, not empty"),
        (lambda g: g.update(pinned_at="2026-12-02"), "pinned_at is a UTC time"),
        (lambda g: g.update(release_commit="main"), "release_commit is a commit id"),
        (lambda g: g["signature"].pop("token_subject"), "holds exactly"),
        (lambda g: g["signature"].update(runner_environment=""), "runner_environment is a string, not empty"),
        (lambda g: g["signature"].update(source_repository_id="anchore"), "the numeric id the certificate states"),
        (lambda g: g["signature"].update(source_commit="0" * 40), "the commit the release tag names"),
        (lambda g: g["signature"].update(build_signer_digest="0" * 40), "the commit the release tag names"),
        (
            lambda g: g["signature"].update(source_repository="https://github.com/someone/grype"),
            "a workflow of the source repository at the source ref",
        ),
        (
            lambda g: g["signature"].update(source_repository_ref="refs/tags/v0.122.1"),
            "a workflow of the source repository at the source ref",
        ),
        (lambda g: g["signature"].update(transparency_log_index=1), "not the one the kept bundle gives"),
        (lambda g: g["signature"].update(transparency_log_index=True), "a whole number, not negative"),
    ],
    ids=[
        "an archive the signed checksums do not give",
        "an archive format no release ships",
        "a platform field missing",
        "no platform",
        "no pinned early reason field",
        "an empty pinned early reason",
        "a pinned time that is not a UTC time",
        "a release commit that is not a commit id",
        "a signer binding missing",
        "an empty signer binding",
        "a repository id that is not numeric",
        "a source commit that is not the tag's",
        "a signing workflow digest that is not the tag's commit",
        "an identity of another repository",
        "an identity at another ref",
        "a log index the kept bundle does not give",
        "a log index that is not a number",
    ],
)
def test_a_signed_program_release_that_breaks_a_rule_is_refused(
    change: Callable[[dict[str, Any]], None], message: str
) -> None:
    with pytest.raises(ValueError, match=message):
        _pin_with(_grype_with(change))


def test_a_pin_that_pins_a_scanner_no_change_type_may_name_or_checkov_as_a_signed_program_is_refused() -> None:
    with pytest.raises(ValueError, match=r"pins only scanners some change type may name, .* not \['semgrep'\]"):
        parse_scanner_pin({**RAW, "programs": {**RAW["programs"], "semgrep": GRYPE}}, _read_with_grype)
    with pytest.raises(ValueError, match="programs holds none of them"):
        parse_scanner_pin({**RAW, "programs": {**RAW["programs"], "checkov": GRYPE}}, _read_with_grype)
    with pytest.raises(ValueError, match="python_packages holds the scanners installed as Python packages"):
        parse_scanner_pin({**RAW, "python_packages": {"grype": CHECKOV}}, _read_with_grype)
    with pytest.raises(ValueError, match="the pin holds exactly"):
        parse_scanner_pin({"programs": RAW["programs"]}, _read_with_grype)
    with pytest.raises(ValueError, match="the pin holds exactly"):
        parse_scanner_pin({"programs": RAW["programs"], "checkov": CHECKOV}, _read_with_grype)
    assert set(_pin_with(GRYPE).tools) <= set(SCANNER_TOOLS)


def test_a_lock_whose_file_is_not_the_one_its_digest_names_is_refused() -> None:
    entry = {**CHECKOV["locks"][0], "sha256": "0" * 64}
    with pytest.raises(ValueError, match="the file's digest is not the one the pin gives"):
        python_packages._lock("checkov", CHECKOV, entry, pin._file)


def test_a_lock_naming_a_source_distribution_or_unsorted_lines_is_refused() -> None:
    entry = CHECKOV["locks"][0]
    lines = pin._file(entry["file"]).decode("utf-8").splitlines()
    for changed in (
        [*lines[:-1], lines[-1].replace(".whl", ".tar.gz")],
        list(reversed(lines)),
    ):
        data = "".join(f"{line}\n" for line in changed).encode("utf-8")

        def read(_name: str, data: bytes = data) -> bytes:
            return data

        with pytest.raises(ValueError, match="one wheel per package, a line each, sorted"):
            python_packages._lock("checkov", CHECKOV, {**entry, "sha256": hashlib.sha256(data).hexdigest()}, read)


def test_a_target_locked_twice_is_refused() -> None:
    raw = copy.deepcopy(CHECKOV)
    raw["locks"].append(raw["locks"][0])
    with pytest.raises(ValueError, match="names each platform, wheel platform and Python version once"):
        python_packages.parse_python_package_release("checkov", raw, pin._file)


def test_a_digest_that_is_not_64_lowercase_hex_characters_is_refused() -> None:
    raw = copy.deepcopy(CHECKOV)
    raw["wheel"]["sha256"] = "A" * 64
    with pytest.raises(ValueError, match="is not 64 lowercase hex characters"):
        python_packages.parse_python_package_release("checkov", raw, pin._file)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"python_version": "cp313"}, "the file is named for its release, wheel platform and Python version"),
        ({"platform": "linux-x86_64"}, "the wheel platform is not one of its platform's architecture"),
        ({"platform": "linux-s390x"}, "the wheel platform is not one of its platform's architecture"),
    ],
    ids=["file_names_another_target", "another_architecture", "unknown_architecture"],
)
def test_a_lock_whose_fields_do_not_match_its_file_or_platform_is_refused(change: dict[str, str], message: str) -> None:
    entry = next(lock for lock in CHECKOV["locks"] if lock["wheel_platform"] == "musllinux_1_2_aarch64")
    with pytest.raises(ValueError, match=message):
        python_packages._lock("checkov", CHECKOV, {**entry, **change}, pin._file)


def test_a_lock_naming_a_python_version_that_is_not_an_interpreter_tag_is_refused() -> None:
    entry = {**CHECKOV["locks"][0], "python_version": "3.12"}
    entry["file"] = f"locks/checkov-{CHECKOV['version']}-{entry['wheel_platform']}-3.12.txt"
    with pytest.raises(ValueError, match="python_version is an interpreter tag"):
        python_packages._lock("checkov", CHECKOV, entry, pin._file)


def test_a_checksums_file_with_a_malformed_or_repeated_line_is_refused() -> None:
    line = f"{'a' * 64}  trivy.tar.gz"
    for text in (f"{line}\n{line}\n", "not a digest  trivy.tar.gz\n"):
        with pytest.raises(ValueError, match="each line is a digest, two spaces and a file named once"):
            pin._checksums(text.encode("utf-8"), "checksums.txt")


def _checkov_with(change: Callable[[dict[str, Any]], None]) -> python_packages.PythonPackageRelease:
    raw = copy.deepcopy(CHECKOV)
    change(raw)
    return python_packages.parse_python_package_release("checkov", raw, pin._file)


def test_a_python_package_release_pinned_early_is_refused_and_its_pin_has_no_early_reason_field() -> None:
    with pytest.raises(ValueError, match="checkov.published_at is less than 14 days before pinned_at"):
        _checkov_with(lambda raw: raw.update(published_at="2026-11-18T14:59:52Z"))
    with pytest.raises(ValueError, match="checkov.resolved_before is less than 14 days before pinned_at"):
        _checkov_with(lambda raw: raw.update(resolved_before="2026-11-18T14:59:52Z"))
    with pytest.raises(ValueError, match="holds exactly"):
        _checkov_with(lambda raw: raw.update(pinned_early_reason="a reason"))


def _lock_file_with(change: Callable[[list[str]], list[str]]) -> tuple[dict[str, Any], Callable[[str], bytes]]:
    entry = CHECKOV["locks"][0]
    lines = change(pin._file(entry["file"]).decode("utf-8").splitlines())
    data = "".join(f"{line}\n" for line in lines).encode("utf-8")
    return {**entry, "sha256": hashlib.sha256(data).hexdigest()}, lambda _name: data


def test_a_lock_names_the_scanner_at_its_version_with_the_release_wheels_digest() -> None:
    own = f"checkov=={CHECKOV['version']} --hash=sha256:{CHECKOV['wheel']['sha256']}  # {CHECKOV['wheel']['file']}"
    assert own in pin._file(CHECKOV["locks"][0]["file"]).decode("utf-8").splitlines()
    others: list[Callable[[list[str]], list[str]]] = [
        lambda lines: [line for line in lines if not line.startswith("checkov==")],
        lambda lines: [line.replace(CHECKOV["wheel"]["sha256"], "0" * 64) for line in lines],
    ]
    for change in others:
        entry, read = _lock_file_with(change)
        with pytest.raises(ValueError, match="a lock names checkov==3.4.3 with the release wheel's digest"):
            python_packages._lock("checkov", CHECKOV, entry, read)


def test_the_pin_holds_releases_of_scanners_a_change_type_may_name_only() -> None:
    with pytest.raises(ValueError, match="pins only scanners some change type may name"):
        parse_scanner_pin({**RAW, "programs": {"semgrep": RAW["programs"]["trivy"]}}, pin._file)
