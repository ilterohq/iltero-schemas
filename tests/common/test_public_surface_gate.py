"""Every rule of the public-surface gate refuses the thing it names.

Each case builds a throwaway repository holding the gate, its allowlist and
one file, commits it and runs the gate with a made-up private pattern set,
so the real private vocabulary is never written here. The few generic
offending strings are assembled at run time so this file itself passes the
gate.
"""

from __future__ import annotations

import base64
import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from tests.conftest import ROOT

GATE = ROOT / "scripts" / "check-public-surface.sh"
UNPACKER = ROOT / "scripts" / "public_surface_archives.py"
ALLOWLIST = ROOT / "scripts" / "public-surface-allowlist.txt"
CLEAN = "src/iltero_schemas/__init__.py"
# Assembled so that this file passes the gate it tests.
USERS = "/Use" + "rs/"
HOME = "/ho" + "me/"
# A placeholder ARN and account id, assembled for the same reason.
ACCOUNT = "1111" + "2222" + "3333"
ARN = "arn:" + "aws:s3:::placeholder-bucket"
# How every signature made with the test key of the sample bundles starts: its header, then the start of its payload.
TEST_KEY_SIGNATURE_START = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImRldi1zaWduaW5nLWtleS12ZWN0b3JzIiwidHlwIjoiSldUIn0.eyJ"
# A private vocabulary for the throwaway repository only.
PRIVATE = "# test\nsecret_garden\nProject Nightjar\n"

pytestmark = pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None, reason="needs bash")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "scripts").mkdir(parents=True)
    (repo / "src" / "iltero_schemas").mkdir(parents=True)
    shutil.copy(GATE, repo / "scripts" / GATE.name)
    shutil.copy(UNPACKER, repo / "scripts" / UNPACKER.name)
    (repo / "scripts" / ALLOWLIST.name).write_text(f"# test constants\n{USERS}alice\n", encoding="utf-8")
    (repo / CLEAN).write_text(f'HOME = "{USERS}alice"\n', encoding="utf-8")
    _git(repo, "init", "-q")
    return repo


def _gate(repo: Path, dist: Path | None = None, **env: str) -> subprocess.CompletedProcess[str]:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "x", "--allow-empty")
    return _run_gate(repo, dist, **env)


def _run_gate(repo: Path, dist: Path | None = None, **env: str) -> subprocess.CompletedProcess[str]:
    argv = ["bash", "scripts/check-public-surface.sh", *([str(dist)] if dist else [])]
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("PUBLIC_SURFACE_", "GITHUB_"))}
    clean.setdefault("PUBLIC_SURFACE_PRIVATE_PATTERNS", PRIVATE)
    return subprocess.run(argv, cwd=repo, capture_output=True, text=True, errors="replace", env={**clean, **env})


def _write(repo: Path, rel: str, content: str | bytes) -> None:
    path = repo / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def test_a_clean_tree_passes(repo: Path) -> None:
    result = _gate(repo)
    assert result.returncode == 0 and result.stdout.strip() == "gate: ok", result.stderr


@pytest.mark.parametrize(
    ("rel", "content", "message"),
    [
        ("notes.txt", "x", "not on the allowlist"),
        ("docs/CLAUDE.md", "x", "agent instruction file is tracked"),
        ("docs/" + "AGENTS" + ".md", "x", "agent instruction file is tracked"),
        ("scripts/deploy.pem", "x", "credential file is tracked"),
        ("docs/secret_garden.md", "x", "a tracked path matches private pattern 1"),
        ("src/iltero_schemas/policy.rego", "package x", "tracked Rego outside"),
        ("src/iltero_schemas/compiler/lib.rego", "package x", "tracked Rego outside"),
        ("tests/vectors/x.rego", "package x", "tracked Rego outside"),
        ("tests/x.py", "\x7fELF" + "\0" * 8, "tracked executable image"),
        ("tests/x.py", "x = " + "1" * 12, r"pattern \b[0-9]{12}\b"),
        ("tests/x.py", "k = 'AKIA' + 'Z' * 16", "pattern AKIA"),
        ("tests/x.py", "u = 'http://local" + "host:9000'", "pattern localhost"),
        ("tests/x.py", "# see the secret_garden notes", "line 1: matches private pattern 1"),
        ("docs/x.md", "as agreed for Project Nightjar", "line 1: matches private pattern 2"),
        ("docs/x.md", "design " + chr(0xA7) + "3", "forbidden content in docs/x.md"),
        ("tests/fixtures/checkov/a.json", "{}", "MANIFEST.json"),
        ("tests/golden/car.json", '{"framework' + '_id": "x"}', "framework key"),
    ],
)
def test_each_rule_refuses_its_case(repo: Path, rel: str, content: str, message: str) -> None:
    if content.startswith("k = 'AKIA'"):
        content = "k = 'AKIA" + "Z" * 16 + "'"
    _write(repo, rel, content)
    result = _gate(repo)
    assert result.returncode == 1, result.stdout + result.stderr
    assert message in result.stderr, result.stderr


def test_a_file_over_one_mebibyte_is_refused(repo: Path) -> None:
    _write(repo, "tests/big.txt", "x" * (1024 * 1024 + 1))
    assert "larger than 1 MiB" in _gate(repo).stderr


def test_an_allowlisted_token_is_exempt_and_only_that_token(repo: Path) -> None:
    _write(repo, "tests/x.py", f'p = "{USERS}alice"\n')
    assert _gate(repo).returncode == 0
    _write(repo, "tests/x.py", f'p = "{USERS}alice"\nq = "{USERS}bob"\n')
    result = _gate(repo)
    assert result.returncode == 1 and f"{USERS}bob" in result.stderr and f"{USERS}alice" not in result.stderr


def test_the_allowlisted_signature_start_names_the_test_key_alone() -> None:
    header, _, payload = TEST_KEY_SIGNATURE_START.partition(".")
    assert json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))) == {
        "alg": "ES256",
        "kid": "dev-signing-key-vectors",
        "typ": "JWT",
    }
    assert payload == "eyJ"
    listed = ALLOWLIST.read_text(encoding="utf-8").splitlines()
    assert [line for line in listed if line.startswith("eyJ")] == [TEST_KEY_SIGNATURE_START]


def test_a_signature_start_of_another_key_is_refused_beside_the_allowlisted_one(repo: Path) -> None:
    other = base64.urlsafe_b64encode(b'{"alg":"ES256","kid":"another-key"}').decode().rstrip("=") + ".eyJ"
    with (repo / "scripts" / ALLOWLIST.name).open("a", encoding="utf-8") as handle:
        handle.write(f"{TEST_KEY_SIGNATURE_START}\n")
    _write(repo, "tests/x.py", f'a = "{TEST_KEY_SIGNATURE_START}"\n')
    assert _gate(repo).returncode == 0
    _write(repo, "tests/x.py", f'a = "{TEST_KEY_SIGNATURE_START}"\nb = "{other}"\n')
    result = _gate(repo)
    assert result.returncode == 1 and "line 2" in result.stderr and "line 1" not in result.stderr, result.stderr


def test_a_file_grep_would_take_for_binary_is_still_read(repo: Path) -> None:
    _write(repo, "tests/x.py", b"\x00" + f'\np = "{USERS}bob"\n'.encode())
    result = _gate(repo)
    assert result.returncode == 1 and f"{USERS}bob" in result.stderr, result.stderr


def test_a_pattern_matches_across_a_byte_that_is_not_utf_8(repo: Path) -> None:
    _write(repo, "tests/x.py", b"# secret\xe9garden\n")
    result = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS="secret.garden")
    assert result.returncode == 1 and "line 1: matches private pattern 1" in result.stderr, result.stderr


def test_a_comment_in_the_allowlist_is_checked_like_any_text(repo: Path) -> None:
    with (repo / "scripts" / ALLOWLIST.name).open("a", encoding="utf-8") as handle:
        handle.write(f"# an example: {HOME}carol\n")
    result = _gate(repo)
    assert result.returncode == 1 and f"{HOME}carol" in result.stderr, result.stderr


@pytest.mark.parametrize("token", [ARN, ACCOUNT, "arn:" + "aws:"], ids=["an ARN", "an account id", "the ARN prefix"])
def test_a_cloud_identifier_is_refused_even_when_allowlisted(repo: Path, token: str) -> None:
    _write(repo, "tests/x.py", f'x = "{token}"\n')
    with (repo / "scripts" / ALLOWLIST.name).open("a", encoding="utf-8") as handle:
        handle.write(f"{token}\n")
    result = _gate(repo)
    assert result.returncode == 1 and "forbidden content in tests/x.py" in result.stderr, result.stderr


RUNTIME_RECORD = "src/iltero_schemas/vectors/records/iac/tracked_run_runtime_check.json"
OTHER_ACCOUNT = "9999" + "8888" + "7777"
ROLE_ARN = "arn:" + "aws:iam::" + ACCOUNT + ":role/x"


def _arn(account: str) -> str:
    return "arn:" + f"aws:rds:us-east-1:{account}:db:orders"


@pytest.mark.parametrize(
    "rel",
    [
        RUNTIME_RECORD,
        "src/iltero_schemas/vectors/kept_files/iac/local_run_runtime_check.json",
        "src/iltero_schemas/vectors/run_statements/iac/tracked_run_runtime_check.json",
        "src/iltero_schemas/vectors/reports/iac/verification_report_tracked_run_runtime_check.json",
        "src/iltero_schemas/vectors/scanner_reports/iac/prowler/report.json",
        "src/iltero_schemas/vectors/scanner_verdicts/iac/runtime_cases.json",
        "src/iltero_schemas/vectors/scanner_evidence/iac/tracked_run_runtime_check/cases.json",
        "src/iltero_schemas/vectors/scanner_evidence/iac/local_run_runtime_check/cases.json",
        "src/iltero_schemas/vectors/runtime_evaluation_files/tracked_run_runtime_check.json",
        "src/iltero_schemas/vectors/runtime_evaluation_files_invalid/cases.json",
        "src/iltero_schemas/vectors/runtime_resolution_files/tracked_run_runtime_check.json",
        "src/iltero_schemas/vectors/runtime_resolution_files_invalid/cases.json",
        "src/iltero_schemas/vectors/numbered_files/cases.json",
    ],
)
def test_the_placeholder_account_and_its_arns_pass_in_the_runtime_vectors(repo: Path, rel: str) -> None:
    _write(
        repo,
        rel,
        f'{{"a": "{_arn(ACCOUNT)}", "b": "{ARN}", "c": "{ACCOUNT}", "d": "{ROLE_ARN}"}}\n',
    )
    result = _gate(repo)
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.parametrize(
    "rel",
    [
        "tests/x.py",
        "src/iltero_schemas/vectors/records/iac/tracked_run_deployed.json",
        "src/iltero_schemas/vectors/records_invalid/iac/cases.json",
        "src/iltero_schemas/vectors/identity_resolution/cases.json",
        "src/iltero_schemas/vectors/scanner_evidence/iac/local_run_scanned/cases.json",
        "docs/x.md",
    ],
)
def test_the_placeholder_account_is_refused_outside_the_runtime_vectors(repo: Path, rel: str) -> None:
    _write(repo, rel, f'"{ACCOUNT}"\n')
    result = _gate(repo)
    assert result.returncode == 1 and f"forbidden content in {rel}" in result.stderr, result.stderr


@pytest.mark.parametrize(
    "content",
    [
        f'"{OTHER_ACCOUNT}"',
        f'"{_arn(OTHER_ACCOUNT)}"',
        f'"{_arn(ACCOUNT)},{_arn(OTHER_ACCOUNT)}"',
        '"' + "arn:" + f'aws:s3:::logs-{OTHER_ACCOUNT}"',
        f'"{ROLE_ARN}-{OTHER_ACCOUNT}"',
        f'"{ROLE_ARN}/{OTHER_ACCOUNT}"',
        '"' + "arn:" + f'aws:s3:::b;{OTHER_ACCOUNT}"',
        '"' + "arn:" + f'aws:rds:{OTHER_ACCOUNT}:{ACCOUNT}:db:x"',
    ],
    ids=[
        "another account",
        "an ARN of another account",
        "an ARN of another account after a placeholder ARN",
        "another account in a bucket name",
        "another account in a placeholder ARN's resource",
        "another account in a placeholder ARN's resource path",
        "another account after a separator in a bucket name",
        "another account in the region field",
    ],
)
def test_another_account_is_refused_in_the_runtime_vectors(repo: Path, content: str) -> None:
    _write(repo, RUNTIME_RECORD, content + "\n")
    result = _gate(repo)
    assert result.returncode == 1 and f"forbidden content in {RUNTIME_RECORD}" in result.stderr, result.stderr


def test_a_link_in_a_file_grep_would_take_for_binary_is_still_checked(repo: Path) -> None:
    (repo / ".gitignore").write_text("notes/\n", encoding="utf-8")
    _write(repo, "docs/x.md", b"\x00\n[notes](../notes/a.md)\n")
    result = _gate(repo)
    assert result.returncode == 1 and "docs/x.md" in result.stderr, result.stderr


def test_the_allowlist_cannot_carry_a_token_of_its_own(repo: Path) -> None:
    with (repo / "scripts" / ALLOWLIST.name).open("a", encoding="utf-8") as handle:
        handle.write(f"{HOME}nobody-uses-this\n")
    result = _gate(repo)
    assert result.returncode == 1 and "allowlisted token is not a constant" in result.stderr


def test_a_link_to_a_gitignored_or_outside_path_is_refused(repo: Path) -> None:
    _write(repo, ".gitignore", "private/\n")
    _write(repo, "docs/x.md", "[a](../private/x.md) [b](../../elsewhere.md) [ok](../README.md)\n")
    _write(repo, "README.md", "x")
    err = _gate(repo).stderr
    assert "docs/x.md links to an internal location (target not shown)" in err
    assert "../private/x.md" not in err
    assert "docs/x.md links to an internal location: ../../elsewhere.md" in err
    assert "../README.md" not in err
    assert "fatal:" not in err


def test_the_private_pattern_file_is_never_tracked(repo: Path) -> None:
    _write(repo, "scripts/public-surface-private-patterns.txt", "x\n")
    assert "the private pattern file is tracked" in _gate(repo).stderr


def test_private_patterns_may_come_from_the_file(repo: Path) -> None:
    _write(repo, "docs/x.md", "Project Nightjar\n")
    (repo / ".gitignore").write_text("scripts/public-surface-private-patterns.txt\n", encoding="utf-8")
    (repo / "scripts" / "public-surface-private-patterns.txt").write_text(PRIVATE, encoding="utf-8")
    result = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS="")
    assert result.returncode == 1 and "private pattern(s) from scripts/" in result.stderr


def test_ci_without_private_patterns_fails_unless_a_fork(repo: Path) -> None:
    refused = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS="", GITHUB_ACTIONS="true")
    assert refused.returncode == 1 and "set the PUBLIC_SURFACE_PRIVATE_PATTERNS secret" in refused.stderr
    fork = _gate(
        repo, PUBLIC_SURFACE_PRIVATE_PATTERNS="", GITHUB_ACTIONS="true", PUBLIC_SURFACE_PRIVATE_PATTERNS_OPTIONAL="1"
    )
    assert fork.returncode == 0 and "generic rules only" in fork.stderr


def test_the_gate_and_its_config_name_no_private_vocabulary() -> None:
    """The tracked gate holds generic rules only; the words live outside the tree."""
    private = ROOT / "scripts" / "public-surface-private-patterns.txt"
    if private.exists():
        text = private.read_text(encoding="utf-8")
    elif os.environ.get("PUBLIC_SURFACE_PRIVATE_PATTERNS"):
        text = os.environ["PUBLIC_SURFACE_PRIVATE_PATTERNS"]
    else:
        pytest.skip("no private patterns available")
    words = [w for w in text.splitlines() if w and not w.startswith("#")]
    gate = GATE.read_bytes() + UNPACKER.read_bytes() + ALLOWLIST.read_bytes()
    env = {"LC_ALL": "C", "PATH": os.environ["PATH"]}
    codes = {
        number: subprocess.run(
            ["grep", "-qE", "--", word], input=gate, env=env, stderr=subprocess.DEVNULL, check=False
        ).returncode
        for number, word in enumerate(words, start=1)
    }
    assert {n: c for n, c in codes.items() if c not in (0, 1)} == {}, "a private pattern is not valid"
    assert [n for n, c in codes.items() if c == 0] == [], "a private pattern matches the gate or its allowlist"


@pytest.mark.parametrize(
    ("member", "message"),
    [
        ("iltero_schemas-0.1.0/notes.txt", "contains notes.txt"),
        ("iltero_schemas-0.1.0/tests/x.py", "contains tests/x.py"),
        ("iltero_schemas-0.1.0/src/iltero_schemas/secret_garden.py", "holds a member that matches private pattern 1"),
        ("iltero_schemas-0.1.0/build/x", "contains build/x"),
    ],
)
def test_a_distribution_may_not_carry_internal_files(repo: Path, tmp_path: Path, member: str, message: str) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    with tarfile.open(dist / "iltero_schemas-0.1.0.tar.gz", "w:gz") as tar:
        info = tarfile.TarInfo(member)
        tar.addfile(info, io.BytesIO(b""))
    assert message in _gate(repo, dist).stderr


def test_a_private_pattern_hit_names_neither_the_pattern_nor_the_match(repo: Path) -> None:
    _write(repo, "docs/x.md", "ok\nas agreed for Project Nightjar\n")
    result = _gate(repo)
    assert result.returncode == 1
    assert "forbidden content in docs/x.md: line 2: matches private pattern 2" in result.stderr
    assert "Nightjar" not in result.stderr and "secret_garden" not in result.stderr


def test_a_private_path_hit_names_neither_the_path_nor_the_pattern(repo: Path) -> None:
    _write(repo, "docs/secret_garden.md", "x")
    result = _gate(repo)
    assert "a tracked path matches private pattern 1" in result.stderr
    assert "secret_garden" not in result.stderr


def test_a_link_to_an_internal_location_does_not_name_it(repo: Path) -> None:
    _write(repo, ".gitignore", "private/\n")
    _write(repo, "docs/x.md", "[a](../private/x.md) [b](../secret_garden/y.md)\n")
    err = _gate(repo).stderr
    assert err.count("docs/x.md links to an internal location (target not shown)") == 2
    assert "private/x.md" not in err and "secret_garden" not in err


def test_a_distribution_member_hit_is_not_named(repo: Path, tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (repo / ".gitignore").write_text("build/\n", encoding="utf-8")
    with tarfile.open(dist / "iltero_schemas-0.1.0.tar.gz", "w:gz") as tar:
        for member in ("src/iltero_schemas/secret_garden.py", "build/x"):
            tar.addfile(tarfile.TarInfo("iltero_schemas-0.1.0/" + member), io.BytesIO(b""))
    err = _gate(repo, dist).stderr
    assert "holds a member that matches private pattern 1" in err
    assert "holds a gitignored member" in err
    assert "secret_garden" not in err and "build/x" not in err


def test_an_invalid_private_pattern_is_refused_by_number(repo: Path) -> None:
    _write(repo, "docs/x.md", "Project Nightjar\n")
    result = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS="secret_garden\n(unclosed\nProject Nightjar\n")
    assert result.returncode == 1
    assert "private pattern 2 is not a valid regular expression" in result.stderr
    assert "line 1: matches private pattern 3" in result.stderr
    assert "2 private pattern(s)" in result.stderr
    assert "unclosed" not in result.stderr and "Nightjar" not in result.stderr


def test_a_word_boundary_pattern_matches_at_line_start_and_end(repo: Path) -> None:
    boundary = "(^|[^[:alnum:]_])nightjar([^[:alnum:]_]|$)"
    _write(repo, "docs/x.md", "nightjar\nsee nightjar\nnightjars\nxnightjar\n")
    result = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS=boundary)
    assert "line 1: matches private pattern 1" in result.stderr
    assert "line 2: matches private pattern 1" in result.stderr
    assert "line 3" not in result.stderr and "line 4" not in result.stderr


PRIVATE_NAMED = [
    ("docs/secret_garden.pem", "x"),
    ("docs/secret_garden/CLAUDE.md", "x"),
    ("src/iltero_schemas/secret_garden.rego", "package x"),
    ("tests/secret_garden.py", "\x7fELF" + "\0" * 8),
    ("tests/secret_garden.txt", "x" * (1024 * 1024 + 1)),
    ("tests/secret_garden.py", f'p = "{USERS}bob"\n'),
    ("tests/fixtures/secret_garden/a.json", "{}"),
    ("tests/golden/secret_garden.json", '{"framework' + '_id": "x"}'),
    ("secret_garden.txt", "x"),
]


@pytest.mark.parametrize(("rel", "content"), PRIVATE_NAMED, ids=[rel for rel, _ in PRIVATE_NAMED])
def test_a_message_about_a_file_with_a_private_word_in_its_path_does_not_show_it(
    repo: Path, rel: str, content: str
) -> None:
    _write(repo, rel, content)
    result = _gate(repo)
    assert result.returncode == 1 and "secret_garden" not in result.stderr, result.stderr


def test_a_forbidden_token_that_holds_a_private_word_is_not_shown(repo: Path) -> None:
    _write(repo, "tests/x.py", f'p = "{USERS}secret_garden"\n')
    result = _gate(repo)
    assert "(token not shown)" in result.stderr and "secret_garden" not in result.stderr, result.stderr


def test_an_allowlisted_token_with_a_private_word_is_not_shown(repo: Path) -> None:
    with (repo / "scripts" / ALLOWLIST.name).open("a", encoding="utf-8") as handle:
        handle.write(f"{HOME}secret_garden\n")
    result = _gate(repo)
    assert "allowlisted token is not a constant" in result.stderr and "secret_garden" not in result.stderr


def test_a_tracked_symbolic_link_target_is_checked(repo: Path) -> None:
    (repo / "docs").mkdir()
    (repo / "docs" / "a").symlink_to("secret_garden")
    (repo / "docs" / "b").symlink_to(f"{USERS}bob")
    result = _gate(repo)
    assert "has a target that matches private pattern 1" in result.stderr
    assert "matches the forbidden pattern" in result.stderr and "secret_garden" not in result.stderr


def test_a_wheel_member_is_checked_like_a_source_member(repo: Path, tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (repo / ".gitignore").write_text("src/iltero_schemas/built/\n", encoding="utf-8")
    with zipfile.ZipFile(dist / "iltero_schemas-0.1.0-py3-none-any.whl", "w") as archive:
        for member in ("iltero_schemas/secret_garden.py", "iltero_schemas/built/x.py", "tests/x.py"):
            archive.writestr(member, "")
    err = _gate(repo, dist).stderr
    assert "holds a member that matches private pattern 1" in err
    assert "holds a gitignored member" in err
    assert "contains tests/x.py" in err
    assert "secret_garden" not in err


def test_a_hit_in_a_file_past_the_first_batch_is_caught(repo: Path) -> None:
    for number in range(201):
        _write(repo, f"tests/f{number:03}.py", "x = 1\n")
    _write(repo, "tests/f200.py", "# secret_garden\n")
    result = _gate(repo)
    assert "tests/f200.py: line 1: matches private pattern 1" in result.stderr, result.stderr
    assert "tests/f000.py" not in result.stderr


@pytest.mark.parametrize("rel", ["-x.txt", "docs/a:b.md"])
def test_a_path_with_a_dash_or_a_colon_is_scanned(repo: Path, rel: str) -> None:
    _write(repo, rel, f'p = "{USERS}bob"\n')
    result = _gate(repo)
    assert f"forbidden content in {rel} (pattern" in result.stderr, result.stderr


@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="needs a user that cannot read a file")
def test_an_unreadable_file_is_a_failure(repo: Path) -> None:
    _write(repo, "docs/x.md", "x\n")
    _gate(repo)
    (repo / "docs" / "x.md").chmod(0)
    try:
        result = _run_gate(repo)
    finally:
        (repo / "docs" / "x.md").chmod(0o644)
    assert result.returncode == 1
    assert "a file could not be searched" in result.stderr and "tracked file could not be read" in result.stderr


def test_a_pattern_line_ending_in_a_carriage_return_still_matches(repo: Path) -> None:
    _write(repo, "docs/x.md", "secret_garden\n")
    result = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS="secret_garden\r\n")
    assert "line 1: matches private pattern 1" in result.stderr, result.stderr


def test_a_link_target_that_git_cannot_check_is_a_failure(repo: Path) -> None:
    (repo / "docs").mkdir()
    (repo / "docs" / "sub").mkdir()
    (repo / "docs" / "sub" / "real.md").write_text("x\n", encoding="utf-8")
    (repo / "docs" / "sym").symlink_to("sub")
    _write(repo, "docs/x.md", "[a](sym/real.md)\n")
    result = _gate(repo)
    assert result.returncode == 1
    assert "docs/x.md has a link whose target could not be checked (target not shown)" in result.stderr
    assert "sym/real.md" not in result.stderr and "fatal:" not in result.stderr


def test_a_member_that_git_cannot_check_is_a_failure(repo: Path, tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    (repo / "src" / "elsewhere").mkdir()
    (repo / "src" / "iltero_schemas" / "sym").symlink_to("../elsewhere")
    with zipfile.ZipFile(dist / "iltero_schemas-0.1.0-py3-none-any.whl", "w") as archive:
        archive.writestr("iltero_schemas/sym/x.py", "")
    err = _gate(repo, dist).stderr
    assert "holds a member that could not be checked (name not shown)" in err
    assert "sym/x.py" not in err


@pytest.mark.parametrize("pattern", [" secret_garden", "secret_garden ", " "], ids=["leading", "trailing", "only"])
def test_a_private_pattern_with_a_space_at_an_end_is_refused_by_its_number(repo: Path, pattern: str) -> None:
    _write(repo, "docs/x.md", "Project Nightjar\n")
    result = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS=f"Project Nightjar\n{pattern}\n")
    assert result.returncode == 1
    assert "private pattern 2 starts or ends with a space" in result.stderr
    assert "line 1: matches private pattern 1" in result.stderr
    assert "secret_garden" not in result.stderr


def test_a_token_shape_needs_a_boundary_on_its_left(repo: Path) -> None:
    token = "il" + "t_abcdefghijk"
    _write(repo, "docs/ok.md", "rebuilt_units_list and rebuilt_abcdefghijk\n")
    assert _gate(repo).returncode == 0
    _write(repo, "docs/bad.md", f"key: {token}\n")
    result = _gate(repo)
    assert result.returncode == 1 and "docs/bad.md" in result.stderr and "docs/ok.md" not in result.stderr


def test_the_gate_stops_when_git_cannot_list_the_tracked_paths(repo: Path) -> None:
    _write(repo, "docs/x.md", "x\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "x")
    (repo / ".git" / "index").write_bytes(b"not an index")
    result = _run_gate(repo)
    assert result.returncode != 0 and "gate: ok" not in result.stdout


def test_the_gate_scans_its_own_script_for_private_patterns(repo: Path) -> None:
    script = repo / "scripts" / GATE.name
    script.write_text(script.read_text(encoding="utf-8") + "# secret_garden\n", encoding="utf-8")
    result = _gate(repo)
    assert result.returncode == 1
    assert "scripts/check-public-surface.sh: line" in result.stderr and "matches private pattern 1" in result.stderr
    assert "secret_garden" not in result.stderr


ARCHIVE = "src/iltero_schemas/vectors/sample.tar.gz"
NOT_WHOLE = "tracked archive cannot be checked whole (too large, nested too deeply, damaged or with hidden gzip data)"
SECTION_SIGN = chr(0xA7).encode()


def _tar(files: dict[str, bytes], link: str = "", owner: str = "") -> bytes:
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w") as tar:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.uname = len(data), owner
            tar.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo("link")
            info.type, info.linkname = tarfile.SYMTYPE, link
            tar.addfile(info)
    return content.getvalue()


def _gz(content: bytes, level: int = 9) -> bytes:
    return gzip.compress(content, compresslevel=level, mtime=0)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (f'p = "{USERS}bob"'.encode(), f"{USERS}bob"),
        (f'"{ACCOUNT}"'.encode(), "pattern \\b[0-9]{12}\\b"),
        (f'"{ARN}"'.encode(), "pattern arn:aws"),
        (b"ok\nas agreed for Project Nightjar", "line 2: matches private pattern 2"),
    ],
    ids=["a personal path", "an account id", "an ARN", "a private pattern"],
)
def test_a_file_inside_an_archive_is_checked(repo: Path, content: bytes, message: str) -> None:
    _write(repo, ARCHIVE, _gz(_tar({"a/b.json": content})))
    result = _gate(repo)
    assert result.returncode == 1, result.stdout + result.stderr
    assert f"forbidden content in {ARCHIVE}!a/b.json" in result.stderr and message in result.stderr, result.stderr
    assert "Nightjar" not in result.stderr


def test_a_file_inside_an_archive_inside_an_archive_is_checked(repo: Path) -> None:
    inner = _gz(_tar({"c.json": b"# secret_garden"}))
    _write(repo, ARCHIVE, _gz(_tar({"inner.tar.gz": inner})))
    result = _gate(repo)
    assert f"{ARCHIVE}!inner.tar.gz!c.json: line 1: matches private pattern 1" in result.stderr, result.stderr


@pytest.mark.parametrize(
    "content",
    [
        _tar({"secret_garden.json": b"{}"}),
        _tar({"d" * 88 + "/secret_" + "x" * 20: b"", "d" * 92 + "/secret_garden": b"{}"}),
        _tar({}, link="secret_garden"),
        _tar({"a.json": b"{}"}, owner="secret_garden"),
        _tar({"a.json": b"{}"}) + b"secret_garden",
        b"secret_garden, and not a tar archive",
    ],
    ids=["a name", "a long name", "a link target", "an owner", "bytes after the end", "not a tar archive"],
)
def test_the_bytes_around_the_files_of_an_archive_are_checked(repo: Path, content: bytes) -> None:
    _write(repo, ARCHIVE, _gz(content))
    result = _gate(repo)
    assert result.returncode == 1 and "matches private pattern 1" in result.stderr, result.stderr
    assert "secret_garden" not in result.stderr


def test_a_chance_match_in_compressed_bytes_is_not_a_hit(repo: Path) -> None:
    """The compressed bytes of these random-looking files hold a section sign; the files themselves do not."""
    for seed in range(100_000):
        archive = _gz(_tar({"a.txt": str(seed).encode() * 3}))
        if SECTION_SIGN in archive:
            break
    else:
        pytest.fail("no archive holds the byte pair")
    _write(repo, ARCHIVE, archive)
    result = _gate(repo)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("damage", ["bytes after the end", "a file name in the gzip header"])
def test_the_compressed_bytes_of_an_archive_with_anything_beside_its_content_are_checked(
    repo: Path, damage: str
) -> None:
    if damage == "bytes after the end":
        data = _gz(_tar({"a.json": b"{}"})) + b"secret_garden"
    else:
        written = io.BytesIO()
        with gzip.GzipFile(filename="secret_garden", mode="wb", fileobj=written, mtime=0) as stream:
            stream.write(_tar({"a.json": b"{}"}))
        data = written.getvalue()
    _write(repo, ARCHIVE, data)
    result = _gate(repo)
    assert f"forbidden content in {ARCHIVE}: line" in result.stderr, result.stderr


def test_an_archive_cut_short_is_checked_up_to_the_cut(repo: Path) -> None:
    data = _gz(_tar({"a.json": b"# secret_garden"}))[:-20]
    assert b"secret_garden" not in data
    _write(repo, ARCHIVE, data)
    result = _gate(repo)
    assert f"{ARCHIVE}!a.json: line 1: matches private pattern 1" in result.stderr, result.stderr


def test_an_archive_inside_one_cut_short_is_still_checked(repo: Path) -> None:
    content = _tar({"inner.tar.gz": _gz(_tar({"c.json": b"# secret_garden"})), "z.txt": b"z" * 5000})
    _write(repo, ARCHIVE, _gz(content[: content.index(b"zzzz") + 100]))
    result = _gate(repo)
    assert f"{ARCHIVE}!inner.tar.gz!c.json: line 1: matches private pattern 1" in result.stderr, result.stderr


def test_text_compressed_twice_is_checked(repo: Path) -> None:
    _write(repo, ARCHIVE, _gz(_gz(_tar({"a.json": b"# secret_garden"}))))
    result = _gate(repo)
    assert "!a.json: line 1: matches private pattern 1" in result.stderr, result.stderr


@pytest.mark.parametrize("between", [b"", bytes(512)], ids=["nothing between", "zeros between"])
def test_a_part_after_one_with_a_file_name_in_its_header_is_checked(repo: Path, between: bytes) -> None:
    written = io.BytesIO()
    with gzip.GzipFile(filename="a.txt", mode="wb", fileobj=written, mtime=0) as stream:
        stream.write(b"first")
    _write(repo, ARCHIVE, written.getvalue() + between + _gz(b"# secret_garden"))
    result = _gate(repo)
    assert f"{ARCHIVE}!(outside its files): line 1: matches private pattern 1" in result.stderr, result.stderr


def _with_a_wrong_checksum(data: bytes) -> bytes:
    return data[:-8] + bytes([data[-8] ^ 1]) + data[-7:]


HIDDEN = _gz(b"# secret_garden")


@pytest.mark.parametrize(
    "data",
    [
        _with_a_wrong_checksum(_gz(_tar({"a.json": b"# secret_garden"}))),
        _gz(_tar({"a.json": b"{}"})) + b"text" + HIDDEN,
        _gz(_tar({"a.json": b"{}"}) + _tar({"b.gz": HIDDEN})),
        _gz(_tar({"a.json": b"text" + HIDDEN})),
        _gz(b"not a tar archive" + HIDDEN),
    ],
    ids=["a wrong checksum", "after the gzip data", "in a second tar", "inside a file", "in a file that is no tar"],
)
def test_an_archive_with_compressed_data_the_gate_does_not_open_is_refused(repo: Path, data: bytes) -> None:
    _write(repo, ARCHIVE, data)
    result = _gate(repo)
    assert result.returncode == 1 and f"{NOT_WHOLE}: {ARCHIVE}" in result.stderr, result.stderr


def test_a_member_name_a_tar_header_splits_in_two_is_checked_whole(repo: Path) -> None:
    name = "d" * 60 + HOME + "b" * 60
    content = io.BytesIO()
    with tarfile.open(fileobj=content, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        tar.addfile(tarfile.TarInfo(name))
    assert HOME.encode() not in content.getvalue()
    _write(repo, ARCHIVE, _gz(content.getvalue()))
    result = _gate(repo)
    assert result.returncode == 1 and f"{HOME}bbb" in result.stderr, result.stderr


def test_a_member_size_past_any_file_does_not_stop_the_gate(repo: Path) -> None:
    content = bytearray(_tar({"a.json": b"# secret_garden"}))
    content[124:136] = b"\x80" + b"\x7f" + b"\xff" * 10
    content[148:156] = b" " * 8
    content[148:156] = b"%06o\0 " % sum(content[:512])
    _write(repo, ARCHIVE, _gz(bytes(content)))
    result = _gate(repo)
    assert "could not be unpacked" not in result.stderr and "matches private pattern 1" in result.stderr, result.stderr


def test_only_the_tracked_path_of_an_archive_allows_the_placeholder_account(repo: Path) -> None:
    folder = "src/iltero_schemas/vectors/records/iac"
    content = f'"{ACCOUNT}"'.encode()
    _write(repo, f"{folder}/a_runtime_check.tar.gz", _gz(_tar({"a/b.json": content})))
    assert _gate(repo).returncode == 0
    _write(repo, f"{folder}/pre_deploy.tar.gz", _gz(_tar({"runtime_check.json": content})))
    result = _gate(repo)
    assert f"forbidden content in {folder}/pre_deploy.tar.gz!runtime_check.json" in result.stderr, result.stderr
    assert "a_runtime_check.tar.gz" not in result.stderr


def test_a_private_name_inside_an_archive_is_not_shown(repo: Path) -> None:
    _write(repo, ARCHIVE, _gz(_tar({"secret_dir/x": f'"{USERS}bob"'.encode()})))
    result = _gate(repo, PUBLIC_SURFACE_PRIVATE_PATTERNS="(^|/)secret_dir/")
    assert "forbidden content in a file whose path matches a private pattern" in result.stderr, result.stderr
    assert "secret_dir" not in result.stderr


def test_every_part_of_an_archive_in_several_gzip_parts_is_checked(repo: Path) -> None:
    content = _tar({"a.json": b"{}", "b.json": b"# secret_garden"})
    _write(repo, ARCHIVE, _gz(content[:700]) + _gz(content[700:]))
    result = _gate(repo)
    assert f"{ARCHIVE}!b.json: line 1: matches private pattern 1" in result.stderr, result.stderr


def test_an_archive_that_unpacks_to_too_many_bytes_is_refused(repo: Path) -> None:
    _write(repo, ARCHIVE, _gz(bytes(32 * 1024 * 1024 + 1)))
    result = _gate(repo)
    assert result.returncode == 1 and f"{NOT_WHOLE}: {ARCHIVE}" in result.stderr


def test_an_archive_nested_too_deeply_is_refused(repo: Path) -> None:
    data = b"{}"
    for _ in range(5):
        data = _gz(_tar({"a.tar.gz": data}))
    _write(repo, ARCHIVE, data)
    result = _gate(repo)
    assert result.returncode == 1 and f"{NOT_WHOLE}: {ARCHIVE}" in result.stderr


def test_the_gate_fails_when_the_archives_cannot_be_unpacked(repo: Path) -> None:
    (repo / "scripts" / UNPACKER.name).write_text("raise SystemExit(1)\n", encoding="utf-8")
    _write(repo, "docs/x.md", "Project Nightjar\n")
    result = _gate(repo)
    assert result.returncode == 1 and "the tracked archives could not be unpacked" in result.stderr
    assert "docs/x.md: line 1: matches private pattern 2" in result.stderr
