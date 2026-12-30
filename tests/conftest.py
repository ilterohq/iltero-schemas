"""Shared fixtures: the vector directories and the pinned evaluator when present.

The evaluator is found through ``ILTERO_OPA_PATH`` or ``opa`` on ``PATH``
and is used only if its digest matches the pin for this platform; a
different binary is an error. An absent one skips the tests that need it,
unless ``ILTERO_OPA_REQUIRED=1`` (set in CI), in which case it is a failure.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any, cast, get_args

import pytest

from iltero_schemas.models.common.assertion import PROVIDER_PATTERN
from iltero_schemas.models.common.assertion_id import ILTERO_NAMESPACE, change_type_segment, provider_segment
from iltero_schemas.models.common.change_type import ChangeTypeName
from iltero_schemas.opa import CAPABILITIES, OPA_RELEASE_PIN, platform_key

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "src" / "iltero_schemas" / "vectors"
# The files of ``evaluation/`` that are a list of cases, each with its whole input.
EVALUATION_CASE_FILES = ("cases.json", "s3_log_bucket_encryption.json")
# The change types a vector folder splits its documents or cases by, one subfolder each.
CHANGE_TYPES = ("iac", "image")
# Each folder of cases split by change type, by the folder of the documents its cases name.
SPLIT_CASE_FOLDERS = {
    "records_invalid": "records",
    "records_valid": "records",
    "records_integrity_failed": "records",
    "contexts_invalid": "contexts",
    "reports_invalid": "reports",
}


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test runs without the network: a test that tries to connect fails."""

    def _refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("a test tried to reach the network")

    monkeypatch.setattr(socket.socket, "connect", _refuse)
    monkeypatch.setattr(socket.socket, "connect_ex", _refuse)
    monkeypatch.setattr(socket, "create_connection", _refuse)
    monkeypatch.setattr(socket, "getaddrinfo", _refuse)
    monkeypatch.setattr(socket.socket, "sendto", _refuse)


def visible(folder: Path) -> list[Path]:
    """The entries of ``folder``, without hidden files (a name that starts with a dot), such as those macOS writes."""
    return sorted(path for path in folder.iterdir() if not path.name.startswith("."))


def documents(folder: str) -> list[Path]:
    """Every document vector of ``folder``, of every change type, as the folder's digests.json lists it by its path."""
    listing = json.loads((VECTORS / folder / "digests.json").read_text(encoding="utf-8"))
    return sorted(VECTORS / folder / path for path in listing)


POST_DEPLOY: dict[str, Any] = json.loads(
    (VECTORS / "contexts" / "iac" / "post_deploy.json").read_text(encoding="utf-8")
)

# Cloud identifiers are built from parts, so no tracked line holds one. The account is the one AWS reserves for
# documentation.
PARTITION = "aws"
ACCOUNT = "1111" + "2222" + "3333"
REGION = "eu-west-1"


def arn(service: str, region: str, account: str, resource: str, partition: str = PARTITION) -> str:
    return ":".join(("arn", partition, service, region, account, resource))


# One valid ARN per resource type the contract knows.
ARNS: dict[str, str] = {
    "s3_bucket": arn("s3", "", "", "logs-bucket"),
    "rds_instance": arn("rds", REGION, ACCOUNT, "db:payments"),
    "security_group": arn("ec2", REGION, ACCOUNT, "security-group/sg-0123456789abcdef0"),
    "iam_role": arn("iam", "", ACCOUNT, "role/service/deployer"),
    "kms_key": arn("kms", REGION, ACCOUNT, "key/1234abcd-12ab-34cd-56ef-1234567890ab"),
}


def binding(address: str, resource_type: str = "rds_instance", unit: str = "root") -> dict[str, Any]:
    """An identity binding of ``address`` to the stand-in ARN of ``resource_type``."""
    return {
        "iac": {"tool": "terraform", "unit": unit, "address": address},
        "cloud": {
            "provider": "aws",
            "resource_type": resource_type,
            "identifier": {"scheme": "aws_arn", "value": ARNS[resource_type]},
        },
        "resolution": "resolved",
    }


def _candidate() -> Path | None:
    override = os.environ.get("ILTERO_OPA_PATH")
    if override:
        return Path(override)
    found = shutil.which("opa")
    return Path(found) if found else None


@pytest.fixture(scope="session")
def opa() -> Path:
    """The pinned evaluator, or a skip when none is available."""
    binary = _candidate()
    if binary is None:
        if os.environ.get("ILTERO_OPA_REQUIRED") == "1":
            pytest.fail("ILTERO_OPA_REQUIRED=1 but no pinned opa is available: set ILTERO_OPA_PATH")
        pytest.skip("pinned opa not available: set ILTERO_OPA_PATH")
    expected = OPA_RELEASE_PIN.binaries[platform_key(platform.system(), platform.machine())].sha256
    actual = hashlib.sha256(binary.read_bytes()).hexdigest()
    if actual != expected:
        pytest.fail(f"{binary} is not the pinned opa release {OPA_RELEASE_PIN.version} (sha256 {actual})")
    return binary


@pytest.fixture(scope="module")
def capabilities(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """The evaluator's allowlist of built-in functions this contract pins, as a file the evaluator reads."""
    path = tmp_path_factory.mktemp("opa") / "capabilities.json"
    path.write_bytes(CAPABILITIES)
    return path


def run_opa(opa: Path, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    """The evaluator run with ``args``, its output kept."""
    return subprocess.run([str(opa), *args], input=stdin, capture_output=True, text=True, check=False, timeout=60)


def evaluate_with_opa(opa: Path, capabilities: Path, module: Path, package: str, context: dict[str, Any]) -> Any:
    """The one result the compiled ``module`` gives for ``context``, from the pinned evaluator."""
    evaluated = run_opa(
        opa,
        "eval",
        "--format",
        "json",
        "--strict-builtin-errors",
        "--capabilities",
        str(capabilities),
        "--data",
        str(module),
        "--stdin-input",
        f"data.{package}.evaluate",
        stdin=json.dumps(context),
    )
    assert evaluated.returncode == 0, evaluated.stderr
    (result,) = json.loads(evaluated.stdout)["result"][0]["expressions"][0]["value"]
    return result


STATE_DIGEST = "sha256:" + "5" * 64
PLAN_DIGEST = "sha256:" + "6" * 64


def identity_record(**fields: Any) -> dict[str, Any]:
    """An identity record of one state and applied plan, with nothing listed unless ``fields`` says so."""
    record: dict[str, Any] = {
        "sources": {
            "state": {
                "digest": STATE_DIGEST,
                "digest_version": "redacted-1",
                "tool": "terraform",
                "tool_version": "1.14.0",
            },
            "read_from": "state_file",
            "plan": {"digest": PLAN_DIGEST, "digest_version": "redacted-1"},
        },
        "resolvers": [{"provider": "aws", "version": "1.0.0", "supported_resource_types": sorted(ARNS)}],
        "resolved": [],
        "unresolved": [],
        "removed": [],
        "removed_unresolved": [],
        "tool_data": {"tool": "terraform", "deposed_deleted": 0, "deposed_remaining": 0},
    }
    return {**record, **fields}


def removed(address: str, resource_type: str = "rds_instance", removal: str = "deleted") -> dict[str, Any]:
    """A binding of an object that left the state, and how it left."""
    return {**binding(address, resource_type), "removal": removal}


def change(address: str, action: str, required: list[str], outcome: str, **fields: Any) -> dict[str, Any]:
    """One change of an applied plan, neither renamed nor imported unless ``fields`` says so.

    What completed follows from the outcome unless ``fields`` names it: all of it when applied, nothing
    when never attempted or needing nothing; an errored change must say.
    """
    completed = sorted(required) if outcome == "applied" else []
    entry = {"address": address, "action": action, "required": required, "outcome_from": "apply_log"}
    return {
        **entry,
        "completed": completed,
        "outcome": outcome,
        "moved_from": None,
        "imported": False,
        **fields,
    }


def variants(alias: Any) -> tuple[Any, ...]:
    """Every variant a provider-keyed type alias accepts."""
    (chosen, *_) = get_args(alias)
    return get_args(chosen) or (chosen,)


def variant_providers(alias: Any) -> set[str]:
    """The ``provider`` value of every variant a provider-keyed type alias accepts."""
    return {value for variant in variants(alias) for value in get_args(variant.model_fields["provider"].annotation)}


def positional_id(change_type: str | None, target: dict[str, Any], check: str = "CASE", namespace: str = "ACME") -> str:
    """An id of the positional form for an assertion about ``change_type`` and ``target``, as a test builds one."""
    kind = target["kind"]
    if kind == "resource":
        selectors = target.get("resources") or [{}]
        provider = str(selectors[0].get("provider", "aws"))
        # A provider a test gives to see it refused keeps an id of a valid one, so only the provider is refused.
        scope = f"{provider_segment(provider if re.fullmatch(PROVIDER_PATTERN, provider) else 'aws')}.TEST"
    else:
        scope = "APPROVAL" if namespace == ILTERO_NAMESPACE else "TEST"
    known = change_type is None or change_type in get_args(ChangeTypeName)
    segment = change_type_segment(cast(ChangeTypeName | None, change_type)) if known else "IAC"
    return f"{namespace}.{segment}.{kind.upper()}.{scope}.{check}"
