from __future__ import annotations

import json
import re
import subprocess
import sys
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import TCPServer
from threading import Thread

from iltero_schemas.canonical import digest
from iltero_schemas.opa import CAPABILITIES, CAPABILITIES_DIGEST
from iltero_schemas.opa.call import evaluator_arguments
from tests.conftest import ROOT, run_opa

SHIPPED = ROOT / "src" / "iltero_schemas"
DOCUMENT = json.loads(CAPABILITIES)
NAMES = [b["name"] for b in DOCUMENT["builtins"]]
# Families that reach the network, the clock, randomness, the host or a
# parser the assertion language never needs.
FORBIDDEN_PREFIXES = (
    "http.",
    "net.",
    "opa.",
    "rand.",
    "time.",
    "regex.",
    "io.",
    "crypto.",
    "providers.",
    "graphql.",
    "rego.",
    "glob.",
    "uuid.",
    "yaml.",
    "base64",
    "hex.",
    "urlquery.",
    "uri.",
    "units.",
    "bits.",
    "graph.",
    "cast_",
)
# The only two names of the ``net.`` family a policy may call: each is a pure function of two short texts that
# reaches no network, clock or host, and gives the same answer everywhere.
ALLOWED_NET_NAMES = {"net.cidr_contains", "net.cidr_is_valid"}
FORBIDDEN_NAMES = {
    "trace",
    "print",
    "internal.print",
    "re_match",
    "internal.template_string",
    "internal.test_case",
    "all",
    "any",
    "strings.render_template",
    "json.match_schema",
    "json.verify_schema",
    "json.marshal_with_options",
}


def test_the_allowlist_names_no_forbidden_builtin() -> None:
    assert not [
        n for n in NAMES if (n.startswith(FORBIDDEN_PREFIXES) and n not in ALLOWED_NET_NAMES) or n in FORBIDDEN_NAMES
    ]


def test_the_allowlist_names_two_network_address_builtins_and_refuses_the_others() -> None:
    assert {n for n in NAMES if n.startswith("net.")} == ALLOWED_NET_NAMES
    refused = (SHIPPED / "vectors" / "opa" / "not_allowed.txt").read_text(encoding="utf-8").split()
    assert {
        "net.lookup_ip_addr",
        "net.cidr_expand",
        "net.cidr_merge",
        "net.cidr_contains_matches",
        "net.cidr_intersects",
        "net.cidr_overlap",
    } <= set(refused)


def test_the_allowlist_is_sorted_unique_and_declares_each_builtin() -> None:
    assert NAMES == sorted(set(NAMES))
    assert all({"name", "decl"} <= set(b) for b in DOCUMENT["builtins"])


def test_the_runtime_calls_only_allowed_builtins() -> None:
    runtime = (ROOT / "src" / "iltero_schemas" / "compiler" / "runtime.rego").read_text(encoding="utf-8")
    defined = set(re.findall(r"^([a-z_][a-z0-9_]*)\(", runtime, flags=re.MULTILINE))
    called = set(re.findall(r"\b([a-z_][a-z0-9_.]*)\(", runtime)) - defined
    assert called <= set(NAMES), called - set(NAMES)
    assert {"object.get", "array.slice", "numbers.range", "split", "count", "sprintf"} <= called


def test_features_and_keywords_are_fixed() -> None:
    assert DOCUMENT["features"] == ["rego_v1", "keywords_in_refs"]
    assert DOCUMENT["future_keywords"] == []
    assert set(DOCUMENT) == {"builtins", "future_keywords", "features", "allow_net"}


def test_the_evaluator_may_fetch_from_no_host() -> None:
    """A capabilities file without the list allows every host, so the list is written out, empty."""
    assert DOCUMENT["allow_net"] == []


def test_a_policy_that_names_a_remote_schema_is_refused_and_nothing_is_fetched(
    opa: Path, capabilities: Path, tmp_path: Path
) -> None:
    """The address is a local server that would answer, and the policy passes when its schema is written in place."""
    fetched: list[str] = []

    class Schema(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            fetched.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"type": "object", "properties": {"name": {"type": "string"}}}')

        def log_message(self, format: str, *args: object) -> None:
            """Write nothing to the test's output."""

    (tmp_path / "input.json").write_text('{"name": "a"}', encoding="utf-8")
    with TCPServer(("127.0.0.1", 0), Schema) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            in_place = _evaluate_with_schema(opa, capabilities, tmp_path, '{"type": "object"}')
            remote = _evaluate_with_schema(
                opa, capabilities, tmp_path, f'{{"$ref": "http://127.0.0.1:{server.server_address[1]}/schema"}}'
            )
        finally:
            server.shutdown()
            thread.join()
    assert in_place.returncode == 0, in_place.stdout
    assert remote.returncode != 0
    assert "remote reference loading disabled" in remote.stdout
    assert fetched == []


def _evaluate_with_schema(opa: Path, capabilities: Path, folder: Path, schema: str) -> subprocess.CompletedProcess[str]:
    """The answer, by the contract's own command line, of a policy whose comments give its input ``schema``."""
    (folder / "policy.rego").write_text(
        f"""package test

# METADATA
# scope: rule
# schemas:
#   - input: {schema}
allow if input.name == "a"
""",
        encoding="utf-8",
    )
    arguments = evaluator_arguments(
        binary=str(opa),
        capabilities_file=str(capabilities),
        module_file=str(folder / "policy.rego"),
        input_file=str(folder / "input.json"),
        timeout_seconds=30,
        query="data.test.allow",
    )
    return run_opa(opa, *arguments[1:])


def test_the_digest_is_over_the_file_bytes() -> None:
    assert CAPABILITIES_DIGEST == digest((ROOT / "src" / "iltero_schemas" / "opa" / "capabilities.json").read_bytes())


def test_the_allowlist_matches_the_pinned_binary(opa: Path) -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "refresh_capabilities.py"), str(opa), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_vectors_match_the_code() -> None:
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "refresh_vectors.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
