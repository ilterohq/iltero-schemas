"""The parts of the scanner pin's refresh that check a signed program's release without the network: where each
signed program is published and who must have signed it, what the certificate in a Sigstore bundle states, and the
waiting period a release must have been published for. ``refresh_scanner_pin.py`` uses them; the tests check them.

A signed program is a scanner shipped as one program per platform, whose release workflow signs the release's
checksums file with a short-lived Sigstore certificate. The certificate states, in extensions Sigstore's certificate
authority (Fulcio) writes from the workflow's token, the repository, ref, commit, trigger, runner and token subject of
the run that signed. Every signed program is checked against the same closed set of these values; only the expected
values differ, and they are written here, reviewed like the pin.
"""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from datetime import datetime

from cryptography import x509

from iltero_schemas.scanners.common.pin_values import WAITING_PERIOD

OIDC_ISSUER = "https://token.actions.githubusercontent.com"
RUNNER_ENVIRONMENT = "github-hosted"
# The certificate extension of each signer binding the pin records, by Fulcio's object identifier: each holds one
# DER-encoded UTF-8 string.
CERTIFICATE_EXTENSIONS = {
    "certificate_oidc_issuer": "1.3.6.1.4.1.57264.1.8",
    "build_signer_digest": "1.3.6.1.4.1.57264.1.10",
    "runner_environment": "1.3.6.1.4.1.57264.1.11",
    "source_repository": "1.3.6.1.4.1.57264.1.12",
    "source_commit": "1.3.6.1.4.1.57264.1.13",
    "source_repository_ref": "1.3.6.1.4.1.57264.1.14",
    "source_repository_id": "1.3.6.1.4.1.57264.1.15",
    "source_repository_owner_id": "1.3.6.1.4.1.57264.1.17",
    "workflow_trigger": "1.3.6.1.4.1.57264.1.20",
    "token_subject": "1.3.6.1.4.1.57264.1.24",
}
_UTF8_STRING = 0x0C


@dataclass(frozen=True)
class ProgramAsset:
    """One platform's release archive, in the policy evaluator's platform words; ``{version}`` stands for the
    release."""

    platform: str
    archive: str
    archive_format: str
    program: str


@dataclass(frozen=True)
class SignedProgramSource:
    """Where a signed program is published and who must have signed its checksums file: the GitHub repository by name
    and by the numeric ids of the repository and its owner, the workflow that signs, the ref and trigger it signs from
    and the subject of its token (``{tag}`` stands for the release tag), and its archives."""

    repository: str
    repository_id: str
    owner_id: str
    workflow: str
    signer_ref: str
    trigger: str
    token_subject: str
    checksums_file: str
    assets: tuple[ProgramAsset, ...]

    def bindings(self, tag: str, commit: str) -> dict[str, str]:
        """Every signer binding the certificate of release ``tag`` at ``commit`` must state, by its pin field."""
        ref = self.signer_ref.format(tag=tag)
        return {
            "certificate_identity": f"https://github.com/{self.repository}/{self.workflow}@{ref}",
            "certificate_oidc_issuer": OIDC_ISSUER,
            "source_repository": f"https://github.com/{self.repository}",
            "source_repository_id": self.repository_id,
            "source_repository_owner_id": self.owner_id,
            "source_repository_ref": ref,
            "source_commit": commit,
            "build_signer_digest": commit,
            "workflow_trigger": self.trigger,
            "runner_environment": RUNNER_ENVIRONMENT,
            "token_subject": self.token_subject.format(tag=tag),
        }


def _assets(name: str, archives: dict[str, str]) -> tuple[ProgramAsset, ...]:
    """Each platform's archive; a Windows archive is a zip file holding ``<name>.exe``, any other a gzipped tar file
    holding ``<name>``."""
    return tuple(
        ProgramAsset(platform, archive, "zip" if archive.endswith(".zip") else "tar.gz",
                     f"{name}.exe" if platform.startswith("windows") else name)
        for platform, archive in archives.items()
    )  # fmt: skip


# Each signed program the pin may hold. Trivy signs from its release tag on a push; Grype signs from its main branch by
# a manual dispatch of its release workflow, at the commit its tag names.
SIGNED_PROGRAMS: dict[str, SignedProgramSource] = {
    "grype": SignedProgramSource(
        repository="anchore/grype",
        repository_id="267054247",
        owner_id="16208487",
        workflow=".github/workflows/release.yaml",
        signer_ref="refs/heads/main",
        trigger="workflow_dispatch",
        token_subject="repo:anchore/grype:environment:release",  # noqa: S106 - a token's subject, not a secret
        checksums_file="grype_{version}_checksums.txt",
        assets=_assets(
            "grype",
            {
                "darwin-aarch64": "grype_{version}_darwin_arm64.tar.gz",
                "darwin-x86_64": "grype_{version}_darwin_amd64.tar.gz",
                "linux-aarch64": "grype_{version}_linux_arm64.tar.gz",
                "linux-x86_64": "grype_{version}_linux_amd64.tar.gz",
                "windows-x86_64": "grype_{version}_windows_amd64.zip",
            },
        ),
    ),
    "trivy": SignedProgramSource(
        repository="aquasecurity/trivy",
        repository_id="180687624",
        owner_id="12783832",
        workflow=".github/workflows/reusable-release.yaml",
        signer_ref="refs/tags/{tag}",
        trigger="push",
        token_subject="repo:aquasecurity/trivy:ref:refs/tags/{tag}",  # noqa: S106 - a token's subject, not a secret
        checksums_file="trivy_{version}_checksums.txt",
        assets=_assets(
            "trivy",
            {
                "darwin-aarch64": "trivy_{version}_macOS-ARM64.tar.gz",
                "darwin-x86_64": "trivy_{version}_macOS-64bit.tar.gz",
                "linux-aarch64": "trivy_{version}_Linux-ARM64.tar.gz",
                "linux-x86_64": "trivy_{version}_Linux-64bit.tar.gz",
                "windows-x86_64": "trivy_{version}_windows-64bit.zip",
            },
        ),
    ),
}


def _utf8_string(der: bytes, field: str) -> str:
    if len(der) < 2 or der[0] != _UTF8_STRING:
        raise SystemExit(f"the certificate's {field} is not one UTF-8 string")
    length, start = der[1], 2
    if length & 0x80:
        size = length & 0x7F
        length, start = int.from_bytes(der[2 : 2 + size], "big"), 2 + size
    if start + length != len(der):
        raise SystemExit(f"the certificate's {field} is not one UTF-8 string")
    return der[start:].decode("utf-8")


def certificate_bindings(bundle: bytes) -> dict[str, str | int]:
    """The signer bindings the certificate in a Sigstore ``bundle`` states, by their pin field, and the bundle's
    transparency log index. Raises ``SystemExit`` naming a binding the certificate does not state: the pin records each
    for every signed program."""
    material = json.loads(bundle)["verificationMaterial"]
    certificate = x509.load_der_x509_certificate(base64.b64decode(material["certificate"]["rawBytes"]))
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    identities = names.get_values_for_type(x509.UniformResourceIdentifier)
    if len(identities) != 1:
        raise SystemExit("the certificate names not exactly one workflow identity")
    stated: dict[str, str | int] = {"certificate_identity": identities[0]}
    extensions = {extension.oid.dotted_string: extension.value for extension in certificate.extensions}
    for field, oid in CERTIFICATE_EXTENSIONS.items():
        value = extensions.get(oid)
        if not isinstance(value, x509.UnrecognizedExtension):
            raise SystemExit(f"the certificate does not state its {field}")
        stated[field] = _utf8_string(value.value, field)
    stated["transparency_log_index"] = int(material["tlogEntries"][0]["logIndex"])
    return stated


def binding_differences(stated: dict[str, str | int], expected: dict[str, str]) -> list[str]:
    """Each binding the certificate states differently from ``expected``, as a sentence."""
    return [
        f"the certificate states {field} {stated.get(field)!r}, not {value!r}"
        for field, value in expected.items()
        if stated.get(field) != value
    ]


def waiting_period_problem(published_at: datetime, pinned_at: datetime, reason: str | None) -> str | None:
    """Why a release published at ``published_at`` may not be pinned at ``pinned_at``: less than ``WAITING_PERIOD``
    before it, to the second, with no reason given, or a reason that is blank. None when it may."""
    if reason is not None and not reason.strip():
        return "a release pinned early gives the reason"
    if reason is None and published_at + WAITING_PERIOD > pinned_at:
        return (
            f"a release published at {published_at.isoformat()} is younger than the {WAITING_PERIOD.days}-day waiting "
            "period; pin it with --pinned-early-reason and the reason"
        )
    return None
