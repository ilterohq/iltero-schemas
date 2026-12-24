"""Builders of the audit package vectors, for ``sign_run_statement_vectors.py``: the files of the sample package, and
the statements that list them.

The package holds one tracked run (its statement and its record, as the run statement vectors make them) and two
placeholder files of the server's own, ``server-file-1.json`` and ``server-file-2.bin``, with dummy bytes. The files are
under ``vectors/audit_packages/files/``, each at its path in the archive; each statement under
``vectors/audit_packages/statements/`` lists them. ``valid.json`` is the package, ``reissued_signing_key_revoked.json``
the one a later key signs for the one the first key signed, once that key is revoked, and ``reissued_rebuilt.json``
the one the server built again for the same period. ``listed_files`` and ``check_statements`` are what
``refresh_vectors.py`` checks the vectors against.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from run_statement_vector_builders import Signer

from iltero_schemas.audit_package import (
    RUN_STATEMENT_TIMESTAMP_FILE_NAME,
    STATEMENT_FILE_NAME,
    audit_package_payload,
    audit_package_reissue_differences,
    envelope,
    other_record_path,
    read_audit_package_statement,
    read_envelope,
    record_path,
    run_statement_path,
)
from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.audit_package import AuditPackagePredicate, PackageFile
from iltero_schemas.models.common.car import CAR
from iltero_schemas.vectors.earlier_records import earlier_records_by_digest
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import (
    ANOTHER_ORGANIZATION_ID,
    AUDIT_PACKAGE_KEY_ID,
    SUCCESSOR_AUDIT_PACKAGE_KEY_ID,
    VECTOR_ORGANIZATION_ID,
)

# The record of the one run, and the dummy files of the server's own.
RUN_RECORD = "iac/tracked_run_post_verify.json"
# What the sample timestamp file holds: the contract defines no reader of it, so any bytes do.
TIMESTAMP_BYTES = b"not a timestamp response: no reader of this version reads the file"
SERVER_FILES = {
    "server-file-1.json": canonical_bytes({"note": "a placeholder file the server added"}),
    "server-file-2.bin": bytes(range(32)),
}
# The sample package: its id, the organization it is for, its period (the run ended inside it) and when the server
# issued it. A re-issue is made later, by the server's clock.
PACKAGE_ID = "6e0a1f52-9b3d-4c7e-8a41-5d2c7f9e0b13"
PERIOD_START = "2026-10-01T00:00:00Z"
PERIOD_END = "2026-11-01T00:00:00Z"
ISSUED_AT = "2026-11-02T00:00:00Z"
REBUILT_AT = "2026-11-05T00:00:00Z"
REISSUED_AT = "2026-11-27T12:00:00Z"
SERVER = "development"
OTHER_DIGEST = "sha256:" + "0" * 63 + "1"


def package_content(run_statement: Mapping[str, Any]) -> dict[str, bytes]:
    """The files of the package, by their path in the archive, other than its statement: the statement of the run of
    ``RUN_RECORD`` (``run_statement``, its envelope), the record, every other record the statement accepts for its unit
    (the record of each earlier stage, each named by its digest), each as canonical JSON, and the server's files."""
    car = case_record({"record": RUN_RECORD})
    return {
        run_statement_path(car.run.id): canonical_bytes(run_statement),
        record_path(car.run.id, car.unit): canonical_bytes(car.model_dump(mode="json", by_alias=True)),
        **other_record_files(car),
        **SERVER_FILES,
    }


def other_record_files(car: CAR) -> dict[str, bytes]:
    """The files of the other accepted records of ``car``'s unit, by path: the record of each stage before ``car``'s
    latest, in a run folder under ``other-records/<unit>/``, each named by its digest."""
    return {
        other_record_path(car.run.id, car.unit, record_digest): data
        for record_digest, data in earlier_records_by_digest(car).items()
    }


def content_with_cited_files(content: Mapping[str, bytes]) -> dict[str, bytes]:
    """``content`` without the server's files, and with every file the record of ``RUN_RECORD`` cites, from the files
    that record kept, each at its path under its run's folder, and a timestamp beside the run's statement (bytes no
    reader reads), which no record cites."""
    car = case_record({"record": RUN_RECORD})
    kept = kept_files_of(RUN_RECORD)
    cited = {f"runs/{car.run.id}/{ref.path}": kept[ref.path] for ref in car.evidence_refs}
    timestamp = {f"runs/{car.run.id}/{RUN_STATEMENT_TIMESTAMP_FILE_NAME}": TIMESTAMP_BYTES}
    return {**{path: data for path, data in content.items() if path not in SERVER_FILES}, **cited, **timestamp}


def listed_files(content: Mapping[str, bytes]) -> list[PackageFile]:
    """``content`` as the files a statement lists: each by its path, the sha256 digest of its bytes and its size, sorted
    by path."""
    return [
        PackageFile.model_validate(
            {
                "name": name,
                "digest": {"sha256": digest(data).removeprefix("sha256:")},
                "annotations": {"size": len(data)},
            }
        )
        for name, data in sorted(content.items())
    ]


def _predicate(issued_at: str, replaces: dict[str, str] | None, **fields: str) -> AuditPackagePredicate:
    return AuditPackagePredicate.model_validate(
        {
            "package_id": PACKAGE_ID,
            "server": SERVER,
            "organization_id": VECTOR_ORGANIZATION_ID,
            "period_start": PERIOD_START,
            "period_end": PERIOD_END,
            "issued_at": issued_at,
            "replaces": replaces,
            **fields,
        }
    )


class SamplePackage:
    """The sample package's files and the keys that sign statements of it: ``signer`` holds ``AUDIT_PACKAGE_KEY_ID`` and
    ``successor`` ``SUCCESSOR_AUDIT_PACKAGE_KEY_ID``."""

    def __init__(self, content: Mapping[str, bytes], signer: Signer, successor: Signer) -> None:
        self.content = content
        self.signer, self.successor = signer, successor
        self.valid = self.signed(self.signer, AUDIT_PACKAGE_KEY_ID, ISSUED_AT)
        self.replaced_digest = digest(read_envelope(self.valid).payload)

    def signed(
        self,
        signer: Signer,
        key_id: str,
        issued_at: str,
        replaces: dict[str, str] | None = None,
        content: Mapping[str, bytes] | None = None,
        **fields: str,
    ) -> bytes:
        """The envelope of a statement of ``content`` (the sample's files by default) issued at ``issued_at``, with the
        predicate fields ``fields`` changed, signed by ``signer`` under ``key_id``."""
        files = listed_files(self.content if content is None else content)
        payload = audit_package_payload(files, _predicate(issued_at, replaces, **fields)).payload
        return envelope(payload, key_id=key_id, signature=signer.signature(payload))

    def with_cited_files(self) -> bytes:
        """The envelope of the statement of a package that holds the run, its record and every file the record cites
        (``content_with_cited_files``), signed by ``AUDIT_PACKAGE_KEY_ID``."""
        return self.signed(self.signer, AUDIT_PACKAGE_KEY_ID, ISSUED_AT, content=content_with_cited_files(self.content))

    def replacing(
        self, reason: str, digest_replaced: str | None = None, key_id: str = AUDIT_PACKAGE_KEY_ID
    ) -> dict[str, str]:
        """What a re-issue of ``valid`` names it replaces, for ``reason``: ``valid``'s digest and key, unless another
        is given."""
        return {"digest": digest_replaced or self.replaced_digest, "key_id": key_id, "reason": reason}

    def statements(self) -> dict[str, Any]:
        """The envelopes of the statements of ``STATEMENTS``, by name: ``valid``, signed by ``AUDIT_PACKAGE_KEY_ID``;
        the one ``SUCCESSOR_AUDIT_PACKAGE_KEY_ID`` signs for it once the first key is revoked; and the one the first key
        signs for the same period again."""
        return {
            "valid": json.loads(self.valid),
            "reissued_signing_key_revoked": json.loads(
                self.signed(
                    self.successor,
                    SUCCESSOR_AUDIT_PACKAGE_KEY_ID,
                    REISSUED_AT,
                    self.replacing("signing_key_revoked"),
                )
            ),
            "reissued_rebuilt": json.loads(
                self.signed(self.signer, AUDIT_PACKAGE_KEY_ID, REBUILT_AT, self.replacing("rebuilt"))
            ),
        }

    def reissue_cases(self) -> list[dict[str, Any]]:
        """The cases of ``audit_package_reissues``: the valid package, a re-issue of it, and the codes
        ``audit_package_reissue_differences`` gives, in order, with their sentences."""
        revoked, rebuilt = self.replacing("signing_key_revoked"), self.replacing("rebuilt")
        other_files = {**self.content, "server-file-3.json": canonical_bytes({"note": "another placeholder file"})}
        other_id = "7f1b2c33-4d5e-4a6f-9b70-8c9d0e1f2a3b"

        def by_first(reason: dict[str, str], at: str, **keep: Any) -> dict[str, Any]:
            signed: dict[str, Any] = json.loads(self.signed(self.signer, AUDIT_PACKAGE_KEY_ID, at, reason, **keep))
            return signed

        statements = self.statements()
        listed: list[tuple[str, dict[str, Any], list[str]]] = [
            ("reissue_for_a_revoked_key", statements["reissued_signing_key_revoked"], []),
            ("package_made_again", statements["reissued_rebuilt"], []),
            ("package_made_again_listing_other_files", by_first(rebuilt, REBUILT_AT, content=other_files), []),
            (
                "reissue_for_a_revoked_key_listing_other_files",
                by_first(revoked, REISSUED_AT, content=other_files),
                ["subjects_differ"],
            ),
            (
                "reissue_naming_another_replaced_digest",
                by_first(self.replacing("rebuilt", OTHER_DIGEST), REBUILT_AT),
                ["replaced_digest_differs"],
            ),
            (
                "reissue_naming_another_replaced_key",
                by_first(self.replacing("rebuilt", key_id=SUCCESSOR_AUDIT_PACKAGE_KEY_ID), REBUILT_AT),
                ["replaced_key_differs"],
            ),
            (
                "package_made_again_with_another_id",
                by_first(rebuilt, REBUILT_AT, package_id=other_id),
                ["predicate_differs"],
            ),
            (
                "package_made_again_of_another_server",
                by_first(rebuilt, REBUILT_AT, server="iltero.operator.example"),
                ["predicate_differs"],
            ),
            (
                "package_made_again_of_another_organization",
                by_first(rebuilt, REBUILT_AT, organization_id=ANOTHER_ORGANIZATION_ID),
                ["predicate_differs"],
            ),
            (
                "package_made_again_of_another_period_start",
                by_first(rebuilt, REBUILT_AT, period_start="2026-09-01T00:00:00Z"),
                ["predicate_differs"],
            ),
            (
                "package_made_again_of_another_period_end",
                by_first(rebuilt, REBUILT_AT, period_end="2026-10-31T00:00:00Z"),
                ["predicate_differs"],
            ),
            (
                "package_made_again_issued_at_the_same_time",
                by_first(rebuilt, ISSUED_AT),
                ["not_issued_after_the_package_it_replaces"],
            ),
            (
                "package_made_again_issued_earlier",
                by_first(rebuilt, "2026-11-01T12:00:00Z"),
                ["not_issued_after_the_package_it_replaces"],
            ),
        ]
        cases = []
        for name, reissued, codes in listed:
            found = audit_package_reissue_differences(
                self.valid, read_audit_package_statement(read_envelope(json.dumps(reissued).encode()).payload)
            )
            if [difference.reason for difference in found] != codes:
                raise ValueError(f"the case {name} gives {[difference.reason for difference in found]}")
            cases.append(
                {
                    "name": name,
                    "replaced": json.loads(self.valid),
                    "reissued": reissued,
                    "differences": codes,
                    "problems": [difference.problem for difference in found],
                }
            )
        return cases


def check_statements(folder: Path) -> dict[str, str]:
    """The digest of each statement of ``folder`` (``vectors/audit_packages``), by its path from the folder, after
    checking that it is read as an audit package statement and lists exactly the files under ``files/``: each at its
    path, with its digest and size. The signature is not checked here: the tests check it."""
    content = {path.relative_to(folder / "files").as_posix(): path.read_bytes() for path in _files(folder / "files")}
    if STATEMENT_FILE_NAME in content:
        raise ValueError("the sample package holds its own statement")
    digests = {}
    for path in sorted((folder / "statements").glob("*.json")):
        payload = read_envelope(path.read_bytes()).payload
        statement = read_audit_package_statement(payload)
        if statement.subject != listed_files(content):
            raise ValueError(f"the statement {path.name} does not list exactly the files of the sample package")
        digests[f"statements/{path.name}"] = digest(payload)
    return digests


def check_cited_files_statement(folder: Path, sample: Path) -> dict[str, str]:
    """The digest of the statement ``statement.json`` of ``folder`` (``vectors/audit_package_with_cited_files``), by its
    name, after checking that it lists exactly the files of ``content_with_cited_files`` of the files of ``sample``
    (``vectors/audit_packages``)."""
    content = {path.relative_to(sample / "files").as_posix(): path.read_bytes() for path in _files(sample / "files")}
    payload = read_envelope((folder / "statement.json").read_bytes()).payload
    if read_audit_package_statement(payload).subject != listed_files(content_with_cited_files(content)):
        raise ValueError("the statement does not list exactly the run, its record and every file the record cites")
    return {"statement.json": digest(payload)}


def _files(folder: Path) -> list[Path]:
    return sorted(path for path in folder.rglob("*") if path.is_file())


def digests_of(folder: Path) -> dict[str, str]:
    """The digest of every file under ``folder`` (``vectors/audit_packages``), by its path from the folder: of its
    bytes for a file of the package, of its payload for a statement."""
    files = {path.relative_to(folder).as_posix(): digest(path.read_bytes()) for path in _files(folder / "files")}
    return {**files, **check_statements(folder)}
