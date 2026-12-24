"""The unsigned audit package vectors: ``vectors/unsigned_audit_package_statements`` (statements read as unsigned audit
package statements, valid and refused) and ``vectors/unsigned_audit_package_archives`` (archives read by the unsigned
reader or the signed reader, and what each gives).

Nothing is signed here: an unsigned package has no signature. Its files are the sample run's statement and record (the
files of ``vectors/audit_packages``, already signed by the run statement key) and run lists of ``vectors/run_lists``
(already signed by the run list key), packed under a statement no key signs. ``cases.json`` of each folder names each
case and what reading it gives.
"""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

from audit_package_vector_builders import PACKAGE_ID, SERVER, listed_files
from es256 import verify_es256

from iltero_schemas.audit_package import (
    MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES,
    MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS,
    UNSIGNED_STATEMENT_FILE_NAME,
    AuditPackageError,
    read_audit_package,
    read_unsigned_audit_package,
    read_unsigned_audit_package_statement,
    record_path,
    unsigned_audit_package_payload,
    unsigned_statement_payload,
)
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.audit_package import (
    STATEMENT_FILE_NAME,
    UnsignedAuditPackagePredicate,
    UnsignedAuditPackageStatement,
)
from iltero_schemas.vectors.audit_package_archive_writer import archive, gzipped, header, member
from iltero_schemas.vectors.audit_package_record_vector_files import changed_record, other_records_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.vector_run_statements import VECTOR_ORGANIZATION_ID
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets

__all__ = ["UNSIGNED_ARCHIVE_VECTORS", "UNSIGNED_STATEMENT_VECTORS", "unsigned_audit_package_vectors"]

UNSIGNED_STATEMENT_VECTORS = Path(str(VECTORS)) / "unsigned_audit_package_statements"
UNSIGNED_ARCHIVE_VECTORS = Path(str(VECTORS)) / "unsigned_audit_package_archives"
SAMPLE_FILES = VECTORS / "audit_packages" / "files"
SAMPLE_RUN_FILES = (
    "runs/0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43/run-statement.json",
    "runs/0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43/units/root/car.json",
)
SIGNED_ARCHIVE = "a_package_with_its_files.tar.gz"
DEPLOY_RUN = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"
DEPLOY_RECORD = "image/tracked_run_deploy_rolled_out.json"
# Periods: the sample run ended on 29 October. The first period ends before October does, the second after it, and the
# third covers four months, the last of them not ended when the package says it was made.
CURRENT_MONTH = ("2026-10-01T00:00:00Z", "2026-10-30T12:00:00Z", "2026-10-30T12:00:00Z")
PAST_MONTH = ("2026-10-01T00:00:00Z", "2026-11-01T00:00:00Z", "2026-11-05T00:00:00Z")
DEPLOY_MONTH = ("2026-11-01T00:00:00Z", "2026-12-01T00:00:00Z", "2026-12-05T00:00:00Z")
FOUR_MONTHS = ("2026-09-01T00:00:00Z", "2026-12-10T00:00:00Z", "2026-12-10T00:00:00Z")


def _run_files() -> dict[str, bytes]:
    return {path: (SAMPLE_FILES / path).read_bytes() for path in SAMPLE_RUN_FILES}


def _deploy_run_files() -> dict[str, bytes]:
    """The files of a deploy run whose run statement accepts other records: its run statement, its record and the
    other records, each in the run's other-records folder, as the record vectors keep them."""
    entry = {
        "run_id": DEPLOY_RUN,
        "record": DEPLOY_RECORD,
        "record_set": {},
        "with_run_statement": True,
        "statement_envelope": None,
        "other_records": "in_the_package",
        "replaced": [],
    }
    data = changed_record(entry)
    held, _ = other_records_of(entry)
    return {
        f"runs/{DEPLOY_RUN}/run-statement.json": (VECTORS / "run_statements" / DEPLOY_RECORD).read_bytes(),
        record_path(DEPLOY_RUN, json.loads(data)["unit"]): data,
        **held,
    }


def _run_list(month: str) -> dict[str, bytes]:
    envelope = json.loads((VECTORS / "run_lists" / f"{month}.json").read_bytes())
    return {f"run-lists/{month}.json": canonical_bytes(envelope)}


def _predicate(period: tuple[str, str, str]) -> UnsignedAuditPackagePredicate:
    return UnsignedAuditPackagePredicate.model_validate(
        {
            "package_id": PACKAGE_ID,
            "server": SERVER,
            "organization_id": VECTOR_ORGANIZATION_ID,
            "period_start": period[0],
            "period_end": period[1],
            "issued_at": period[2],
        }
    )


def _statement_document(content: dict[str, bytes], period: tuple[str, str, str]) -> dict[str, Any]:
    """The JSON form of the unsigned statement of the files of ``content`` under ``runs/`` and ``run-lists/`` for
    ``period``."""
    statement = unsigned_audit_package_payload(listed_files(_in_layout(content)), _predicate(period)).statement
    document: dict[str, Any] = statement.model_dump(mode="json", by_alias=True)
    return document


def _in_layout(content: dict[str, bytes]) -> dict[str, bytes]:
    return {path: data for path, data in content.items() if path.startswith(("runs/", "run-lists/"))}


def _payload_outside_the_layout(content: dict[str, bytes], period: tuple[str, str, str]) -> bytes:
    """The payload of a statement that lists ``content`` as it is, whatever its paths; the builder refuses it."""
    document = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [file.model_dump(mode="json") for file in listed_files(content)],
        "predicateType": "https://iltero.com/statements/unsigned-audit-package/v1",
        "predicate": _predicate(period).model_dump(mode="json"),
    }
    return unsigned_statement_payload(UnsignedAuditPackageStatement.model_validate(document))


def _archive(payload: bytes, content: dict[str, bytes], name: str = UNSIGNED_STATEMENT_FILE_NAME) -> bytes:
    return gzipped(archive([member(name, payload), *[member(path, data) for path, data in sorted(content.items())]]))


def _unsigned_archive(content: dict[str, bytes], period: tuple[str, str, str]) -> bytes:
    return _archive(unsigned_audit_package_payload(listed_files(content), _predicate(period)).payload, content)


def _archive_view(data: bytes, reader: str) -> dict[str, Any]:
    """What reading ``data`` to its end with ``reader`` (``signed`` or ``unsigned``) gives."""
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"]
    try:
        opened = (
            read_unsigned_audit_package(io.BytesIO(data))
            if reader == "unsigned"
            else read_audit_package(io.BytesIO(data), keys, verify_es256)
        )
        files = [{"path": file.path, "size": sum(len(chunk) for chunk in file.chunks)} for file in opened.files()]
    except AuditPackageError as error:
        return {"refused": {"reason": error.reason, "message": str(error)}}
    return {"signed": opened.package.signed, "statement_digest": opened.package.digest, "files": files}


def _archives() -> list[tuple[str, bytes, str, str | None, str]]:
    """Each archive as its name, its bytes, the reader that reads it, the reason it is refused with (None for a valid
    one) and the folder of the vectors it is kept in."""
    run, october, november = _run_files(), _run_list("2026-10"), _run_list("2026-11")
    own = UNSIGNED_ARCHIVE_VECTORS.name
    valid = [
        ("an_unsigned_package_of_the_current_month", _unsigned_archive(run, CURRENT_MONTH)),
        (
            "an_unsigned_package_of_a_past_period_with_every_month_checked",
            _unsigned_archive({**run, **october}, PAST_MONTH),
        ),
        ("an_unsigned_package_holding_an_other_record", _unsigned_archive(_deploy_run_files(), DEPLOY_MONTH)),
        ("an_unsigned_package_with_no_file", _unsigned_archive({}, CURRENT_MONTH)),
        (
            "an_unsigned_package_whose_months_give_every_reason",
            _unsigned_archive({**run, **october, **november}, FOUR_MONTHS),
        ),
        (
            "an_unsigned_package_holding_a_run_list_issued_after_it",
            _unsigned_archive({**run, **october}, CURRENT_MONTH),
        ),
    ]
    cases: list[tuple[str, bytes, str, str | None, str]] = [(n, d, "unsigned", None, own) for n, d in valid]
    signed = (VECTORS / "audit_package_archives" / SIGNED_ARCHIVE).read_bytes()
    unsigned_current = valid[0][1]
    envelope = (VECTORS / "audit_packages" / "statements" / "valid.json").read_bytes()
    outside = {**run, "server-file-1.json": b"a file the server added"}
    refused: list[tuple[str, bytes, str, str]] = [
        ("a_signed_package_given_to_the_unsigned_reader", signed, "unsigned", "package_is_signed"),
        ("an_unsigned_package_given_to_the_signed_reader", unsigned_current, "signed", "package_not_signed"),
        (
            "a_signed_envelope_as_the_first_file_of_an_unsigned_package",
            _archive(envelope, run),
            "unsigned",
            "payload_not_an_unsigned_audit_package",
        ),
        (
            "a_file_outside_runs_and_run_lists",
            _archive(_payload_outside_the_layout(outside, CURRENT_MONTH), outside),
            "unsigned",
            "path_outside_the_unsigned_package_layout",
        ),
        (
            "the_signed_statement_file_listed",
            _archive(
                _payload_outside_the_layout({STATEMENT_FILE_NAME: b"{}"}, CURRENT_MONTH), {STATEMENT_FILE_NAME: b"{}"}
            ),
            "unsigned",
            "path_outside_the_unsigned_package_layout",
        ),
        (
            "the_unsigned_statement_file_listed",
            _archive(
                _payload_outside_the_layout({UNSIGNED_STATEMENT_FILE_NAME: b"{}"}, CURRENT_MONTH),
                {UNSIGNED_STATEMENT_FILE_NAME: b"{}"},
            ),
            "unsigned",
            "path_outside_the_unsigned_package_layout",
        ),
        (
            "a_statement_larger_than_its_cap",
            gzipped(archive([header(UNSIGNED_STATEMENT_FILE_NAME, MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_BYTES + 1)])),
            "unsigned",
            "statement_file_too_large",
        ),
        (
            "a_zero_block_as_the_first_file",
            gzipped(archive([])),
            "unsigned",
            "first_file_not_the_statement",
        ),
    ]
    for name, data, reader, reason in refused:
        folder = "audit_package_archives" if name == "a_signed_package_given_to_the_unsigned_reader" else own
        cases.append((name, data, reader, reason, folder))
    return cases


def _archive_vectors() -> dict[Path, bytes]:
    written: dict[Path, bytes] = {}
    described = []
    for name, data, reader, expected, folder in _archives():
        view = _archive_view(data, reader)
        given = view["refused"]["reason"] if "refused" in view else None
        if given != expected:
            raise ValueError(f"the archive {name} gives {given}, not {expected}")
        file = SIGNED_ARCHIVE if folder != UNSIGNED_ARCHIVE_VECTORS.name else f"{name}.tar.gz"
        if folder == UNSIGNED_ARCHIVE_VECTORS.name:
            written[UNSIGNED_ARCHIVE_VECTORS / file] = data
        described.append({"name": name, "archive": file, "archive_folder": folder, "reader": reader, **view})
    written[UNSIGNED_ARCHIVE_VECTORS / "cases.json"] = json.dumps(described, indent=2).encode("utf-8") + b"\n"
    return written


def _statement_cases() -> list[tuple[str, bytes, str | None]]:
    """Each statement payload as its name, its bytes and the reason it is refused with (None for a valid one)."""
    run, october = _run_files(), _run_list("2026-10")
    document = _statement_document({**run, **october}, PAST_MONTH)

    def changed(**predicate: Any) -> bytes:
        edited = json.loads(json.dumps(document))
        edited["predicate"].update(predicate)
        return canonical_bytes(edited)

    def with_type(**fields: Any) -> bytes:
        return canonical_bytes({**document, **fields})

    pretty = json.dumps(document, indent=2).encode("utf-8")
    outside = {**run, "server-file-1.json": b"a file the server added"}
    refused = "payload_not_an_unsigned_audit_package"
    layout = "path_outside_the_unsigned_package_layout"
    valid = canonical_bytes(document)
    return [
        ("a_valid_statement", valid, None),
        (
            "a_payload_with_more_objects_than_a_statement_holds",
            b"{" * (MAX_UNSIGNED_AUDIT_PACKAGE_PAYLOAD_OBJECTS + 1),
            refused,
        ),
        ("a_payload_with_a_byte_order_mark", b"\xef\xbb\xbf" + valid, refused),
        ("a_payload_that_names_a_key_twice", b'{"_type":"https://in-toto.io/Statement/v1",' + valid[1:], refused),
        ("a_payload_that_is_not_utf_8", valid[:-1] + b',"note":"\xff"}', refused),
        ("a_payload_with_a_lone_surrogate", valid.replace(SERVER.encode(), b"\\ud800", 1), refused),
        ("a_payload_nested_too_deep", b"[" * 2000 + b"]" * 2000, refused),
        ("a_statement_that_names_a_package_it_replaces", changed(replaces=None), refused),
        ("a_period_that_ends_before_it_starts", changed(period_end="2026-09-01T00:00:00Z"), refused),
        (
            "a_period_of_more_calendar_months_than_a_package_covers",
            changed(
                period_start="2016-01-01T00:00:00Z", period_end="2026-02-01T00:00:00Z", issued_at="2026-02-01T00:00:00Z"
            ),
            refused,
        ),
        ("a_package_issued_before_its_period_ends", changed(issued_at="2026-10-31T00:00:00Z"), refused),
        (
            "a_statement_with_the_predicate_type_of_a_signed_package",
            with_type(predicateType="https://iltero.com/statements/audit-package/v1"),
            refused,
        ),
        ("a_statement_that_is_not_canonical_json", pretty, "payload_not_canonical"),
        ("a_signed_envelope", (VECTORS / "audit_packages" / "statements" / "valid.json").read_bytes(), refused),
        ("a_file_outside_runs_and_run_lists", _payload_outside_the_layout(outside, PAST_MONTH), layout),
        (
            "the_signed_statement_file_listed",
            _payload_outside_the_layout({STATEMENT_FILE_NAME: b"{}"}, PAST_MONTH),
            layout,
        ),
        (
            "the_unsigned_statement_file_listed",
            _payload_outside_the_layout({UNSIGNED_STATEMENT_FILE_NAME: b"{}"}, PAST_MONTH),
            layout,
        ),
    ]


def _statement_vectors() -> dict[Path, bytes]:
    described = []
    for name, payload, expected in _statement_cases():
        try:
            statement = read_unsigned_audit_package_statement(payload)
        except AuditPackageError as error:
            if error.reason != expected:
                raise ValueError(f"the statement {name} is refused with {error.reason}, not {expected}") from None
            outcome: dict[str, Any] = {"refused": {"reason": error.reason, "message": str(error)}}
        else:
            if expected is not None:
                raise ValueError(f"the statement {name} is read, not refused with {expected}")
            outcome = {"statement_digest": statement.digest}
        try:
            text = {"payload": payload.decode("utf-8")}
        except UnicodeDecodeError:
            # A payload that is not UTF-8 has no JSON text form, so the case holds its bytes in base64.
            text = {"payload_base64": base64.b64encode(payload).decode("ascii")}
        described.append({"name": name, **text, **outcome})
    return {UNSIGNED_STATEMENT_VECTORS / "cases.json": json.dumps(described, indent=2).encode("utf-8") + b"\n"}


def unsigned_audit_package_vectors() -> dict[Path, bytes]:
    """The archives of ``unsigned_audit_package_archives`` and their ``cases.json``, and the ``cases.json`` of
    ``unsigned_audit_package_statements``. Raises ``ValueError`` when a case does not give the result it is meant to."""
    return _archive_vectors() | _statement_vectors()
