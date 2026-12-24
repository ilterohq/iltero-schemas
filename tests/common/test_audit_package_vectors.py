"""The audit package vectors: the sample package's files, the statements that list them and their signatures."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.audit_package import (
    AUDIT_PACKAGE_DOES_NOT_HOLD,
    STATEMENT_FILE_NAME,
    AuditPackageError,
    digest_named_by_other_record_file,
    read_audit_package_statement,
    read_envelope,
    record_path,
    run_statement_path,
    verify_audit_package_statement,
)
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.audit_package import AuditPackageStatement
from iltero_schemas.signing.envelope import dsse_signing_input
from iltero_schemas.statement import read_envelope as read_run_statement_envelope
from iltero_schemas.statement import read_run_statement
from iltero_schemas.vectors.vector_run_statements import (
    AUDIT_PACKAGE_KEY_ID,
    SUCCESSOR_AUDIT_PACKAGE_KEY_ID,
    run_statement_vector_keys,
)
from iltero_schemas.vectors.vector_trust_sets import AUDIT_PACKAGE_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

FOLDER = VECTORS / "audit_packages"
FILES = FOLDER / "files"
KEYS = run_statement_vector_keys()
NAMES = ["valid", "reissued_signing_key_revoked", "reissued_rebuilt"]
RUN_ID = "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43"


def _statement(name: str) -> AuditPackageStatement:
    return read_audit_package_statement(read_envelope((FOLDER / "statements" / f"{name}.json").read_bytes()).payload)


def test_the_sample_package_holds_one_tracked_run_with_its_other_records_and_two_placeholder_files_of_the_server() -> (
    None
):
    names = sorted(path.relative_to(FILES).as_posix() for path in FILES.rglob("*") if path.is_file())
    others = [name for name in names if name.startswith(f"runs/{RUN_ID}/other-records/root/")]
    assert len(others) == 3 and all(digest_named_by_other_record_file(name.rsplit("/", 1)[1]) for name in others)
    assert names == sorted(
        [
            run_statement_path(RUN_ID),
            record_path(RUN_ID, "root"),
            *others,
            "server-file-1.json",
            "server-file-2.bin",
        ]
    )


@pytest.mark.parametrize("name", NAMES)
def test_each_statement_lists_every_file_of_the_package_with_its_digest_and_size_and_not_itself(name: str) -> None:
    listed = {file.name: (f"sha256:{file.digest.sha256}", file.size) for file in _statement(name).subject}
    held = {
        path.relative_to(FILES).as_posix(): (digest(path.read_bytes()), path.stat().st_size)
        for path in FILES.rglob("*")
        if path.is_file()
    }
    assert listed == held
    assert STATEMENT_FILE_NAME not in listed


@pytest.mark.parametrize("name", NAMES)
def test_each_statement_is_signed_with_a_key_of_the_audit_package_purpose(name: str) -> None:
    envelope = read_envelope((FOLDER / "statements" / f"{name}.json").read_bytes())
    key = KEYS[envelope.key_id]
    assert key.purpose == "audit_package"
    assert verify_es256(key.public_key_der, dsse_signing_input(envelope.payload), envelope.signature)


def test_each_statement_is_signed_by_the_key_that_the_sample_names_for_it() -> None:
    signed_by = {name: read_envelope((FOLDER / "statements" / f"{name}.json").read_bytes()).key_id for name in NAMES}
    assert signed_by == {
        "valid": AUDIT_PACKAGE_KEY_ID,
        "reissued_signing_key_revoked": SUCCESSOR_AUDIT_PACKAGE_KEY_ID,
        "reissued_rebuilt": AUDIT_PACKAGE_KEY_ID,
    }


def test_each_reissue_replaces_the_first_statement_by_its_digest_and_key_with_its_own_reason() -> None:
    first = read_envelope((FOLDER / "statements" / "valid.json").read_bytes()).payload
    assert _statement("valid").predicate.replaces is None
    for name, reason in (("reissued_signing_key_revoked", "signing_key_revoked"), ("reissued_rebuilt", "rebuilt")):
        replaces = _statement(name).predicate.replaces
        assert replaces is not None
        assert (replaces.digest, replaces.key_id, replaces.reason) == (digest(first), AUDIT_PACKAGE_KEY_ID, reason)


def test_a_reissue_is_issued_after_the_statement_it_replaces_and_in_the_same_period() -> None:
    first, revoked, rebuilt = (_statement(name).predicate for name in NAMES)
    assert first.issued_at < rebuilt.issued_at < revoked.issued_at
    assert {(p.package_id, p.period_start, p.period_end) for p in (first, revoked, rebuilt)} == {
        (first.package_id, first.period_start, first.period_end)
    }


def test_the_run_in_the_package_ended_inside_its_period_and_belongs_to_its_server() -> None:
    run = read_run_statement(
        read_run_statement_envelope((FILES / run_statement_path(RUN_ID)).read_bytes()).payload
    ).predicate.run
    predicate = _statement("valid").predicate
    assert predicate.period_start <= run.ended_at < predicate.period_end
    assert run.server == predicate.server


def test_the_run_statement_names_the_record_in_the_package_as_its_subject() -> None:
    statement = read_run_statement(
        read_run_statement_envelope((FILES / run_statement_path(RUN_ID)).read_bytes()).payload
    )
    record = (FILES / record_path(RUN_ID, "root")).read_bytes()
    assert [(subject.name, subject.record_digest) for subject in statement.subject] == [("root", digest(record))]


def test_the_digests_file_names_each_file_and_the_payload_of_each_statement() -> None:
    digests = json.loads((FOLDER / "digests.json").read_text(encoding="utf-8"))
    expected = {
        f"files/{path.relative_to(FILES).as_posix()}": digest(path.read_bytes())
        for path in FILES.rglob("*")
        if path.is_file()
    } | {
        f"statements/{name}.json": digest(read_envelope((FOLDER / "statements" / f"{name}.json").read_bytes()).payload)
        for name in NAMES
    }
    assert digests == expected


def test_the_sample_holds_the_record_but_not_the_files_it_cites() -> None:
    held = {path.relative_to(FILES).as_posix() for path in FILES.rglob("*") if path.is_file()}
    cited = {
        reference["path"]
        for reference in json.loads((FILES / record_path(RUN_ID, "root")).read_bytes())["evidence_refs"]
    }
    assert cited
    assert not {f"runs/{RUN_ID}/{path}" for path in cited} & held


def test_the_trust_set_that_revokes_the_first_key_holds_the_successor_active() -> None:
    keys = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["audit_package_key_revoked"]
    revoked, successor = keys[AUDIT_PACKAGE_KEY_ID], keys[SUCCESSOR_AUDIT_PACKAGE_KEY_ID]
    reissued = _statement("reissued_signing_key_revoked").predicate
    assert revoked.status == "revoked" and successor.status == "active"
    assert revoked.revoked_at is not None
    assert revoked.valid_from < revoked.revoked_at < reissued.issued_at
    assert successor.valid_from <= reissued.issued_at


def test_the_first_key_is_active_in_the_trust_set_the_other_statements_verify_under() -> None:
    assert vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)["development"][AUDIT_PACKAGE_KEY_ID].status == "active"


@pytest.mark.parametrize(
    "case",
    json.loads((VECTORS / "audit_packages_invalid" / "cases.json").read_text(encoding="utf-8")),
    ids=lambda c: c["name"],
)
def test_each_invalid_statement_is_refused_with_its_message(case: dict[str, Any]) -> None:
    with pytest.raises(ValidationError) as refused:
        AuditPackageStatement.model_validate(case["statement"])
    assert str(refused.value.errors()[0]["msg"]).removeprefix("Value error, ") == case["message"]


def test_every_model_rule_but_the_file_count_has_an_invalid_statement() -> None:
    messages = {
        case["message"]
        for case in json.loads((VECTORS / "audit_packages_invalid" / "cases.json").read_text(encoding="utf-8"))
    }
    assert {
        "an audit package's period ends after it starts",
        "an audit package is issued after its period ends",
        "an audit package's period touches at most 120 calendar months",
        "an audit package lists each file once, sorted by path",
        "a listed path is a relative path of plain names, with no '..' and no leading '/'",
        "a listed path holds a name Windows reserves for a device, or a part that ends in a dot",
        "two listed paths differ only by letter case",
        "a listed path is the folder of another listed path",
        "an audit package does not list its own statement",
        "a listed path names the runs folder in another letter case",
    } <= messages


SIGNED_CASES = json.loads((VECTORS / "audit_packages_invalid" / "signed_cases.json").read_text(encoding="utf-8"))
ACCEPTED_CASES = json.loads((VECTORS / "audit_packages_valid" / "cases.json").read_text(encoding="utf-8"))
TRUST_SETS = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS)


@pytest.mark.parametrize(
    ("name", "trust_set"),
    [
        ("valid", "development"),
        ("reissued_rebuilt", "development"),
        ("reissued_signing_key_revoked", "audit_package_key_revoked"),
    ],
)
def test_each_statement_of_the_sample_verifies_under_its_trust_set(name: str, trust_set: str) -> None:
    data = (FOLDER / "statements" / f"{name}.json").read_bytes()
    verified = verify_audit_package_statement(data, TRUST_SETS[trust_set], verify_es256)
    assert verified.statement == _statement(name)
    assert verified.digest == digest(read_envelope(data).payload)


@pytest.mark.parametrize("case", SIGNED_CASES, ids=lambda c: c["name"])
def test_each_signed_statement_that_is_refused_gives_its_reason_and_message(case: dict[str, Any]) -> None:
    with pytest.raises(AuditPackageError) as refused:
        verify_audit_package_statement(
            json.dumps(case["envelope"]).encode("utf-8"), TRUST_SETS[case["trust_set"]], verify_es256
        )
    assert (refused.value.reason, str(refused.value)) == (case["reason"], case["message"])


def test_the_signed_cases_name_every_refusal_of_a_signed_statement_that_does_not_hold() -> None:
    reasons = {case["reason"] for case in SIGNED_CASES}
    assert AUDIT_PACKAGE_DOES_NOT_HOLD <= reasons
    assert {"payload_not_an_audit_package", "payload_not_canonical"} <= reasons


def test_every_signed_case_names_a_known_trust_set_and_each_trust_set_is_named_by_a_case() -> None:
    named = {case["trust_set"] for case in SIGNED_CASES + ACCEPTED_CASES}
    assert named == set(TRUST_SETS)


@pytest.mark.parametrize("case", ACCEPTED_CASES, ids=lambda c: c["name"])
def test_each_accepted_signed_statement_verifies_under_its_trust_set(case: dict[str, Any]) -> None:
    data = json.dumps(case["envelope"]).encode("utf-8")
    verified = verify_audit_package_statement(data, TRUST_SETS[case["trust_set"]], verify_es256)
    assert verified.digest == digest(read_envelope(data).payload)


def test_the_accepted_cases_hold_each_edge_of_the_verifier_that_still_accepts() -> None:
    names = {case["name"] for case in ACCEPTED_CASES}
    assert {
        "package_made_again_replacing_a_key_the_trust_set_does_not_hold",
        "package_made_again_replacing_a_revoked_key",
        "package_made_again_signed_with_the_key_it_replaces",
        "statement_signed_with_a_retired_key_issued_before_it_was_retired",
        "reissue_made_at_the_moment_the_key_it_replaces_was_revoked",
    } <= names
