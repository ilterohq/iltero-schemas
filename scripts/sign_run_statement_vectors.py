"""Sign the run statement vectors again, each with the same development key as before.

``refresh_vectors.py`` checks and digests the signed vectors but signs nothing; this script signs them. A key is
worked out from its key id and a signature from what it signs (``vector_keys.py``), so signing again changes only the
vectors whose content changed. It makes nine development keys, ``dev-run-statements`` of the development server,
``dev-operator-run-statements`` of the sample operator's, ``dev-audit-packages``, a key of the audit package
purpose of the development server, ``dev-audit-packages-successor``, a later key of that purpose that re-issues an
audit package, and ``dev-run-statements-successor`` and ``dev-run-statements-second-successor``, later keys of the
development server that re-issue statements. It writes them as the keys of the development trust file
``vectors/signing_keys/run_statements.json``, and signs with them. A case that needs a key no trust file lists is
signed with ``dev-unlisted``:

- ``vectors/run_statements/<change type>/<record>.json``: the statement of each record of a tracked run under
  ``vectors/records``, as the server that opened the run would sign it when the run ended. Its subject is the record's
  digest, so a record that changes needs this script run again (a test finds a stale statement);
- ``vectors/run_statements_invalid/<change type>/cases.json`` and ``payload_rule_cases.json`` (the cases whose payload
  the model refuses), and ``run_statements_valid/<change type>/cases.json``:
  each case of ``run_statement_vector_cases.py``, with its envelope and what reading it with its record gives. The
  script checks that the package agrees with each case before it writes anything;
- ``vectors/audit_packages/``: the sample audit package's files (``files/``) and the statements that list them
  (``statements/``), signed with the audit package keys (``audit_package_vector_builders.py``);
- ``vectors/audit_package_with_cited_files/statement.json``: the statement of a package that holds the run, its record
  and every file the record cites, signed with ``dev-audit-packages``;
- ``vectors/audit_packages_invalid/signed_cases.json`` and ``audit_packages_valid/cases.json``: each signed audit
  package statement that is refused or accepted, with the trust set it is checked under
  (``audit_package_vector_verification_cases.py``);
- ``vectors/admission/image/cases.json``: each case of ``image_admission_vector_cases.py``, a build's record and run
  statement attached to an image, with the decision ``admit_image`` gives it (the script checks each reason);
- ``vectors/run_statement_reissues/cases.json``: each case of ``reissue_differences``
  (``run_statement_vector_reissue_cases.py``), checked the same way;
- ``vectors/run_lists/`` and the run list cases beside it: the sample chain of run lists, signed with the run list
  keys ``dev-run-lists``, ``dev-run-lists-successor`` and the operator's ``dev-operator-run-lists``
  (``run_list_vector_files.py``).

Run ``refresh_vectors.py`` afterwards to update the digests.

Usage: python scripts/sign_run_statement_vectors.py
"""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from audit_package_vector_builders import SamplePackage, package_content
from audit_package_vector_verification_cases import accepted_cases as audit_package_accepted_cases
from audit_package_vector_verification_cases import cases as audit_package_signed_cases
from es256 import verify_es256
from image_admission_vector_cases import admission_cases
from pydantic import ValidationError
from run_list_vector_builders import statements_naming_run_lists
from run_list_vector_files import run_list_vector_files
from run_statement_vector_builders import Signer, payload_of
from run_statement_vector_cases import cases
from run_statement_vector_reissue_cases import SECOND_SUCCESSOR_VALID_FROM, SUCCESSOR_VALID_FROM, ReissueCases

from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.statement import (
    RunStatementError,
    compare_record,
    read_envelope,
    read_run_statement,
    reissue_differences,
    verify_run_statement,
)
from iltero_schemas.statement.reasons import PAYLOAD_NOT_A_RUN_STATEMENT
from iltero_schemas.trust import TRUST_FILE_KIND, KeyPurpose, SigningKey
from iltero_schemas.vectors.vector_run_lists import (
    OPERATOR_RUN_LIST_KEY_ID,
    RUN_LIST_KEY_ID,
    SUCCESSOR_RUN_LIST_KEY_ID,
)
from iltero_schemas.vectors.vector_run_lists import SUCCESSOR_VALID_FROM as RUN_LIST_SUCCESSOR_VALID_FROM
from iltero_schemas.vectors.vector_run_statement_cases import case_kept_files, case_record
from iltero_schemas.vectors.vector_run_statements import (
    AUDIT_PACKAGE_KEY_ID,
    OPERATOR_RUN_STATEMENT_KEY_ID,
    OPERATOR_SERVER,
    RUN_STATEMENT_KEY_ID,
    SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID,
    SUCCESSOR_AUDIT_PACKAGE_KEY_ID,
    SUCCESSOR_RUN_STATEMENT_KEY_ID,
    tracked_records,
)
from iltero_schemas.vectors.vector_signing_keys import DEVELOPMENT_SERVER, active_key_entry
from iltero_schemas.vectors.vector_trust_sets import (
    AUDIT_PACKAGE_TRUST_SETS,
    RUN_LIST_TRUST_SETS,
    RUN_STATEMENT_TRUST_SETS,
    vector_trust_sets,
)

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "src" / "iltero_schemas" / "vectors"
# The time the first three keys' status began, before every vector run ended.
VALID_FROM = "2026-01-01T00:00:00Z"


def _write(path: Path, document: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def outcome(case: Mapping[str, Any], trust_sets: Mapping[str, Mapping[str, SigningKey]]) -> dict[str, Any]:
    """What reading the case gives with the package: the refusal's reason code, or what comparing it found."""
    data = json.dumps(case["envelope"]).encode("utf-8")
    try:
        trust = trust_sets[case["trust_set"]]
        verified = verify_run_statement(data, trust, verify_es256)
    except RunStatementError as error:
        if error.reason != PAYLOAD_NOT_A_RUN_STATEMENT:
            return {"refused": error.reason}
        return {"refused": error.reason, "payload_rule": payload_rule(data)}
    found = compare_record(case_record(case), verified, trust, case_kept_files(case), case.get("unpackaged_paths"))
    return {
        "differences": [difference.reason for difference in found.differences],
        "listed_as": found.listed_as,
        "replaced_by": found.replaced_by,
        "notes": [note.reason for note in found.notes],
        "not_compared": [{"stage": skipped.stage, "part": skipped.part} for skipped in found.not_compared],
    }


def payload_rule(data: bytes) -> str:
    """The first rule the payload of the envelope ``data`` breaks, as the run statement model says it."""
    try:
        RunStatement.model_validate(strict_json(read_envelope(data).payload, "a payload"))
    except ValidationError as error:
        return str(error.errors()[0]["msg"]).removeprefix("Value error, ")
    return "none"


def reissue_outcome(case: Mapping[str, Any]) -> list[str]:
    """The codes ``reissue_differences`` gives the re-issue case ``case``, in order."""
    replaced = json.dumps(case["replaced"]).encode("utf-8")
    reissued = read_run_statement(read_envelope(json.dumps(case["reissued"]).encode("utf-8")).payload)
    return [found.reason for found in reissue_differences(replaced, reissued)]


def _expected(case: Mapping[str, Any]) -> dict[str, Any]:
    if "refused" in case:
        keys: tuple[str, ...] = ("refused", "payload_rule") if "payload_rule" in case else ("refused",)
    else:
        keys = ("differences", "listed_as", "replaced_by", "notes", "not_compared")
    return {key: case[key] for key in keys}


def main() -> int:
    signer, operator = Signer(RUN_STATEMENT_KEY_ID), Signer(OPERATOR_RUN_STATEMENT_KEY_ID)
    audit_package, audit_package_successor = Signer(AUDIT_PACKAGE_KEY_ID), Signer(SUCCESSOR_AUDIT_PACKAGE_KEY_ID)
    successor = Signer(SUCCESSOR_RUN_STATEMENT_KEY_ID)
    second_successor = Signer(SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID)
    run_list, run_list_successor = Signer(RUN_LIST_KEY_ID), Signer(SUCCESSOR_RUN_LIST_KEY_ID)
    operator_run_list = Signer(OPERATOR_RUN_LIST_KEY_ID)
    keys: list[tuple[Signer, str, KeyPurpose, str, str]] = [
        (signer, RUN_STATEMENT_KEY_ID, "run_statement", DEVELOPMENT_SERVER, VALID_FROM),
        (operator, OPERATOR_RUN_STATEMENT_KEY_ID, "run_statement", OPERATOR_SERVER, VALID_FROM),
        (audit_package, AUDIT_PACKAGE_KEY_ID, "audit_package", DEVELOPMENT_SERVER, VALID_FROM),
        (
            audit_package_successor,
            SUCCESSOR_AUDIT_PACKAGE_KEY_ID,
            "audit_package",
            DEVELOPMENT_SERVER,
            SUCCESSOR_VALID_FROM,
        ),
        (successor, SUCCESSOR_RUN_STATEMENT_KEY_ID, "run_statement", DEVELOPMENT_SERVER, SUCCESSOR_VALID_FROM),
        (
            second_successor,
            SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID,
            "run_statement",
            DEVELOPMENT_SERVER,
            SECOND_SUCCESSOR_VALID_FROM,
        ),
        (run_list, RUN_LIST_KEY_ID, "run_list", DEVELOPMENT_SERVER, VALID_FROM),
        (run_list_successor, SUCCESSOR_RUN_LIST_KEY_ID, "run_list", DEVELOPMENT_SERVER, RUN_LIST_SUCCESSOR_VALID_FROM),
        (operator_run_list, OPERATOR_RUN_LIST_KEY_ID, "run_list", OPERATOR_SERVER, VALID_FROM),
    ]
    entries = [
        active_key_entry(key.public_der, key_id=key_id, purpose=purpose, server=server, valid_from=valid_from)
        for key, key_id, purpose, server, valid_from in sorted(keys, key=lambda named: named[1])
    ]
    trust_file = {"apiVersion": API_VERSION, "kind": TRUST_FILE_KIND, "keys": entries}
    # The trust sets over these keys, read before their trust file is written.
    trust_files = {"signing_keys/run_statements.json": json.dumps(trust_file).encode("utf-8")}
    trust_sets = vector_trust_sets(RUN_STATEMENT_TRUST_SETS, trust_files)
    statements = {name: signer.envelope(payload_of({"record": name})) for name in tracked_records()}
    statements = statements_naming_run_lists(signer, statements)
    reissues = ReissueCases(signer, successor, second_successor)
    listed = cases(signer, operator, audit_package, reissues)
    reissue_cases = reissues.difference_cases()
    admission = admission_cases(signer, run_list, RUN_LIST_KEY_ID, trust_sets)
    # The package reads each statement and case as written before anything is written.
    wrong = [
        f"{folder}: {case['name']} gives {found}"
        for folder, folder_cases in listed.items()
        for case in folder_cases
        if (found := outcome(case, trust_sets)) != _expected(case)
    ]

    def plain(name: str) -> dict[str, Any]:
        """What a statement read with its own record gives: no difference, and the note of a deploy of an external
        image."""
        record = json.loads((VECTORS / "records" / name).read_text(encoding="utf-8"))
        external = record["change"].get("accepted_external_image")
        note = (
            "external_image_accepted_by_its_digest"
            if external and external["scan"] is None
            else "external_image_scanned"
        )
        return {
            "differences": [],
            "listed_as": "subject",
            "replaced_by": None,
            "notes": [note] if external else [],
            "not_compared": [],
        }

    wrong += [
        f"run_statements/{name} gives {found}"
        for name, statement in statements.items()
        if (found := outcome({"envelope": statement, "trust_set": "development", "record": name}, trust_sets))
        != plain(name)
    ]
    wrong += [
        f"run_statement_reissues: {case['name']} gives {differences}"
        for case in reissue_cases
        if (differences := reissue_outcome(case)) != case["differences"]
    ]
    if wrong:
        print("\n".join(wrong), file=sys.stderr)
        return 1
    _write(VECTORS / "signing_keys" / "run_statements.json", trust_file)
    for name, statement in statements.items():
        _write(VECTORS / "run_statements" / name, statement)
    for file, file_cases in listed.items():
        _write(VECTORS / f"{file}.json", file_cases)
    _write(VECTORS / "run_statement_reissues" / "cases.json", reissue_cases)
    _write(VECTORS / "admission" / "image" / "cases.json", admission)
    package = VECTORS / "audit_packages"
    content = package_content(statements["iac/tracked_run_post_verify.json"])
    for path, data in content.items():
        (package / "files" / path).parent.mkdir(parents=True, exist_ok=True)
        (package / "files" / path).write_bytes(data)
    sample = SamplePackage(content, audit_package, audit_package_successor)
    for name, signed in sample.statements().items():
        _write(package / "statements" / f"{name}.json", signed)
    _write(VECTORS / "audit_package_with_cited_files" / "statement.json", json.loads(sample.with_cited_files()))
    _write(VECTORS / "audit_package_reissues" / "cases.json", sample.reissue_cases())
    package_trust_sets = vector_trust_sets(AUDIT_PACKAGE_TRUST_SETS, trust_files)
    _write(
        VECTORS / "audit_packages_invalid" / "signed_cases.json",
        audit_package_signed_cases(sample, signer, package_trust_sets),
    )
    _write(VECTORS / "audit_packages_valid" / "cases.json", audit_package_accepted_cases(sample, package_trust_sets))
    signers = {
        "run_list": run_list,
        "successor": run_list_successor,
        "operator": operator_run_list,
        "run_statement": signer,
        "audit_package": audit_package,
    }
    for name, document in run_list_vector_files(
        signers,
        statements,
        reissues,
        vector_trust_sets(RUN_LIST_TRUST_SETS, trust_files),
        trust_sets,
        package_trust_sets,
    ).items():
        _write(VECTORS / name, document)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
