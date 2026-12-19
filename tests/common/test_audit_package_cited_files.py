"""The files a record cites, checked against the files an audit package holds."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    CITED_FILE_PROBLEMS,
    GIVEN_FILE_DIFFERS,
    MAX_AUDIT_PACKAGE_ARCHIVE_BYTES,
    MAX_AUDIT_PACKAGE_FILES,
    MAX_GIVEN_FILES,
    MAX_GIVEN_FILES_BYTES,
    NO_GIVEN_FILES,
    CitedFiles,
    PackagedRun,
    cited_file_store_key,
    cited_files,
    given_files_not_cited,
    run_store_digests,
)
from iltero_schemas.canonical import digest
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.vectors.audit_package_run_inputs import (
    CITING_RECORD,
    RUN_FOLDER,
    RUN_ID,
    changed_byte,
    cited_files_of,
    package_listing,
    sample_record,
    sample_run_statement,
)
from iltero_schemas.vectors.kept_files import kept_files_of
from tests.conftest import VECTORS

CASES = json.loads((VECTORS / "audit_package_runs" / "cases.json").read_text(encoding="utf-8"))


def _cited(left_out: Any = (), **changed: dict[str, Any]) -> dict[str, Any]:
    return _given_case(left_out=left_out, changed=changed)


def _paths() -> list[str]:
    return list(dict.fromkeys(ref.path for ref in sample_record().evidence_refs))


def test_a_cited_file_in_the_package_with_the_digest_and_size_the_record_names_is_no_problem() -> None:
    found = _cited()
    assert found["problems"] == [] and found["not_held"] == []


def test_a_cited_file_with_another_digest_is_not_the_file_the_record_names() -> None:
    path = _paths()[0]
    found = _cited(**{path: {"digest": "sha256:" + "1" * 64}})
    assert [(p["reason"], p["path"]) for p in found["problems"]] == [("cited_file_differs", path)]
    assert found["problems"][0]["reason"] in CITED_FILE_PROBLEMS


def test_a_cited_file_with_another_size_is_not_the_file_the_record_names() -> None:
    path = _paths()[0]
    assert [p["path"] for p in _cited(**{path: {"size": 1}})["problems"]] == [path]


def test_a_cited_file_the_package_does_not_hold_is_given_as_the_record_names_it_and_is_no_problem() -> None:
    everything = _given_case()
    assert everything["problems"] == []
    by_path = {ref.path: ref for ref in sample_record().evidence_refs}
    assert [(f["path"], f["digest"], f["size"]) for f in everything["not_held"]] == [
        (path, by_path[path].digest, by_path[path].size_bytes) for path in _paths()
    ]


def test_a_cited_file_is_looked_for_under_its_runs_folder() -> None:
    path = _paths()[0]
    left = [file["path"] for file in _given_case(left_out=[path])["not_held"]]
    assert left == [path]


def test_the_listing_of_the_files_not_held_is_each_path_digest_and_size_separated_by_commas() -> None:
    found = _given_case(left_out=_paths()[:2])
    first, second = found["not_held"]
    assert (
        found["listing"]
        == f"{first['path']} {first['digest']} {first['size']}, {second['path']} {second['digest']} {second['size']}"
    )


def _given_case(**fields: Any) -> dict[str, Any]:
    return cited_files_of(
        {"left_out": "all", "changed": {}, "given": [], "given_changed": [], "given_a_file_nothing_cites": False}
        | fields
    )


class _Given(dict[str, bytes]):
    """Given files that remember which keys were asked for, and raise ``error`` for the key ``fails_at``."""

    def __init__(self, files: dict[str, bytes], fails_at: str | None = None, error: Exception | None = None) -> None:
        super().__init__(files)
        self.asked: list[str] = []
        self._fails_at, self._error = fails_at, error

    def __getitem__(self, key: str) -> bytes:
        self.asked.append(key)
        if key == self._fails_at and self._error is not None:
            raise self._error
        return super().__getitem__(key)


def _store() -> dict[str, bytes]:
    kept = kept_files_of(CITING_RECORD)
    return {cited_file_store_key(RUN_ID, ref.digest): kept[ref.path] for ref in sample_record().evidence_refs}


def _check(given: Mapping[str, bytes], held: tuple[str, ...] = ()) -> CitedFiles:
    car = sample_record()
    listing = {
        f"{RUN_FOLDER}/{ref.path}": (ref.digest, ref.size_bytes) for ref in car.evidence_refs if ref.path in held
    }
    return cited_files(car, PackagedRun(RUN_ID, None, {}, ()), package_listing(listing), given)


def test_a_cited_file_given_with_the_digest_and_size_the_record_names_is_held_from_the_reader() -> None:
    found = _check(_store())
    assert found.problems == () and found.not_held == () and found.complete
    assert set(found.sources.values()) == {"given"} and set(found.sources) == set(_paths())


def test_a_cited_file_given_with_other_bytes_is_given_file_differs() -> None:
    store = _store()
    path = _paths()[0]
    key = cited_file_store_key(RUN_ID, next(r.digest for r in sample_record().evidence_refs if r.path == path))
    store[key] = changed_byte(store[key])
    found = _check(store)
    assert [(p.reason, p.path) for p in found.problems] == [(GIVEN_FILE_DIFFERS, path)]
    assert found.problems[0].problem == "a file given beside the package is not the file the record names"
    assert GIVEN_FILE_DIFFERS in CITED_FILE_PROBLEMS and not found.complete and path not in found.sources


def test_a_file_given_wrong_is_told_apart_from_a_file_not_given() -> None:
    store = _store()
    first, second = (
        cited_file_store_key(RUN_ID, next(r.digest for r in sample_record().evidence_refs if r.path == path))
        for path in _paths()[:2]
    )
    store[first] = changed_byte(store[first])
    del store[second]
    found = _check(store)
    assert [p.path for p in found.problems] == [_paths()[0]]
    assert [f.path for f in found.not_held] == [_paths()[1]]


def test_a_file_the_package_holds_is_checked_against_the_package_and_the_given_copy_is_not_read() -> None:
    given = _Given(_store())
    found = _check(given, held=tuple(_paths()))
    assert found.complete and set(found.sources.values()) == {"package"} and given.asked == []


def test_a_cited_file_neither_held_nor_given_is_not_held() -> None:
    found = _check({})
    assert found.problems == () and not found.complete
    assert [f.path for f in found.not_held] == _paths()


def test_a_missing_key_means_not_given_and_other_errors_pass_through() -> None:
    store = _store()
    key = cited_file_store_key(RUN_ID, sample_record().evidence_refs[0].digest)
    assert _check(_Given(store, key, KeyError(key))).not_held != ()
    with pytest.raises(PermissionError):
        _check(_Given(store, key, PermissionError("no")))


def test_each_given_file_is_asked_for_once_in_register_order() -> None:
    given = _Given(_store())
    _check(given)
    refs = sample_record().evidence_refs
    expected = list(dict.fromkeys(cited_file_store_key(RUN_ID, r.digest) for r in refs))
    assert given.asked == expected


def test_complete_is_true_exactly_when_nothing_differs_and_nothing_is_missing() -> None:
    assert _check(_store()).complete
    assert not _check({}).complete
    store = _store()
    key = next(iter(store))
    store[key] = changed_byte(store[key])
    assert not _check(store).complete


def test_a_file_given_with_another_size_is_given_file_differs() -> None:
    store = _store()
    key = next(iter(store))
    store[key] += b"x"
    assert [p.reason for p in _check(store).problems] == [GIVEN_FILE_DIFFERS]


def test_a_given_file_cited_by_no_record_is_listed_and_is_no_problem() -> None:
    found = _given_case(given="all", given_a_file_nothing_cites=True)
    extra = cited_file_store_key(RUN_ID, digest(b"a file no record cites"))
    assert found["given_not_cited"] == [extra] and found["problems"] == [] and found["complete"]
    cited = {RUN_ID: [digest(b"a")]}
    assert given_files_not_cited(cited, [f"{RUN_ID}/{'0' * 64}", cited_file_store_key(RUN_ID, digest(b"a"))]) == (
        f"{RUN_ID}/{'0' * 64}",
    )
    assert given_files_not_cited({}, [cited_file_store_key("other", digest(b"a"))]) == ("other/" + digest(b"a")[7:],)


def test_the_store_of_a_run_is_expected_to_hold_its_cited_files_and_every_record_its_statement_names() -> None:
    statement = sample_run_statement()
    named = {
        accepted.digest
        for unit in statement.statement.predicate.units
        for stage in unit.stages
        for accepted in stage.accepted_records
    }
    cited = {ref.digest for ref in sample_record().evidence_refs}
    found = run_store_digests([sample_record()], statement)
    assert len(named) == 4 and found == frozenset(named | cited)
    assert run_store_digests([], statement) == frozenset(named)
    stage_record = cited_file_store_key(RUN_ID, sorted(named)[0])
    assert given_files_not_cited({RUN_ID: found}, [stage_record]) == ()


def test_the_store_of_a_run_also_holds_a_second_accepted_record_a_conflicting_upload_and_a_refused_record() -> None:
    verified = sample_run_statement()
    document = verified.statement.model_dump(mode="json", by_alias=True)
    stage = document["predicate"]["units"][0]["stages"][0]
    second, conflicting, refused = (digest(name) for name in (b"second", b"conflicting", b"refused"))
    stage["accepted_records"].append({**stage["accepted_records"][0], "digest": second, "counts": False})
    stage["conflicting_uploads"] = [conflicting]
    document["predicate"]["gaps"]["refused_records"] = [
        {
            "unit": document["predicate"]["units"][0]["unit"],
            "stage": stage["stage"],
            "digest": refused,
            "reason": "record_not_accepted",
            "contract_version": stage["accepted_records"][0]["contract_version"],
        }
    ]
    changed = replace(verified, statement=RunStatement.model_validate(document))
    assert {second, conflicting, refused} <= run_store_digests([], changed)
    assert run_store_digests([], changed) > run_store_digests([], verified)


def test_a_store_key_is_the_run_id_and_the_lowercase_hex_of_the_digest() -> None:
    assert cited_file_store_key("run", "sha256:" + "ab" * 32) == "run/" + "ab" * 32


@pytest.mark.parametrize("bad", ["", "sha256:" + "AB" * 32, "sha256:abc", "ab" * 32, "sha512:" + "a" * 64])
def test_a_store_key_refuses_a_digest_that_is_not_sha256_and_lowercase_hex(bad: str) -> None:
    with pytest.raises(RuntimeError, match="sha256"):
        cited_file_store_key("run", bad)


def test_the_files_given_beside_a_package_are_at_most_what_the_package_could_hold() -> None:
    assert MAX_GIVEN_FILES_BYTES == MAX_AUDIT_PACKAGE_ARCHIVE_BYTES
    assert not NO_GIVEN_FILES


def test_the_files_given_beside_a_package_are_at_most_as_many_as_the_package_could_hold() -> None:
    assert MAX_GIVEN_FILES == MAX_AUDIT_PACKAGE_FILES


@pytest.mark.parametrize("case", CASES["cited_files"], ids=lambda case: case["name"])
def test_the_vectors_give_the_cited_files_result_of_each_case(case: dict[str, Any]) -> None:
    keys = ("problems", "not_held", "sources", "complete", "given_not_cited", "listing")
    assert {k: case[k] for k in keys} == cited_files_of(case)
