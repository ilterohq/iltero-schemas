"""The other accepted records of a unit are found beside an audit package at the store key of each, and a file given for
one that is not that record is a problem, never a record that is compared."""

from __future__ import annotations

import json
import sys
from collections.abc import Iterator, Mapping
from types import SimpleNamespace
from typing import Any, cast

import pytest

from iltero_schemas.audit_package import (
    other_record_path,
    record_store_key,
    unit_records_given,
)
from iltero_schemas.audit_package.runs import PackagedRun
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.canonical import digest as bytes_digest
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.audit_package import PackageFile
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.run_statement import RunClosePredicate
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.vector_accepted_records import stand_in_record
from iltero_schemas.vectors.vector_run_statements import vector_run_statement_predicate
from iltero_schemas.verifier.unit_records import accepted_records, record_digest_of
from tests.conftest import VECTORS

# The module of the function, which its package names after it.
module_of_unit_records_given = sys.modules["iltero_schemas.audit_package.unit_records_given"]
module_of_other_record_file = sys.modules["iltero_schemas.audit_package.other_record_file"]
_RECORDS = VECTORS / "records" / "image"


def _document(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((_RECORDS / name).read_bytes())
    return loaded


def _record(name: str) -> CAR:
    return CAR.model_validate(_document(name))


def _bytes(name: str) -> bytes:
    return canonical_bytes(_document(name))


LATER = _record("tracked_run_deploy_rolled_out.json")
FIRST = _record("local_run_deploy_rolled_out.json")
SECOND = _record("local_run_build.json")


def _statement(*accepted: tuple[CAR, bool]) -> Any:
    """A verified run statement of ``LATER`` that also lists each record of ``accepted`` at its pre-deploy stage, with
    whether it counts there (the record that counted before then no longer does)."""
    predicate = vector_run_statement_predicate(
        LATER, record_digest_of(LATER), kept_files_by_digest("image/tracked_run_deploy_rolled_out")
    )
    [pre_deploy] = [each for each in predicate["units"][0]["stages"] if each["stage"] == Stage.PRE_DEPLOY.value]
    if any(counts for _, counts in accepted):
        for each in pre_deploy["accepted_records"]:
            each["counts"] = False
    for car, counts in accepted:
        pre_deploy["accepted_records"].append(
            stand_in_record(
                record_digest_of(car),
                counts=counts,
                decided_again="no_result_to_decide_again",
                scanner_results="not_counted_for_this_activity",
            )
        )
    return SimpleNamespace(statement=SimpleNamespace(predicate=RunClosePredicate.model_validate(predicate)))


def _packaged() -> PackagedRun:
    return PackagedRun(LATER.run.id, None, {}, {}, ())


def _given(
    car: CAR,
    packaged: PackagedRun,
    statement: Any,
    given: Mapping[str, bytes],
    files: Mapping[str, bytes] | None = None,
) -> Any:
    """``unit_records_given`` for a package that holds ``files`` (none unless given), and the files given beside it."""
    return unit_records_given(car, packaged, statement, files={} if files is None else files, given=given)


def _key(car: CAR) -> str:
    return record_store_key(LATER.run.id, record_digest_of(car))


def test_an_accepted_record_given_at_its_store_key_is_found_and_the_ones_not_given_are_named() -> None:
    statement = _statement((FIRST, False), (SECOND, False))
    found = _given(LATER, _packaged(), statement, {_key(FIRST): _bytes("local_run_deploy_rolled_out.json")})
    assert [record_digest_of(each) for each in found.records] == [record_digest_of(FIRST)]
    assert found.problems == () and found.digests_of_wrong_files == ()
    assert record_digest_of(SECOND) in found.not_given
    assert record_digest_of(FIRST) not in found.not_given


def test_the_record_under_verification_is_left_out_by_its_digest_and_never_asked_for() -> None:
    class Asked(Mapping[str, bytes]):
        def __init__(self) -> None:
            self.asked: list[str] = []

        def __getitem__(self, key: str) -> bytes:
            self.asked.append(key)
            raise KeyError(key)

        def __iter__(self) -> Iterator[str]:
            return iter(())

        def __len__(self) -> int:
            return 0

    given = Asked()
    found = _given(LATER, _packaged(), _statement(), given)
    assert _key(LATER) not in given.asked
    assert record_digest_of(LATER) not in found.not_given


def test_each_key_is_asked_for_once() -> None:
    class Once(dict[str, bytes]):
        asked: list[str]

        def __getitem__(self, key: str) -> bytes:
            self.asked.append(key)
            return super().__getitem__(key)

    given = Once({_key(FIRST): _bytes("local_run_deploy_rolled_out.json")})
    given.asked = []
    _given(LATER, _packaged(), _statement((FIRST, False)), given)
    assert len(given.asked) == len(set(given.asked))


def test_an_error_other_than_a_missing_key_while_opening_a_given_file_is_not_hidden() -> None:
    class Broken(Mapping[str, bytes]):
        def __getitem__(self, key: str) -> bytes:
            raise RuntimeError("the file cannot be opened")

        def __iter__(self) -> Iterator[str]:
            return iter(())

        def __len__(self) -> int:
            return 0

    with pytest.raises(RuntimeError, match="cannot be opened"):
        _given(LATER, _packaged(), _statement((FIRST, False)), Broken())


def test_a_file_larger_than_a_record_may_be_is_a_problem_and_its_record_is_not_compared(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(module_of_other_record_file, "MAX_OTHER_RECORD_BYTES", 10)
    found = _given(
        LATER, _packaged(), _statement((FIRST, False)), {_key(FIRST): _bytes("local_run_deploy_rolled_out.json")}
    )
    [problem] = found.problems
    assert (problem.reason, problem.digest) == ("other_record_too_large", record_digest_of(FIRST))
    assert "is larger than 10 bytes" in problem.problem and found.records == ()
    assert found.digests_of_wrong_files == (record_digest_of(FIRST),)


def test_a_file_that_cannot_be_read_as_a_record_is_a_problem_that_says_so() -> None:
    found = _given(LATER, _packaged(), _statement((FIRST, False)), {_key(FIRST): b"not json"})
    assert [each.reason for each in found.problems] == ["other_record_not_a_record"]
    assert "cannot be read as a record" in found.problems[0].problem


def test_a_record_that_fails_its_own_integrity_checks_is_a_problem() -> None:
    forged = _document("local_run_deploy_rolled_out.json")
    forged["change"]["digest"] = "sha256:" + "e" * 64
    found = _given(LATER, _packaged(), _statement((FIRST, False)), {_key(FIRST): canonical_bytes(forged)})
    [problem] = found.problems
    assert problem.reason == "other_record_fails_its_integrity_checks"
    assert "is not that record, because it holds a record that breaks" in problem.problem and found.records == ()


def test_a_file_that_holds_another_record_is_a_problem() -> None:
    found = _given(LATER, _packaged(), _statement((FIRST, False)), {_key(FIRST): _bytes("local_run_build.json")})
    [problem] = found.problems
    assert problem.reason == "other_record_is_another_record"
    assert "because it holds a different record" in problem.problem and found.records == ()


def test_records_that_count_come_before_replaced_ones_so_the_limit_never_leaves_out_a_counting_record(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(module_of_unit_records_given, "MAX_UNIT_RECORDS", 1)
    # The replaced record is listed before the one that counts at the same stage.
    statement = _statement((SECOND, False), (FIRST, True))
    listed = [each.digest for each in accepted_records(statement.statement.predicate, LATER.unit)]
    assert listed.index(record_digest_of(SECOND)) < listed.index(record_digest_of(FIRST))
    given = {
        _key(FIRST): _bytes("local_run_deploy_rolled_out.json"),
        _key(SECOND): _bytes("local_run_build.json"),
    }
    found = _given(LATER, _packaged(), statement, given)
    assert [record_digest_of(each) for each in found.records] == [record_digest_of(FIRST)]
    assert record_digest_of(SECOND) in found.over_the_limit and record_digest_of(FIRST) not in found.over_the_limit


def test_a_record_that_counts_is_given_before_a_replaced_one_at_any_number_of_records() -> None:
    statement = _statement((SECOND, False), (FIRST, True))
    given = {
        _key(FIRST): _bytes("local_run_deploy_rolled_out.json"),
        _key(SECOND): _bytes("local_run_build.json"),
    }
    found = _given(LATER, _packaged(), statement, given)
    assert [record_digest_of(each) for each in found.records][0] == record_digest_of(FIRST)
    assert len(cast(Any, found.records)) == 2


def test_the_file_the_package_lists_for_the_record_is_left_out_by_the_digest_the_package_lists_it_by() -> None:
    listed = PackageFile.model_validate(
        {
            "name": "runs/unit/record.json",
            "digest": {"sha256": record_digest_of(SECOND).removeprefix("sha256:")},
            "annotations": {"size": 1},
        }
    )
    packaged = PackagedRun(LATER.run.id, None, {LATER.unit: listed}, {}, ())
    asked: list[str] = []

    class Asked(dict[str, bytes]):
        def __getitem__(self, key: str) -> bytes:
            asked.append(key)
            return super().__getitem__(key)

    found = _given(LATER, packaged, _statement((FIRST, False), (SECOND, False)), Asked())
    assert record_store_key(LATER.run.id, record_digest_of(SECOND)) not in asked
    assert record_digest_of(SECOND) not in found.not_given and record_digest_of(FIRST) in found.not_given


def test_accepted_records_past_the_most_a_verifier_reads_are_left_unread_though_they_were_given(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(module_of_unit_records_given, "MAX_UNIT_RECORDS", 1)
    statement = _statement((FIRST, False), (SECOND, False))
    given = {
        _key(FIRST): _bytes("local_run_deploy_rolled_out.json"),
        _key(SECOND): _bytes("local_run_build.json"),
    }
    found = _given(LATER, _packaged(), statement, given)
    assert len(found.records) == 1 and len(found.over_the_limit) == 1
    assert not set(found.over_the_limit) & set(found.not_given) and found.problems == ()


def _listed(data: bytes, name_digest: str) -> PackageFile:
    return PackageFile.model_validate(
        {
            "name": other_record_path(LATER.run.id, LATER.unit, name_digest),
            "digest": {"sha256": bytes_digest(data).removeprefix("sha256:")},
            "annotations": {"size": len(data)},
        }
    )


def _holding(*held: tuple[str, bytes]) -> tuple[PackagedRun, dict[str, bytes]]:
    """A run folder that lists one other-records file for each (digest it is named by, bytes) of ``held``, and the
    package's files by path."""
    listed = tuple(_listed(data, name) for name, data in held)
    files = {file.name: data for file, (_, data) in zip(listed, held, strict=True)}
    return PackagedRun(LATER.run.id, None, {}, {LATER.unit: listed}, ()), files


def test_an_accepted_record_the_package_holds_is_found_without_asking_for_a_file_given_beside_it() -> None:
    data = _bytes("local_run_deploy_rolled_out.json")
    packaged, files = _holding((record_digest_of(FIRST), data))
    asked: list[str] = []

    class Asked(dict[str, bytes]):
        def __getitem__(self, key: str) -> bytes:
            asked.append(key)
            return super().__getitem__(key)

    found = _given(LATER, packaged, _statement((FIRST, False)), Asked(), files)
    assert [record_digest_of(each) for each in found.records] == [record_digest_of(FIRST)]
    assert _key(FIRST) not in asked and record_digest_of(FIRST) not in found.not_given and found.problems == ()


def test_a_record_the_package_does_not_hold_is_looked_for_beside_the_package() -> None:
    packaged, files = _holding()
    found = _given(
        LATER, packaged, _statement((FIRST, False)), {_key(FIRST): _bytes("local_run_deploy_rolled_out.json")}, files
    )
    assert [record_digest_of(each) for each in found.records] == [record_digest_of(FIRST)]


def test_a_file_the_package_lists_that_the_reader_does_not_hold_is_refused_and_not_looked_for_beside_the_package() -> (
    None
):
    data = _bytes("local_run_deploy_rolled_out.json")
    packaged, _ = _holding((record_digest_of(FIRST), data))
    with pytest.raises(RuntimeError, match="the package lists the file .* but the reader does not hold it"):
        _given(LATER, packaged, _statement((FIRST, False)), {_key(FIRST): data}, {})


def test_a_file_in_the_package_that_is_not_that_record_is_a_problem_and_a_file_given_beside_it_is_not_asked_for() -> (
    None
):
    packaged, files = _holding((record_digest_of(FIRST), _bytes("local_run_build.json")))
    good = _bytes("local_run_deploy_rolled_out.json")
    found = _given(LATER, packaged, _statement((FIRST, False)), {_key(FIRST): good}, files)
    [problem] = found.problems
    assert problem.reason == "other_record_is_another_record" and found.records == ()
    assert found.digests_of_wrong_files == (record_digest_of(FIRST),)


@pytest.mark.parametrize("data", [b"not json", b"{}", b" " * 11])
def test_a_file_in_the_package_goes_through_the_same_checks_as_a_file_given_beside_it(data: bytes) -> None:
    packaged, files = _holding((record_digest_of(FIRST), data))
    found = _given(LATER, packaged, _statement((FIRST, False)), {}, files)
    assert [each.reason for each in found.problems] == ["other_record_not_a_record"]
