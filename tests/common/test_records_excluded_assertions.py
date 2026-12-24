"""The assertions a stage lists as outside its record's activity, for records that kept the server's bundle."""

from __future__ import annotations

import json
from typing import Any

import pytest

from iltero_schemas.assertions.built_in import SHIPPED_ASSERTIONS
from iltero_schemas.ast.nodes import Assertion
from iltero_schemas.bundle.build import MANIFEST
from iltero_schemas.bundle.check import read_tarball
from iltero_schemas.change_types.common.applicability import assertions_outside_the_activity
from iltero_schemas.vectors.kept_files import kept_files_of, kept_served_bundles
from tests.conftest import VECTORS

RECORDS = sorted(
    path.relative_to(VECTORS / "records").as_posix()
    for path in (VECTORS / "records").rglob("*.json")
    if path.name != "digests.json"
)


def _starters_the_kept_bundle_holds(record: dict[str, Any], vector: str) -> dict[str, Assertion] | None:
    """The shipped starters a record's kept server bundle lists, by id, or None when the record kept no such bundle or
    the bundle lists an assertion that is not exactly a shipped starter (by version and document digest)."""
    tarballs = kept_served_bundles(record, kept_files_of(vector))
    stages = record["stages"].values()
    digests = {each["execution"]["bundle"]["tarball_digest"] for each in stages if each["execution"].get("bundle")}
    if not digests or not digests <= set(tarballs):
        return None
    listed = [
        entry
        for each in digests
        for entry in json.loads(read_tarball(tarballs[each])[MANIFEST])["metadata"]["iltero"]["assertions"]
    ]
    starters = {}
    for entry in listed:
        shipped = SHIPPED_ASSERTIONS.get(entry["id"])
        if shipped is None or (entry["version"], entry["digest"]) != (shipped.version, shipped.digest):
            return None
        starters[entry["id"]] = shipped.assertion
    return starters


@pytest.mark.parametrize("vector", RECORDS)
def test_a_stage_that_ran_over_a_kept_bundle_of_shipped_starters_lists_each_one_its_activity_does_not_evaluate(
    vector: str,
) -> None:
    """Defined only for records whose kept server bundle lists shipped starters alone: for other bundles the documents
    are not known, so what the activity evaluates cannot be computed. A record's own list holds no assertion excluded
    by policy: only a run statement names those."""
    record = json.loads((VECTORS / "records" / vector).read_text(encoding="utf-8"))
    starters = _starters_the_kept_bundle_holds(record, vector)
    if starters is None:
        pytest.skip("the record kept no server bundle made only of shipped starters")
    outside = assertions_outside_the_activity(record["change"]["activity"], starters.values())
    for name, stage in record["stages"].items():
        if stage["execution"].get("bundle") is None:
            continue
        assert [each["id"] for each in stage["excluded_assertions"]] == [each.id for each in outside], name
