"""The assertions a vector statement signs for an expected stage its record never reached."""

from __future__ import annotations

import json

import pytest

from iltero_schemas.bundle.check import read_tarball
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.models.common.car import CAR
from iltero_schemas.statement import verify_run_statement
from iltero_schemas.vectors.kept_files import kept_files_by_digest
from iltero_schemas.vectors.vector_run_statement_cases import case_record
from iltero_schemas.vectors.vector_run_statements import tracked_records
from iltero_schemas.vectors.vector_sample_runs import unreached_stage_required_assertions
from iltero_schemas.vectors.vector_trust_sets import RUN_STATEMENT_TRUST_SETS, vector_trust_sets
from tests.conftest import VECTORS
from tests.server_runs import verify_es256

TRUST_SETS = vector_trust_sets(RUN_STATEMENT_TRUST_SETS)
# An older vector whose bundle requires assertions of the stages after its plan, which its run never reached.
OLDER_RUN = "iac/tracked_run_failed_at_plan_and_closed.json"
# A deployed run whose record reached every stage but the last.
DEPLOYED_RUN = "iac/tracked_run_deployed.json"


def _bundle_of(car: CAR) -> str:
    first = next(iter(car.stages.values()))
    assert first.execution.bundle is not None
    return first.execution.bundle.tarball_digest


def _signed_digests(name: str) -> dict[str, str]:
    statement = verify_run_statement(
        (VECTORS / "run_statements" / name).read_bytes(), TRUST_SETS["development"], verify_es256
    ).statement.predicate
    return {str(stage): found for stage, found in statement.settings.required_assertion_digests.items()}


def _unreached(car: CAR) -> list[str]:
    reported = {key.value for key in car.stages}
    return [stage.value for stage in car.expected_stages if stage.value not in reported]


UNREACHED_RECORDS = [
    name
    for name in tracked_records()
    if any(
        stage.value not in {key.value for key in case_record({"record": name}).stages}
        for stage in case_record({"record": name}).expected_stages
    )
]


@pytest.mark.parametrize("name", UNREACHED_RECORDS)
def test_an_unreached_stage_signs_the_assertions_its_bundle_requires_there(name: str) -> None:
    car = case_record({"record": name})
    kept = kept_files_by_digest(name)
    signed = _signed_digests(name)
    excluded = {each.id for each in next(iter(car.stages.values())).excluded_assertions}
    for stage in _unreached(car):
        assert signed[stage] == unreached_stage_required_assertions(car, stage, _bundle_of(car), excluded, kept)


def test_an_unreached_stage_of_an_older_vector_signs_a_set_that_is_not_empty() -> None:
    assert _signed_digests(OLDER_RUN)["post_deploy"] != required_assertion_digest([])
    assert _signed_digests(DEPLOYED_RUN)["post_verify"] != required_assertion_digest([])


def test_the_assertions_a_run_excludes_are_dropped_from_an_unreached_stage() -> None:
    car = case_record({"record": OLDER_RUN})
    kept = kept_files_by_digest(OLDER_RUN)
    tarball = _bundle_of(car)
    held = json.loads(read_tarball(kept[tarball])[".manifest"])["metadata"]["iltero"]["assertions"]
    ids = {each["id"] for each in held}
    stage = _unreached(car)[0]
    everything = unreached_stage_required_assertions(car, stage, tarball, set(), kept)
    nothing = unreached_stage_required_assertions(car, stage, tarball, ids, kept)
    assert nothing == required_assertion_digest([])
    assert everything != nothing
    members = [
        each for each in ids if unreached_stage_required_assertions(car, stage, tarball, {each}, kept) != everything
    ]
    assert members
    one_less = unreached_stage_required_assertions(car, stage, tarball, {members[0]}, kept)
    assert one_less not in (everything, nothing)


def test_a_record_that_names_no_served_bundle_lists_no_assertions() -> None:
    car = case_record({"record": OLDER_RUN})
    stage = _unreached(car)[0]
    assert unreached_stage_required_assertions(car, stage, None, set(), {}) is None


def test_a_record_of_a_run_the_tool_opened_lists_no_assertions_though_it_names_a_bundle() -> None:
    car = case_record({"record": "iac/local_run.json"})
    assert car.run.opened_by == "local"
    assert unreached_stage_required_assertions(car, "post_verify", _bundle_of(car), set(), {}) is None


def test_a_server_opened_record_whose_named_bundle_is_not_kept_is_refused() -> None:
    car = case_record({"record": OLDER_RUN})
    with pytest.raises(KeyError, match="kept no copy"):
        unreached_stage_required_assertions(car, _unreached(car)[0], _bundle_of(car), set(), {})


def test_the_bundle_assertions_of_a_reached_stage_match_its_recorded_required_assertions() -> None:
    car = case_record({"record": DEPLOYED_RUN})
    kept = kept_files_by_digest(DEPLOYED_RUN)
    first = next(iter(car.stages.values()))
    excluded = {each.id for each in first.excluded_assertions}
    for key, record in car.stages.items():
        assert (
            unreached_stage_required_assertions(car, key.value, _bundle_of(car), excluded, kept)
            == record.coverage.assertions_required.required_assertion_digest
        )
