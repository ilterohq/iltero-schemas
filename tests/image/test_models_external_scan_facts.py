"""What a display shows of the scan run an accepted external image names (``external_image_scan_facts``)."""

from __future__ import annotations

import json
from dataclasses import asdict
from typing import Any

import pytest

from iltero_schemas.models.image.external_images import AcceptedExternalImage, scan_run_ids_digest
from iltero_schemas.models.image.external_scan_facts import external_image_scan_facts
from tests.conftest import VECTORS

SCANNED = "tracked_run_deploy_accepted_by_its_digest_with_a_scan"
UNSCANNED = "tracked_run_deploy_accepted_by_its_digest"
CASES: dict[str, Any] = json.loads((VECTORS / "scan_run_choice" / "cases.json").read_text(encoding="utf-8"))


def _accepted(name: str) -> AcceptedExternalImage:
    record: dict[str, Any] = json.loads((VECTORS / "records" / "image" / f"{name}.json").read_text(encoding="utf-8"))
    return AcceptedExternalImage.model_validate(record["change"]["accepted_external_image"])


def test_the_facts_name_the_scan_run_who_ran_it_and_how_many_scan_runs_the_server_counted() -> None:
    facts = external_image_scan_facts(_accepted(SCANNED), "2026-11-27T09:00:00Z")
    assert facts is not None
    assert facts.scan_run_id == _accepted(SCANNED).scan.run_id  # type: ignore[union-attr]
    assert (facts.ci_repository, facts.pipeline_definition_repository) == ("acme/app", "acme/app")
    assert facts.pipeline_definition_path == ".github/workflows/build.yml"
    assert (facts.scanned_at, facts.scan_run_count) == ("2026-11-26T00:18:00Z", 1)


def test_the_facts_give_the_scans_age_in_whole_days_and_the_digest_of_the_list_of_scan_run_ids() -> None:
    facts = external_image_scan_facts(_accepted(SCANNED), "2026-11-27T09:00:00Z")
    assert facts is not None
    # The scan was made 1 day and 8 hours before.
    assert facts.scan_age_days == 1
    assert facts.run_ids_digest == _accepted(SCANNED).scan_runs.run_ids_digest


def test_the_facts_list_each_database_by_scanner_with_its_digest_schema_version_and_build_time() -> None:
    facts = external_image_scan_facts(_accepted(SCANNED), "2026-11-27T09:00:00Z")
    assert facts is not None
    assert [(each.scanner, each.database) for each in facts.databases] == [
        ("grype", "vulnerability_database"),
        ("trivy", "vulnerability_database"),
    ]
    assert facts.databases[0].built_at == "2026-11-25T06:22:21Z" and facts.databases[0].schema_version == "v6.1.10"


@pytest.mark.parametrize("case", CASES["external_image_scan_facts_cases"], ids=lambda case: case["name"])
def test_the_facts_of_an_acceptance_are_those_the_vector_names(case: dict[str, Any]) -> None:
    record = json.loads((VECTORS / "records" / case["record"]).read_text(encoding="utf-8"))
    accepted = AcceptedExternalImage.model_validate(record["change"]["accepted_external_image"])
    facts = external_image_scan_facts(accepted, case["reference_time"])
    assert (None if facts is None else json.loads(json.dumps(asdict(facts)))) == case["facts"]


@pytest.mark.parametrize("case", CASES["scan_run_ids_digest_cases"], ids=lambda case: case["name"])
def test_the_digest_of_the_scan_run_ids_is_the_one_the_vector_names(case: dict[str, Any]) -> None:
    assert scan_run_ids_digest(case["run_ids"]) == case["digest"]


def test_an_acceptance_that_names_no_scan_run_has_no_facts() -> None:
    assert external_image_scan_facts(_accepted(UNSCANNED), "2026-11-27T09:00:00Z") is None
