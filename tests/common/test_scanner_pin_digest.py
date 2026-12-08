"""The scanner pin's digest covers the pinned releases, every change type's reviewed runs and the database publisher
locations."""

from __future__ import annotations

import copy
from importlib import resources
from typing import Any

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.scanners.common.pin_digest import SCANNER_PIN_DIGEST, scanner_pin_digest


def _shipped(package: str, name: str) -> Any:
    return strict_json(resources.files(package).joinpath(name).read_bytes(), name)


PIN = _shipped("iltero_schemas.scanners.common", "PIN.json")
RUNS = {
    "iac": _shipped("iltero_schemas.scanners.iac", "RUNS.json"),
    "image": _shipped("iltero_schemas.scanners.image", "RUNS.json"),
}
PUBLISHERS = _shipped("iltero_schemas.scanners.image", "DATABASE_PUBLISHERS.json")


def test_the_scanner_pin_digest_is_the_digest_of_one_object_of_the_pin_the_runs_and_the_publishers() -> None:
    whole = digest_of({"pin": PIN, "runs": RUNS, "database_publishers": PUBLISHERS})
    assert SCANNER_PIN_DIGEST == whole == scanner_pin_digest(PIN, RUNS, PUBLISHERS)


def test_a_change_to_the_pin_any_run_or_a_publisher_location_changes_the_scanner_pin_digest() -> None:
    pin = copy.deepcopy(PIN)
    pin["programs"]["trivy"]["version"] = "0.76.3"
    image = copy.deepcopy(RUNS["image"])
    image["grype"]["container_image"]["arguments"].append("--only-fixed")
    publishers = copy.deepcopy(PUBLISHERS)
    publishers["grype"]["vulnerability_database"][0]["published_at"] = "https://mirror.example/latest.json"
    assert scanner_pin_digest(pin, RUNS, PUBLISHERS) != SCANNER_PIN_DIGEST
    assert scanner_pin_digest(PIN, {**RUNS, "image": image}, PUBLISHERS) != SCANNER_PIN_DIGEST
    assert scanner_pin_digest(PIN, {"iac": RUNS["iac"]}, PUBLISHERS) != SCANNER_PIN_DIGEST
    assert scanner_pin_digest(PIN, RUNS, publishers) != SCANNER_PIN_DIGEST
