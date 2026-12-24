"""A package counts document holds one count per package URL type, sorted, each once, and is read back within its
limits; the vectors in ``scanner_reports/image`` show each refusal of a CycloneDX file."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.models.image.package_counts import (
    PackageCounts,
    PackageCountsError,
    check_counts_cover_report,
    package_counts_of,
    read_package_counts,
)
from iltero_schemas.models.image.sent_document_limits import PACKAGE_COUNTS_LIMITS
from iltero_schemas.redaction.common.policy import BUILT_IN_REDACTION_POLICY
from tests.conftest import VECTORS

FOLDER = VECTORS / "scanner_reports" / "image"
POLICY = BUILT_IN_REDACTION_POLICY


def _kept(name: str) -> Any:
    return json.loads((FOLDER / "kept" / name).read_bytes())


def test_only_components_with_a_package_url_are_counted_by_its_type() -> None:
    counts = _kept("whoami_scratch_package_counts.json")
    assert counts["counts"] == [{"package_url_type": "golang", "count": 3}]
    assert counts["operating_system"] is None


def test_an_image_whose_os_release_names_a_distribution_with_no_package_counts_nothing() -> None:
    counts = PackageCounts.model_validate(_kept("osrelease_only_package_counts.json"))
    assert counts.counts == [] and counts.count_of("deb") == 0
    assert counts.operating_system is not None and (counts.operating_system.id, counts.operating_system.version_id) == (
        "debian",
        "12",
    )


@pytest.mark.parametrize(
    "counts",
    [
        [{"package_url_type": "maven", "count": 1}, {"package_url_type": "apk", "count": 1}],
        [{"package_url_type": "apk", "count": 1}, {"package_url_type": "apk", "count": 2}],
    ],
    ids=["out of order", "a type twice"],
)
def test_counts_out_of_order_or_naming_a_type_twice_are_refused(counts: list[dict[str, Any]]) -> None:
    with pytest.raises(ValidationError, match="sorted, each once"):
        PackageCounts.model_validate(_kept("wolfi_base_package_counts.json") | {"counts": counts})


def test_a_type_with_no_package_is_not_listed() -> None:
    with pytest.raises(ValidationError):
        PackageCounts.model_validate(
            _kept("wolfi_base_package_counts.json") | {"counts": [{"package_url_type": "apk", "count": 0}]}
        )


def test_a_counts_document_is_read_back_only_as_its_entry_and_within_its_limits() -> None:
    data = canonical_bytes(_kept("wolfi_base_package_counts.json"))
    with pytest.raises(PackageCountsError, match="not the file its register entry names"):
        read_package_counts(data, size_bytes=len(data), named_digest="sha256:" + "0" * 64, policy=POLICY)
    large = b" " * (PACKAGE_COUNTS_LIMITS.max_bytes + 1)
    with pytest.raises(PackageCountsError, match="larger than documents of its kind may be"):
        read_package_counts(large, size_bytes=len(large), named_digest=digest(large), policy=POLICY)
    other = canonical_bytes({"apiVersion": "iltero.com/v1", "kind": "PackageCounts"})
    with pytest.raises(PackageCountsError, match="not a counts document"):
        read_package_counts(other, size_bytes=len(other), named_digest=digest(other), policy=POLICY)


def test_a_kind_of_package_no_table_names_is_refused_in_the_cover_check() -> None:
    counts = PackageCounts.model_validate(_kept("wolfi_base_package_counts.json"))
    with pytest.raises(PackageCountsError, match="a kind of package this reader does not know"):
        check_counts_cover_report(counts, manifest_digest=counts.subject, package_types=["unknown-kind"])


def test_a_file_that_is_not_json_is_refused() -> None:
    with pytest.raises(PackageCountsError, match="cannot be read"):
        package_counts_of(b"not json")


@pytest.mark.parametrize("document", [None, True, 0, "a", [], [1], [{}]], ids=repr)
def test_a_counts_document_that_is_not_an_object_is_refused_with_a_sentence_of_ours(document: object) -> None:
    data = canonical_bytes(document)
    with pytest.raises(
        PackageCountsError, match="the document is not a counts document: it is not a JSON object"
    ) as refused:
        read_package_counts(data, size_bytes=len(data), named_digest=digest(data), policy=POLICY)
    assert refused.value.reason == "not_a_document_of_its_kind"
