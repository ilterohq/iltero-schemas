"""The list of a build's secret ids BuildKit writes in its provenance: every reader refuses one in another shape."""

from __future__ import annotations

import re
from typing import Any

import pytest

from iltero_schemas.models.image.build_secrets import (
    BUILDKIT_BUILD_TYPE,
    MAX_BUILD_SECRET_IDS,
    SLSA_PROVENANCE_V0_2,
    check_build_secret_ids,
    is_buildkit_provenance_v0_2,
)

WHERE = "the list"
ENTRIES = f"each entry of {WHERE} holds only a secret's id"


@pytest.mark.parametrize(
    "listed",
    [
        None,
        [],
        [{"id": "GIT_AUTH_TOKEN", "optional": True}, {"id": "npmrc"}, {"id": "a.b-c_9", "optional": False}],
        [{"id": "a" * 128}],
        [{"id": "x"}] * MAX_BUILD_SECRET_IDS,
    ],
)
def test_an_absent_list_or_one_of_secret_ids_is_accepted(listed: Any) -> None:
    check_build_secret_ids(listed, WHERE)


@pytest.mark.parametrize(
    ("listed", "message"),
    [
        ({"id": "x"}, f"{WHERE} is a list of at most {MAX_BUILD_SECRET_IDS} secret ids"),
        ("GIT_AUTH_TOKEN", f"{WHERE} is a list of at most {MAX_BUILD_SECRET_IDS} secret ids"),
        ([{"id": "x"}] * (MAX_BUILD_SECRET_IDS + 1), f"{WHERE} is a list of at most {MAX_BUILD_SECRET_IDS} secret ids"),
        (["GIT_AUTH_TOKEN"], ENTRIES),
        ([{"optional": True}], ENTRIES),
        ([{"id": "x", "value": "hunter2"}], ENTRIES),
        ([{"id": 7}], ENTRIES),
        ([{"id": ""}], ENTRIES),
        ([{"id": "_x"}], ENTRIES),
        ([{"id": "a" * 129}], ENTRIES),
        ([{"id": "a b"}], ENTRIES),
        ([{"id": "x", "optional": "true"}], ENTRIES),
        ([{"id": "x", "optional": None}], ENTRIES),
    ],
)
def test_a_list_holding_anything_but_secret_ids_is_refused(listed: Any, message: str) -> None:
    with pytest.raises(ValueError, match=f"^{re.escape(message)}"):
        check_build_secret_ids(listed, WHERE)


def test_only_buildkits_slsa_provenance_0_2_holds_the_list() -> None:
    statement = {"predicateType": SLSA_PROVENANCE_V0_2, "predicate": {"buildType": BUILDKIT_BUILD_TYPE}}
    assert is_buildkit_provenance_v0_2(statement)
    assert not is_buildkit_provenance_v0_2({**statement, "predicateType": "https://slsa.dev/provenance/v1"})
    assert not is_buildkit_provenance_v0_2({**statement, "predicate": {"buildType": "https://example.com/other"}})
    assert not is_buildkit_provenance_v0_2([])
