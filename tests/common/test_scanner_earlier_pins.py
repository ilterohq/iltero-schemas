"""The digests of the scanner pins earlier releases shipped: how the list is read and where its result stands."""

from __future__ import annotations

from typing import Any

import pytest

from iltero_schemas.scanners.common.earlier_pins import EARLIER_SCANNER_PIN_DIGESTS, parse_earlier_scanner_pin_digests
from iltero_schemas.scanners.common.pin_digest import SCANNER_PIN_DIGEST

ONE = "sha256:" + "1" * 64
TWO = "sha256:" + "2" * 64


def test_the_list_before_the_first_release_is_empty_and_never_holds_the_shipped_pin() -> None:
    assert EARLIER_SCANNER_PIN_DIGESTS == frozenset()
    assert SCANNER_PIN_DIGEST not in EARLIER_SCANNER_PIN_DIGESTS


def test_the_list_reads_its_digests_as_an_immutable_set() -> None:
    assert parse_earlier_scanner_pin_digests([ONE, TWO], SCANNER_PIN_DIGEST) == frozenset({ONE, TWO})


@pytest.mark.parametrize(
    "raw",
    [{"pins": [ONE]}, "sha256", [1], ["sha256:" + "A" * 64], ["sha256:abc"], [ONE + "\n"], [None]],
)
def test_the_list_refuses_what_is_not_a_list_of_digests(raw: Any) -> None:
    with pytest.raises(ValueError, match="EARLIER_PINS.json"):
        parse_earlier_scanner_pin_digests(raw, SCANNER_PIN_DIGEST)


def test_the_list_refuses_a_digest_named_twice() -> None:
    with pytest.raises(ValueError, match="once"):
        parse_earlier_scanner_pin_digests([ONE, ONE], SCANNER_PIN_DIGEST)


def test_the_list_refuses_the_shipped_pin() -> None:
    with pytest.raises(ValueError, match="ships"):
        parse_earlier_scanner_pin_digests([ONE, SCANNER_PIN_DIGEST], SCANNER_PIN_DIGEST)
