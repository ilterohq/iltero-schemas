"""The order the results of the ``scanner_reports`` property are taken in."""

from __future__ import annotations

from iltero_schemas.models.common.scanner_reports_order import SCANNER_REPORTS_RESULT_ORDER


def test_an_unknown_scanner_pin_comes_directly_after_another_scanner_named() -> None:
    order = list(SCANNER_REPORTS_RESULT_ORDER)
    assert order.index(("failed", "unknown_scanner_pin")) == order.index(("failed", "other_scanner_named")) + 1
