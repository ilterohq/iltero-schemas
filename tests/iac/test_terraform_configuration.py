"""The addresses of the resources a Terraform configuration declares."""

from __future__ import annotations

import time

import pytest

from iltero_schemas.models.iac.tools.terraform_configuration import configured_address


@pytest.mark.parametrize(
    ("address", "base"),
    [
        ('module.a["k"].aws_x.y[0]', "module.a.aws_x.y"),
        ('aws_x.y["a]b"]', "aws_x.y"),
        ("aws_x.y", "aws_x.y"),
        ("aws_x.y[", "aws_x.y["),
        ("a[0]b[", "ab["),
    ],
)
def test_an_address_s_indexes_are_dropped_to_give_the_configuration_s_address(address: str, base: str) -> None:
    assert configured_address(address) == base


def test_an_address_with_many_opening_brackets_and_no_closing_one_is_read_in_linear_time() -> None:
    def seconds(count: int) -> float:
        fastest = float("inf")
        for _ in range(5):
            started = time.perf_counter()
            configured_address("[" * count)
            fastest = min(fastest, time.perf_counter() - started)
        return fastest

    small, large = seconds(20_000), seconds(80_000)
    assert large < 10 * small, (small, large)
