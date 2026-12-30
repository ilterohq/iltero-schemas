from __future__ import annotations

import json
import random
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import rfc8785

from iltero_schemas.canonical import (
    CANONICALIZATION,
    DIGEST_PREFIX,
    INT_MAX,
    INT_MIN,
    CanonicalizationError,
    canonical_bytes,
    digest,
    digest_of,
)
from iltero_schemas.canonical.common.encoding import _plain_json_bytes
from iltero_schemas.vectors.paths import VECTORS


def test_canonical_bytes_sort_keys_and_keep_array_order() -> None:
    assert canonical_bytes({"b": [3, 1], "a": {"y": 1, "x": 2}}) == b'{"a":{"x":2,"y":1},"b":[3,1]}'


def test_integral_floats_render_as_integers() -> None:
    assert canonical_bytes({"n": 7.0}) == b'{"n":7}'


def test_digest_has_the_sha256_prefix_and_lowercase_hex() -> None:
    value = digest(b"")
    assert value == DIGEST_PREFIX + "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_digest_of_is_the_digest_of_the_canonical_bytes() -> None:
    assert digest_of({"a": 1}) == digest(canonical_bytes({"a": 1}))


@pytest.mark.parametrize(
    "value", [float("nan"), float("inf"), INT_MAX + 1, -(INT_MAX + 1), {1: "a"}, object(), {"a": b"x"}]
)
def test_values_without_a_canonical_form_are_refused(value: object) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_bytes(value)


def test_canonicalization_name_is_recorded_as_rfc8785() -> None:
    assert CANONICALIZATION == "RFC8785"


def test_a_lone_surrogate_in_a_key_has_no_canonical_form() -> None:
    with pytest.raises(CanonicalizationError, match="a string holds a character with no canonical form"):
        canonical_bytes({"\udc80": 0})


_SEED = 8785
_CASES = 4000
_KEY_ALPHABET = [
    "a",
    "b",
    "Z",
    "0",
    "é",
    "ÿ",
    " ",
    "퟿",
    "",
    "￿",
    "\U00010000",
    "\U0001f600",
    '"',
    "\\",
    "/",
    "\x00",
    "\x1f",
    "\x7f",
]


def _string(rng: random.Random) -> str:
    return "".join(rng.choice(_KEY_ALPHABET) for _ in range(rng.randint(0, 4)))


def _number(rng: random.Random) -> int:
    return rng.choice([0, 1, -1, INT_MAX, INT_MIN, rng.randint(INT_MIN, INT_MAX)])


def _value(rng: random.Random, depth: int) -> Any:
    kinds = ["null", "bool", "int", "str"] + (["list", "dict"] if depth < 4 else [])
    kind = rng.choice(kinds)
    if kind == "null":
        return None
    if kind == "bool":
        return rng.random() < 0.5
    if kind == "int":
        return _number(rng)
    if kind == "str":
        return _string(rng)
    if kind == "list":
        return [_value(rng, depth + 1) for _ in range(rng.randint(0, 4))]
    return {_string(rng): _value(rng, depth + 1) for _ in range(rng.randint(0, 5))}


def test_the_fast_path_gives_the_bytes_of_the_full_canonicalizer_on_random_values() -> None:
    fast_cases = 0
    rng = random.Random(_SEED)  # noqa: S311 - a fixed seed makes the cases repeatable
    for _ in range(_CASES):
        value = _value(rng, 0)
        assert canonical_bytes(value) == rfc8785.dumps(value)
        fast = _plain_json_bytes(value)
        if fast is not None:
            assert fast == rfc8785.dumps(value)
            fast_cases += 1
    assert fast_cases > _CASES // 4


@pytest.mark.parametrize(
    "value",
    [
        {},
        [],
        {"": []},
        {"": 1, "\U00010000": 2, "￿": 3, "퟿": 4},
        {"\U0001f600": 1, "￿": 2},
        '\x00\x08\t\n\x0c\r\x1f\x7f  /"\\',
        [True, False, 1, 0, None],
        {"max": INT_MAX, "min": INT_MIN},
    ],
)
def test_the_fast_path_matches_the_full_canonicalizer_on_edge_values(value: Any) -> None:
    assert canonical_bytes(value) == rfc8785.dumps(value)


def test_true_and_false_are_not_written_as_numbers() -> None:
    assert canonical_bytes({"a": [True, False, 1, 0]}) == b'{"a":[true,false,1,0]}'


def test_keys_are_ordered_by_utf16_code_units_when_a_key_is_above_the_fast_path_range() -> None:
    assert canonical_bytes({"": 1, "\U00010000": 2}) == b'{"\xf0\x90\x80\x80":2,"\xee\x80\x80":1}'


def test_every_canonical_vector_gives_its_recorded_bytes() -> None:
    root = Path(str(VECTORS)) / "canonical"
    checked = 0
    for path in sorted(root.glob("*.json")):
        cases = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(cases, list):
            continue
        for case in cases:
            if isinstance(case, dict) and "value" in case and "canonical" in case:
                assert canonical_bytes(case["value"]) == case["canonical"].encode("utf-8"), case["name"]
                checked += 1
    assert checked > 0


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (INT_MAX + 1, "an integer is outside the range JSON numbers hold exactly"),
        (INT_MIN - 1, "an integer is outside the range JSON numbers hold exactly"),
        ({"a": [float("nan")]}, "a number is not finite"),
        (float("inf"), "a number is not finite"),
        ({1: "a"}, "the value has no canonical form"),
        ({"a": b"x"}, "the value has no canonical form"),
        ({"\udc80": 0}, "a string holds a character with no canonical form"),
        (["\ud800"], "the value has no canonical form"),
    ],
)
def test_a_value_without_a_canonical_form_is_refused_as_before(value: Any, message: str) -> None:
    with pytest.raises(CanonicalizationError) as fast:
        canonical_bytes(value)
    assert str(fast.value) == message


def test_every_refused_canonical_vector_is_refused_with_its_message() -> None:
    cases = json.loads((Path(str(VECTORS)) / "canonical" / "refused_cases.json").read_text(encoding="utf-8"))
    assert cases
    for case in cases:
        with pytest.raises(CanonicalizationError) as refused:
            canonical_bytes(case["value"])
        assert str(refused.value) == case["message"], case["name"]


@pytest.mark.parametrize(
    "number", [float(INT_MAX), 1e21, 1.5e300, 0.1, 1e-7, 2.0**53 - 2, float(INT_MIN), -1e21, 4503599627370495.5]
)
def test_a_float_with_a_canonical_form_reads_back_to_the_same_bytes(number: float) -> None:
    written = canonical_bytes({"n": number})
    assert canonical_bytes(json.loads(written)) == written


@pytest.mark.parametrize("number", [2.0**53, 1e16, 1e20, 999999999999999868928.0, -(2.0**53), -1e20])
@pytest.mark.parametrize("place", [lambda n: n, lambda n: {"a": n}, lambda n: [1, {"b": [n]}], lambda n: (n,)])
def test_a_float_written_as_an_integer_no_reader_takes_is_refused_wherever_it_is(
    number: float, place: Callable[[float], Any]
) -> None:
    # The integer the full canonicalizer writes for it is one every reader refuses.
    with pytest.raises(CanonicalizationError):
        canonical_bytes(json.loads(rfc8785.dumps(number)))
    with pytest.raises(CanonicalizationError, match="outside the range JSON numbers hold exactly"):
        canonical_bytes(place(number))


def test_a_self_containing_list_is_refused_as_before() -> None:
    looped: list[Any] = []
    looped.append(looped)
    with pytest.raises(RecursionError):
        canonical_bytes(looped)
    with pytest.raises(RecursionError):
        rfc8785.dumps(looped)


class _Text(str):
    pass


class _Flag(int):
    pass


def test_a_plain_mapping_takes_the_fast_path() -> None:
    assert _plain_json_bytes({"b": [1, True, None], "a": "x"}) == b'{"a":"x","b":[1,true,null]}'


@pytest.mark.parametrize(
    "value",
    [
        {"\ue000": 1},
        {"a": {"\U00010000": 1}},
        INT_MAX + 1,
        INT_MIN - 1,
        {"a": 1.5},
        {"a": 7.0},
        (1, 2),
        _Text("a"),
        {_Text("a"): 1},
        _Flag(1),
        "\ud800",
        {"\udc80": 0},
    ],
)
def test_a_value_the_fast_path_does_not_cover_is_left_to_the_full_canonicalizer(value: Any) -> None:
    assert _plain_json_bytes(value) is None
