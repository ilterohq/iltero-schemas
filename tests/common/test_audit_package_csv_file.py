"""The bytes of the population table's CSV file, and the vectors that pin them."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.audit_package import (
    BYTE_ORDER_MARK,
    POPULATION_COLUMNS,
    csv_file_bytes,
    population_csv,
    population_rows,
)
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.vectors.audit_package_population_inputs import POPULATION_TABLE_VECTORS, case_csv
from iltero_schemas.vectors.csv_files import CSV_FILE_VECTORS, case_bytes
from tests.common.population_inputs import CASES, inputs
from tests.server_runs import verify_es256

FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")


def _parsed(data: bytes) -> list[list[str]]:
    return list(csv.reader(io.StringIO(data.decode("utf-8-sig"), newline="")))


def test_a_field_with_a_comma_semicolon_quote_or_line_break_is_quoted_with_quotes_doubled() -> None:
    data = csv_file_bytes(["a"], [["x,y"], ["x;y"], ['say "hi"'], ["one\ntwo"], ["one\rtwo"]])
    assert data == BYTE_ORDER_MARK + b'a\r\n"x,y"\r\n"x;y"\r\n"say ""hi"""\r\n"one\ntwo"\r\n"one\rtwo"\r\n'


def test_no_other_field_is_quoted() -> None:
    data = csv_file_bytes(["a b", "c:d"], [["e f", "g'h"], ["é", "[]"], [None, 7], [True, False]])
    assert data == BYTE_ORDER_MARK + "a b,c:d\r\ne f,g'h\r\né,[]\r\n,7\r\ntrue,false\r\n".encode()


def test_every_line_ends_in_crlf_and_the_file_starts_with_a_byte_order_mark() -> None:
    data = csv_file_bytes(["a", "b"], [["1", "2"], ["3", "4"]])
    assert data.startswith(BYTE_ORDER_MARK) and data.count(BYTE_ORDER_MARK) == 1
    assert data.endswith(b"\r\n") and data.count(b"\n") == data.count(b"\r\n") == 3
    assert BYTE_ORDER_MARK == b"\xef\xbb\xbf"


FIRST_COLUMNS = b"package_id,package_statement_digest,package_signed,period_start,period_end,months_not_checked,run_id,"


def test_the_byte_order_mark_comes_once_before_the_header_row_and_nowhere_else() -> None:
    for case in CASES:
        data = (POPULATION_TABLE_VECTORS / case["file"]).read_bytes()
        assert data.startswith(BYTE_ORDER_MARK + FIRST_COLUMNS) and data.count(BYTE_ORDER_MARK) == 1


def test_a_list_cell_is_canonical_json_sorted_and_unique() -> None:
    assert (
        csv_file_bytes(["a"], [[("b", "a")], [()], [None]]) == BYTE_ORDER_MARK + b'a\r\n"[""b"",""a""]"\r\n[]\r\n\r\n'
    )
    for case in CASES:
        found = inputs(case["name"])
        for row in population_rows(found.package, found.runs, found.population):
            for column, cell in zip(POPULATION_COLUMNS, row.cells(), strict=True):
                if isinstance(cell, tuple) and column == "accepted_stages":
                    assert list(cell) == [stage for stage in RUN_STAGES if stage in cell]
                elif isinstance(cell, tuple):
                    assert list(cell) == sorted(set(cell))
    for case in CASES:
        for line in _parsed((POPULATION_TABLE_VECTORS / case["file"]).read_bytes())[1:]:
            for cell in line:
                if cell.startswith("["):
                    assert canonical_bytes(json.loads(cell)).decode("utf-8") == cell


def test_a_text_cell_that_a_spreadsheet_could_read_as_a_formula_is_written_as_json_text() -> None:
    hostile = ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx", '"x']
    cells = [row for row in _parsed(csv_file_bytes(["h"] * len(hostile), [hostile]))[1]]
    assert [json.loads(cell) for cell in cells] == hostile
    assert not any(cell.startswith(FORMULA_STARTS) for cell in cells)


def test_a_formula_after_a_separator_is_quoted_so_it_stays_inside_its_field() -> None:
    for text in ("a;=1+1", "a,=1+1"):
        assert csv_file_bytes(["h"], [[text]]) == BYTE_ORDER_MARK + f'h\r\n"{text}"\r\n'.encode()
        assert _parsed(csv_file_bytes(["h"], [[text]]))[1] == [text]
    assert csv_file_bytes(["h"], [[""]]) == BYTE_ORDER_MARK + b"h\r\n\r\n"


def test_no_cell_can_begin_a_spreadsheet_formula() -> None:
    for case in CASES:
        for line in _parsed((POPULATION_TABLE_VECTORS / case["file"]).read_bytes()):
            assert not any(cell.startswith(FORMULA_STARTS) for cell in line)
    found = inputs("a_deployed_run")
    (deployed,) = population_rows(found.package, found.runs, found.population)
    hostile = replace(deployed, deploy_repository="=cmd|' /C calc'!A0", deploy_ci_job_id="-2+3")
    cells = _parsed(population_csv([hostile]))[1]
    assert not any(cell.startswith(FORMULA_STARTS) for cell in cells)
    assert json.loads(cells[POPULATION_COLUMNS.index("deploy_repository")]) == "=cmd|' /C calc'!A0"


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_population_csv_reproduces_every_vector_byte_for_byte(case: dict[str, Any]) -> None:
    assert case_csv(case, verify_es256) == (POPULATION_TABLE_VECTORS / case["file"]).read_bytes()


CSV_FILE_CASES: list[dict[str, Any]] = json.loads((CSV_FILE_VECTORS / "cases.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", CSV_FILE_CASES, ids=lambda case: case["name"])
def test_csv_file_bytes_reproduce_every_csv_file_vector(case: dict[str, Any]) -> None:
    assert case_bytes(case) == case["csv"].encode("utf-8")
    assert csv_file_bytes(
        case["header"], [[tuple(c) if isinstance(c, list) else c for c in r] for r in case["rows"]]
    ) == (case["csv"].encode("utf-8"))


def test_the_csv_file_vectors_cover_each_character_that_quotes_or_guards_a_field() -> None:
    texts = {cell for case in CSV_FILE_CASES for row in case["rows"] for cell in row if isinstance(cell, str)}
    assert {"x,y", "x;y", 'say "hi"', "one\ntwo", "one\rtwo", "a;=1+1", ""} <= texts
    assert {text[0] for text in texts if text} >= set('=+-@\t\r"')
    assert all(case["csv"].startswith("\ufeff") for case in CSV_FILE_CASES)
