"""A runtime check of many evaluations is written and checked in memory that does not grow with them, and the script
that measures it says what it measured."""

from __future__ import annotations

import json
import subprocess
import sys
import tracemalloc
from pathlib import Path
from typing import Any

import pytest

from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATIONS_PER_FILE
from iltero_schemas.models.iac.runtime_evaluation_reading import IgnoreEvaluations, check_evaluations
from iltero_schemas.models.iac.runtime_evaluation_writing import EvaluationFileWriter
from iltero_schemas.models.iac.runtime_file_checks import runtime_file_problems
from iltero_schemas.models.iac.runtime_resolution_reading import read_resolutions
from tests.common.script_loader import SCRIPTS, load_script

documents = load_script("large_runtime_documents.py")
records = load_script("large_runtime_records.py")
reading = load_script("large_runtime_reading.py")

# The files of evaluations of the records these tests make, each size once: the evaluations are read and written a file
# at a time, so what is held at the peak is a file's whatever the record's size. The reader is compared on records of
# two files and three (a record of one file peaks lower than any other, as it reads no second file after the first),
# the writer on one file and two.
FILES = (1, 2, 3)
# A record with more evaluations may hold this much more memory at its peak, as a share: the resources it names are
# kept once each, so a little grows.
MOST_GROWTH = 1.25


def _shape(files: int) -> Any:
    evaluations = files * EVALUATIONS_PER_FILE
    return documents.Shape(evaluations=evaluations, checks=1, resources=evaluations, run="local")


@pytest.fixture(scope="module")
def folders(tmp_path_factory: pytest.TempPathFactory) -> dict[int, Path]:
    made = {}
    for files in FILES:
        folder = tmp_path_factory.mktemp(f"files{files}")
        records.generate(_shape(files), folder)
        made[files] = folder
    return made


def _peak_of_checking(folder: Path) -> int:
    read = reading.read_generated(folder, applied_documents_held=True)
    resolutions = read_resolutions(read.car, read.change, read.files)
    tracemalloc.start()
    try:
        checked = check_evaluations(read.car, read.change, read.files, IgnoreEvaluations(), resolutions)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (checked.problems, checked.files_read) == ([], "complete")
    return peak


def _peak_of_writing(folder: Path) -> int:
    events, facts = records.generated_events(folder)
    tracemalloc.start()
    try:
        files = list(EvaluationFileWriter(events, facts).files())
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    document = json.loads((folder / records.RECORD_FILE).read_text(encoding="utf-8"))
    assert len(files) == len(document["change"]["evaluations"]["files"])
    return peak - sum(len(data) for data in files)


@pytest.mark.parametrize("run", ["tracked", "local"])
def test_the_generated_runtime_record_holds(tmp_path: Path, run: str) -> None:
    records.generate(documents.Shape(evaluations=1000, checks=2, resources=500, run=run), tmp_path)
    read = reading.read_generated(tmp_path, applied_documents_held=True)
    found = runtime_file_problems(read.car, read.change, read.files)
    assert (found.resolution_problems, found.scanner_problems, found.evaluations_read) == ([], [], "complete")


def test_the_generator_gives_the_same_files_each_time(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    records.generate(_shape(1), first)
    records.generate(_shape(1), second)
    names = sorted(path.relative_to(first) for path in first.rglob("*") if path.is_file())
    assert names == sorted(path.relative_to(second) for path in second.rglob("*") if path.is_file())
    assert all((first / name).read_bytes() == (second / name).read_bytes() for name in names)


def test_reading_half_as_many_evaluations_again_holds_no_more_memory(folders: dict[int, Path]) -> None:
    assert _peak_of_checking(folders[3]) < MOST_GROWTH * _peak_of_checking(folders[2])


def test_writing_twice_the_evaluations_holds_no_more_memory(folders: dict[int, Path]) -> None:
    assert _peak_of_writing(folders[2]) < MOST_GROWTH * _peak_of_writing(folders[1])


def test_the_measuring_script_writes_one_json_line_per_phase(tmp_path: Path) -> None:
    done = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS / "measure_runtime_check.py"),
            "--evaluations",
            "400",
            "--checks",
            "2",
            "--phases",
            "write,cli_write,check",
            "--folder",
            str(tmp_path / "measured"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    lines = [json.loads(line) for line in done.stdout.splitlines()]
    assert [line["phase"] for line in lines] == ["write", "cli_write", "check"]
    assert all(line["problems"] == 0 and line["evaluations"] == 400 for line in lines)
    # Where the system cannot say what a process held (Windows), the peaks are null.
    assert all(
        line["sum_peak_memory_bytes"] is None
        or line["sum_peak_memory_bytes"] == line["parent_peak_memory_bytes"] + line["peak_memory_bytes"]
        for line in lines
    )
