"""The shape of a reviewed scanner run, and what loading one refuses."""

from __future__ import annotations

import copy
from typing import Any

import pytest

from iltero_schemas.canonical import digest_of
from iltero_schemas.scanners.common.runs import parse_scanner_run, report_of_scanner_run

# A run of the shape every change type's runs share, with a file the Iltero CLI writes, a code placeholder and the
# effects every run declares.
RUN: dict[str, Any] = {
    "arguments": ["scan", "--config", "{config_file}", "-c", "load({packages_folder!r})", "{input_file}"],
    "environment": {"HOME": "{home_folder}"},
    "posix_environment": {"PATH": "/usr/bin:/bin"},
    "windows_environment": {"PATH": "{system_root_folder}\\System32", "USERPROFILE": "{home_folder}"},
    "files": {"config_file": ""},
    "working_folder": "{working_folder}",
    "working_folder_files": {},
    "output_files": [],
    "database_files": [],
    "standard_output": "json_report",
    "network": "not_blocked",
}


def test_a_runs_configuration_digest_is_the_digest_of_its_entry_with_placeholders_unfilled() -> None:
    assert parse_scanner_run(RUN, "sample").configuration_digest == digest_of(RUN)


def _changed(change: Any) -> dict[str, Any]:
    raw = copy.deepcopy(RUN)
    change(raw)
    return raw


def _write_at_a_repr(run: dict[str, Any]) -> None:
    run["arguments"][run["arguments"].index("{config_file}")] = "{config_file!r}"


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (_changed(lambda run: run.pop("files")), "holds exactly"),
        (_changed(lambda run: run.pop("network")), "holds exactly"),
        (_changed(lambda run: run.update(arguments=[])), "arguments is a list of strings, none empty"),
        (_changed(lambda run: run["environment"].update(Path="/bin")), "names each environment variable once"),
        (_changed(lambda run: run["windows_environment"].update(HOME="/w")), "names each environment variable once"),
        (_changed(lambda run: run.update(working_folder="/w/run")), "working_folder is one placeholder"),
        (_changed(lambda run: run["files"].update(home_folder="")), "only placeholders that are whole arguments"),
        (_changed(_write_at_a_repr), "whole arguments, not a repr"),
        (_changed(lambda run: run["arguments"].append("--cache-dir={cache_folder}")), "whole argument or a repr"),
        (_changed(lambda run: run["arguments"].append("{not a placeholder}")), "a brace that is not part of"),
        (_changed(lambda run: run["environment"].update(X=1)), "maps names to strings"),
    ],
    ids=[
        "a field missing",
        "an effect not declared",
        "no arguments",
        "an environment name not in capitals",
        "an environment variable named twice on one system",
        "a working folder that is a path",
        "a file whose path is not an argument",
        "a file written at a repr",
        "a placeholder inside an option",
        "a stray brace",
        "an environment value that is not a string",
    ],
)
def test_a_run_that_is_not_one_is_refused(raw: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_scanner_run(raw, "sample")


def test_one_name_may_differ_between_the_two_systems() -> None:
    run = parse_scanner_run(RUN, "sample")
    assert run.environment_on(windows=False)["PATH"] != run.environment_on(windows=True)["PATH"]


# A run that keeps a file the Iltero CLI writes in the working folder at a fixed name, a
# second report the scanner writes there, and the network blocked.
WITH_OUTPUTS: dict[str, Any] = {
    **copy.deepcopy(RUN),
    "arguments": [*RUN["arguments"], "--ignorefile", "empty-ignore", "-o", "cyclonedx-json=packages.json"],
    "working_folder_files": {"empty-ignore": ""},
    "output_files": ["packages.json"],
    "database_files": [],
    "standard_output": "json_report",
    "network": "blocked",
}


def test_a_run_may_keep_files_in_its_working_folder_and_name_a_second_output_by_a_fixed_name() -> None:
    run = parse_scanner_run(WITH_OUTPUTS, "sample")
    assert (dict(run.working_folder_files), run.output_files) == ({"empty-ignore": ""}, ("packages.json",))
    assert run.configuration_digest == digest_of(WITH_OUTPUTS)
    assert (run.database_files, run.network) == ((), "blocked")


def _outputs_changed(change: Any) -> dict[str, Any]:
    raw = copy.deepcopy(WITH_OUTPUTS)
    change(raw)
    return raw


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        (_outputs_changed(lambda run: run.update(output_files=["../packages.json"])), "by a fixed name with no folder"),
        (_outputs_changed(lambda run: run.update(output_files=["empty-ignore"])), "names each file of the working"),
        (_outputs_changed(lambda run: run.update(output_files=["other.json"])), "only files an argument names"),
        (
            _outputs_changed(lambda run: run["working_folder_files"].update({"other-ignore": ""})),
            "only files that are whole arguments",
        ),
        (_outputs_changed(lambda run: run.update(standard_output="yaml")), "standard_output is one of"),
        (_outputs_changed(lambda run: run.update(output_files="packages.json")), "a list of file names"),
        (
            _outputs_changed(lambda run: run.update(database_files=["../db/trivy.db"])),
            "by its path in the stage folder",
        ),
        (_outputs_changed(lambda run: run.update(database_files=["db/x", "db/x"])), "names each file once"),
        (_outputs_changed(lambda run: run.update(network="sometimes")), "network is one of"),
    ],
    ids=[
        "an output in another folder",
        "one name for two files",
        "an output no argument names",
        "a working folder file that is not an argument",
        "an unknown standard output",
        "outputs that are not a list",
        "a database file outside its stage folder",
        "a database file named twice",
        "an unknown network",
    ],
)
def test_a_run_whose_outputs_are_not_its_arguments_files_is_refused(raw: dict[str, Any], message: str) -> None:
    with pytest.raises(ValueError, match=message):
        parse_scanner_run(raw, "sample")


@pytest.mark.parametrize(
    ("exit_code", "standard_output", "report"),
    [
        (0, b'{"Results": []}', {"Results": []}),
        (0, b'{"a": 1}\n{"b": 2}', None),
        (0, b"not json", None),
        (1, b'{"Results": []}', None),
        (2, b"", None),
        (None, b'{"Results": []}', None),
    ],
    ids=["one document", "two documents", "text", "exit 1", "exit 2", "a signal or a timeout"],
)
def test_only_exit_0_with_exactly_one_json_document_gives_a_report(
    exit_code: int | None, standard_output: bytes, report: Any
) -> None:
    run = parse_scanner_run(WITH_OUTPUTS, "sample")
    assert report_of_scanner_run(run, exit_code, standard_output) == report


def test_a_run_whose_standard_output_is_text_gives_no_report() -> None:
    run = parse_scanner_run({**WITH_OUTPUTS, "standard_output": "text"}, "sample")
    with pytest.raises(ValueError, match="writes no report on standard output"):
        report_of_scanner_run(run, 0, b"{}")
