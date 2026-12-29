"""Every refusal message the package's source can give is held in full by a vector case, or is listed.

The messages are read from the source by ``tests/refusal_messages.py``. A message is listed as not reachable when no
document can cause it, or as without a case when its vector case is still to be written, with the vector folder the
case goes in. The second list may only shrink, and goes away once it is empty; the first may not grow without a
reviewed change to its frozen copy. A place where the text of a message cannot be read, and a text of three or more
words that is not a refusal message, are each listed with a reason.
"""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any

from tests.refusal_folders import folder_of
from tests.refusal_messages import long_strings, scan_package
from tests.refusal_resolver import fixed_words, package_modules
from tests.refusal_vector_texts import CROSS_FOLDER_WORDS, held_in_full, vector_folder_exists

LISTS = Path(__file__).parent
# How many messages the list of messages without a case holds. It goes down when a message gets a case: the entry is
# deleted from the list and from its frozen copy, and this number goes down in the same change. Adding an entry is a
# reviewed change to this number, with its reason written here. The size limit of an unsigned audit
# package statement is one: its case would hold a payload of more than 23 MB. The newest are the evidence
# sentences of a check no scanner decided and of a check whose own condition was not evaluated, which valid records
# hold.
FROZEN_ENTRIES = 1553
# How many messages the list of not reachable messages holds. A new entry is a reviewed change to this number. The
# newest are those of a plan, or of a reading of a plan, that cannot be read, for which the recount gives its own.
FROZEN_NOT_REACHABLE_ENTRIES = 244
NEW_FOLDER = "new: "


def _read(name: str) -> list[dict[str, Any]]:
    data: list[dict[str, Any]] = json.loads((LISTS / name).read_text(encoding="utf-8"))
    return data


NOT_REACHABLE = _read("refusal_messages_not_reachable.json")
WITHOUT_A_CASE = _read("refusal_messages_without_a_case.json")
FROZEN_WITHOUT_A_CASE: list[str] = json.loads(
    (LISTS / "refusal_messages_without_a_case_frozen.json").read_text(encoding="utf-8")
)
FROZEN_NOT_REACHABLE: list[str] = json.loads(
    (LISTS / "refusal_messages_not_reachable_frozen.json").read_text(encoding="utf-8")
)
NOT_READABLE = _read("refusal_messages_not_readable.json")
NOT_REFUSAL_MESSAGES = _read("strings_not_refusal_messages.json")
SCAN = scan_package()
SENTENCE = re.compile(r"[A-Z][^\n]*\.")


def _is_a_sentence(text: str) -> bool:
    return SENTENCE.fullmatch(text) is not None and len(text.split()) >= 6


def _keys(entries: list[dict[str, Any]], name: str = "message") -> list[str]:
    return [entry[name] for entry in entries]


def test_every_refusal_message_is_held_in_full_by_a_case_or_listed() -> None:
    listed = {*_keys(NOT_REACHABLE), *_keys(WITHOUT_A_CASE)}
    unlisted = [key for key, template in SCAN.messages.items() if key not in listed and not held_in_full(key, template)]
    assert unlisted == []


def test_every_listed_message_is_one_the_package_gives() -> None:
    stale = [key for key in (*_keys(NOT_REACHABLE), *_keys(WITHOUT_A_CASE)) if key not in SCAN.messages]
    assert stale == []


def test_no_message_is_on_both_lists() -> None:
    assert sorted(set(_keys(NOT_REACHABLE)) & set(_keys(WITHOUT_A_CASE))) == []


def test_no_message_is_listed_twice() -> None:
    keys = [*_keys(NOT_REACHABLE), *_keys(WITHOUT_A_CASE)]
    assert sorted({key for key in keys if keys.count(key) > 1}) == []


def test_every_not_reachable_message_has_a_reason_that_is_a_full_sentence() -> None:
    assert [e["message"] for e in NOT_REACHABLE if not _is_a_sentence(e["reason"])] == []


def test_a_message_without_a_case_is_not_already_held_in_full() -> None:
    held = [
        e["message"]
        for e in WITHOUT_A_CASE
        if e["message"] in SCAN.messages and held_in_full(e["message"], SCAN.messages[e["message"]], e["folder"])
    ]
    assert held == []


def test_every_message_without_a_case_names_a_vector_folder_or_a_new_one() -> None:
    unknown = [
        e["message"]
        for e in WITHOUT_A_CASE
        if not (e["folder"].startswith(NEW_FOLDER) and e["folder"][len(NEW_FOLDER) :].strip())
        and not vector_folder_exists(e["folder"])
    ]
    assert unknown == []


def test_the_list_of_messages_without_a_case_is_its_frozen_copy_and_only_shrinks() -> None:
    assert len(FROZEN_WITHOUT_A_CASE) == FROZEN_ENTRIES
    assert set(_keys(WITHOUT_A_CASE)) == set(FROZEN_WITHOUT_A_CASE)


def test_the_list_of_not_reachable_messages_is_its_frozen_copy() -> None:
    assert len(FROZEN_NOT_REACHABLE) == FROZEN_NOT_REACHABLE_ENTRIES
    assert set(_keys(NOT_REACHABLE)) == set(FROZEN_NOT_REACHABLE)


def test_a_short_message_without_a_case_goes_in_the_folder_of_its_module_or_a_new_one() -> None:
    wrong = [
        e["message"]
        for e in WITHOUT_A_CASE
        if e["message"] in SCAN.messages
        and fixed_words(SCAN.messages[e["message"]]) < CROSS_FOLDER_WORDS
        and e["folder"] != folder_of(e["message"].partition(":")[0])
        and not e["folder"].startswith(NEW_FOLDER)
    ]
    assert wrong == []


def _reads_a_shipped_file(function: ast.FunctionDef) -> bool:
    return "resources.files(" in ast.unparse(function)


def test_a_loader_of_a_shipped_file_takes_no_bytes_from_a_caller() -> None:
    """Each function that reads a file of the package takes at most a name, never the bytes or a parsed document."""
    modules = package_modules()
    loaders = {
        (module.relative, function.name): function
        for module in modules.values()
        for function in ast.walk(module.tree)
        if isinstance(function, ast.FunctionDef) and _reads_a_shipped_file(function)
    }
    takes_bytes = [
        key
        for key, function in loaders.items()
        if any(
            argument.annotation is None or ast.unparse(argument.annotation) in {"bytes", "Any"}
            for argument in function.args.args
        )
    ]
    assert takes_bytes == []


def _place(entry: dict[str, Any]) -> tuple[str, str, str]:
    return (entry["file"], entry["function"], entry["source"])


def test_every_place_a_message_cannot_be_read_is_listed_with_its_number_of_sites() -> None:
    listed = {_place(e): e["count"] for e in NOT_READABLE}
    found = {(u.file, u.function, u.source): n for u, n in SCAN.unread.items()}
    assert {key: n for key, n in found.items() if listed.get(key) != n} == {}


def test_every_listed_unreadable_place_is_one_the_scan_finds() -> None:
    found = {(u.file, u.function, u.source) for u in SCAN.unread}
    assert [_place(e) for e in NOT_READABLE if _place(e) not in found] == []


def test_every_unreadable_place_has_a_reason_that_is_a_full_sentence() -> None:
    assert [_place(e) for e in NOT_READABLE if not _is_a_sentence(e["reason"])] == []


def test_no_two_unreadable_places_share_a_reason_that_names_no_function() -> None:
    assert [
        _place(e)
        for e in NOT_READABLE
        if e["function"]
        and e["function"] not in e["reason"]
        and e["file"] != "ast/parse.py"
        and "caught" not in e["reason"]
    ] == []


def test_every_text_of_three_words_is_a_refusal_message_or_listed_as_not_one() -> None:
    listed = {(e["string"], e["kind"]) for e in NOT_REFUSAL_MESSAGES}
    unlisted = [text.key for text in long_strings(package_modules(), SCAN) if (text.key, text.kind) not in listed]
    assert unlisted == []


def test_every_listed_text_that_is_not_a_message_is_one_the_source_holds() -> None:
    held = {(text.key, text.kind) for text in long_strings(package_modules(), SCAN)}
    assert [e["string"] for e in NOT_REFUSAL_MESSAGES if (e["string"], e["kind"]) not in held] == []


def test_every_text_that_is_not_a_message_has_a_reason_that_is_a_full_sentence() -> None:
    assert [e["string"] for e in NOT_REFUSAL_MESSAGES if not _is_a_sentence(e["reason"])] == []
