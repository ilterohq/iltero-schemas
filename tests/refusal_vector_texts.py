"""The refusal texts the conformance vectors hold, and whether one holds a refusal message in full."""

from __future__ import annotations

import json
from collections.abc import Iterator
from functools import cache
from pathlib import Path
from typing import Any

from tests.conftest import VECTORS
from tests.refusal_folders import folder_of
from tests.refusal_resolver import Template, fixed_words, holds

# What a case expects, by field: the text of a refusal, or the list of problems an integrity check finds.
EXPECTED_FIELDS = {
    "message",
    "sentence",
    "problem",
    "problems",
    "problem_sentences",
    "unit_record_problems",
    "detail",
    "query",
    "payload_rule",
}
# The fields of a case that hold what the case expects of a reader beside these.
EXPECTED_CONTAINERS = ("expected", "refused")
# The vector folders whose documents are themselves the expected output of a check.
EXPECTED_FOLDERS = ("reports",)
# A message of fewer fixed words than this is held only by a case in the folder of its module: a short text is found in
# an unrelated case by chance.
CROSS_FOLDER_WORDS = 6
# A text of this many words or more that is not a refusal message found by the scan is listed with a reason.
LONG_MESSAGE_WORDS = 3
# The case files that are not named ``cases.json``.
OTHER_EXPECTED_FILES = ("assertions_invalid/expected.json",)


def _problem_texts(value: Any) -> Iterator[str]:
    """The texts of a ``problems`` list: the second part of a (where, what) pair, an object's problem, or a text."""
    for item in value if isinstance(value, list) else []:
        if isinstance(item, list) and len(item) == 2 and isinstance(item[1], str):
            yield item[1]
        elif isinstance(item, dict) and isinstance(item.get("problem"), str):
            yield item["problem"]
        elif isinstance(item, str):
            yield item


def _fields_texts(fields: dict[str, Any]) -> Iterator[str]:
    for name in EXPECTED_FIELDS:
        value = fields.get(name)
        if isinstance(value, str):
            yield value
        elif name in ("problems", "problem_sentences", "unit_record_problems"):
            yield from _problem_texts(value)


def _case_texts(case: Any) -> Iterator[str]:
    """The texts a case expects: its own expected fields and those of its ``expected`` and ``refused`` objects, never
    those of the documents it changes."""
    if not isinstance(case, dict):
        return
    yield from _fields_texts(case)
    for name in EXPECTED_CONTAINERS:
        if isinstance(case.get(name), dict):
            yield from _fields_texts(case[name])


def _cases_of(document: Any) -> list[Any]:
    """The cases of a case file: its list, its ``cases``, or the values of an object of named cases, where the values
    that are lists of cases (a file with one list for each check) give their cases."""
    if isinstance(document, list):
        return document
    if isinstance(document, dict):
        if isinstance(document.get("cases"), list):
            return list(document["cases"])
        return [case for value in document.values() for case in (value if isinstance(value, list) else [value])]
    return []


def _every_text(value: Any) -> Iterator[str]:
    """Every expected text anywhere in a document that is itself expected output, such as a verification report."""
    if isinstance(value, dict):
        yield from _fields_texts(value)
        for item in value.values():
            yield from _every_text(item)
    elif isinstance(value, list):
        for item in value:
            yield from _every_text(item)


@cache
def vector_texts() -> dict[str, tuple[str, ...]]:
    """The refusal texts each vector file holds, by its path from the vectors folder."""
    found: dict[str, tuple[str, ...]] = {}
    paths = {*VECTORS.rglob("*cases.json"), *(VECTORS / name for name in OTHER_EXPECTED_FILES)}
    for path in sorted(paths):
        document = json.loads(path.read_text(encoding="utf-8"))
        found[path.relative_to(VECTORS).as_posix()] = tuple(
            text for case in _cases_of(document) for text in _case_texts(case)
        )
    for folder in EXPECTED_FOLDERS:
        for path in sorted((VECTORS / folder).rglob("*.json")):
            document = json.loads(path.read_text(encoding="utf-8"))
            found[path.relative_to(VECTORS).as_posix()] = tuple(_every_text(document))
    return found


def _texts_in(folder: str | None) -> tuple[str, ...]:
    if folder is None or folder.startswith("new: "):
        return ()
    prefix = folder.rstrip("/") + "/"
    return tuple(text for name, texts in vector_texts().items() if name.startswith(prefix) for text in texts)


def held_in_full(key: str, template: Template, folder: str | None = None) -> bool:
    """Whether a vector case holds the whole of the message ``key``, a template.

    A message of six or more fixed words is held by any case. A shorter one is held only by a case in ``folder``, which
    is the folder of its module when none is given."""
    if fixed_words(template) >= CROSS_FOLDER_WORDS:
        pool: tuple[str, ...] = tuple(text for texts in vector_texts().values() for text in texts)
    else:
        pool = _texts_in(folder if folder is not None else folder_of(key.partition(":")[0]))
    longest = max((part for part in template if part is not None), key=len)
    return any(holds(template, text) for text in pool if longest in text)


def vector_folder_exists(folder: str) -> bool:
    """Whether ``folder`` is a vector folder."""
    return Path(VECTORS / folder).is_dir()
