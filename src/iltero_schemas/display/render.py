"""Filling a sentence's placeholders: the one way every consumer turns a display words entry into text."""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from html import escape
from typing import Final, Literal

from iltero_schemas.models.common.assertion import CONTROL_CHARACTERS
from iltero_schemas.models.common.display_words import PLACEHOLDER, Text

__all__ = ["CodeMarkup", "render", "render_with_code_values"]

# How a value is delimited so it never reads as the sentence's own words: a Markdown code span or an HTML code element.
CodeMarkup = Literal["markdown", "html"]
_BACKTICKS: Final = re.compile(r"`+")


def render(entry: Text, values: Mapping[str, str]) -> str:
    """``entry``'s sentence with each placeholder replaced by its value in ``values``, in one pass: a value is shown
    as it is, braces and all, and never filled again.

    ``values`` names exactly the placeholders ``entry`` allows, each with text that is not empty and holds no control
    character, so a value never starts a line of its own or hides text. ``ValueError`` otherwise, naming the first
    placeholder at fault in sorted order: one the sentence does not allow, then one it needs and was not given, then a
    value it cannot show.
    """
    _check_values(entry, values)
    return PLACEHOLDER.sub(lambda match: values[match.group(1)], entry.text)


def _check_values(entry: Text, values: Mapping[str, str]) -> None:
    """Raise ``ValueError`` as ``render`` says unless ``values`` fit ``entry``."""
    allowed = set(entry.placeholders)
    unknown = sorted(set(values) - allowed)
    if unknown:
        raise ValueError(f"the sentence has no placeholder named {unknown[0]}")
    missing = sorted(allowed - set(values))
    if missing:
        raise ValueError(f"the sentence needs a value for its placeholder {missing[0]}")
    for name in entry.placeholders:
        value = values[name]
        if not isinstance(value, str):
            raise ValueError(f"the value for {name} is not text")
        if not value:
            raise ValueError(f"the value for {name} is empty, and a sentence never shows a gap")
        if CONTROL_CHARACTERS.search(value):
            raise ValueError(f"the value for {name} holds a control character, which a sentence never shows")


def _markdown_code_span(value: str) -> str:
    """``value`` as a Markdown code span: fenced by one more backtick than its longest run, and set off by a space when
    it starts or ends with a backtick or a space, which the span would otherwise swallow."""
    fence = "`" * (max((len(run) for run in _BACKTICKS.findall(value)), default=0) + 1)
    pad = " " if value[0] in " `" or value[-1] in " `" else ""
    return f"{fence}{pad}{value}{pad}{fence}"


def _html_code(value: str) -> str:
    return f"<code>{escape(value)}</code>"


_DELIMITERS: Final[Mapping[CodeMarkup, tuple[Callable[[str], str], Callable[[str], str]]]] = {
    "markdown": (lambda text: text, _markdown_code_span),
    "html": (escape, _html_code),
}


def render_with_code_values(entry: Text, values: Mapping[str, str], markup: CodeMarkup) -> str:
    """``render``, with each value delimited as code in ``markup``, so a value never reads as part of the sentence: a
    Markdown code span (``markdown``), or an HTML ``code`` element with the sentence's own text and every value
    escaped (``html``). ``ValueError`` as ``render`` gives it."""
    _check_values(entry, values)
    text_of, value_of = _DELIMITERS[markup]
    parts: list[str] = []
    end = 0
    for match in PLACEHOLDER.finditer(entry.text):
        parts.append(text_of(entry.text[end : match.start()]))
        parts.append(value_of(values[match.group(1)]))
        end = match.end()
    parts.append(text_of(entry.text[end:]))
    return "".join(parts)
