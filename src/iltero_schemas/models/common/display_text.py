"""The sentence and the word a display shows: the base shapes every entry of the display words file uses."""

from __future__ import annotations

import re
from typing import Annotated, Literal

from pydantic import AfterValidator, Field, model_validator

from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import plain_text

__all__ = [
    "Icon",
    "MAX_TEXT_LENGTH",
    "MAX_WORD_LENGTH",
    "PLACEHOLDER",
    "PLACEHOLDER_NAME",
    "ShortText",
    "Text",
    "Tone",
    "Word",
]

# A placeholder is a name in braces, in lower case with underscores, such as ``{approver}``.
PLACEHOLDER_NAME = "[a-z][a-z0-9_]*"
PLACEHOLDER = re.compile(rf"\{{({PLACEHOLDER_NAME})\}}")
# Longer than any sentence the file holds, and short enough to read on one screen.
MAX_TEXT_LENGTH = 512
# Longer than any word or label the file holds.
MAX_WORD_LENGTH = 64
Tone = Literal["positive", "negative", "caution", "neutral"]
Icon = Literal["check", "cross", "dash", "question", "circle", "warning", "info", "stop"]
_PRINTABLE_ASCII = re.compile(r"[ -~]+")

ShortText = Annotated[str, Field(min_length=1, max_length=MAX_WORD_LENGTH), AfterValidator(plain_text)]


def _printable_ascii(value: str) -> str:
    if not _PRINTABLE_ASCII.fullmatch(value):
        raise ValueError("a plain form holds printable ASCII only")
    return value


class Text(StrictModel):
    """A sentence, and the placeholders it allows, each a name in braces it holds, sorted, each once."""

    text: Annotated[str, Field(min_length=1, max_length=MAX_TEXT_LENGTH), AfterValidator(plain_text)]
    """The sentence itself, which may hold named placeholders in braces, such as ``{approver}``."""
    placeholders: list[Annotated[str, Field(pattern=f"^{PLACEHOLDER_NAME}$")]]
    """The names of the placeholders the sentence holds, sorted and each listed once."""

    @model_validator(mode="after")
    def _placeholders_listed(self) -> Text:
        if not sorted_unique(self.placeholders):
            raise ValueError("a sentence lists its placeholders sorted, each once")
        outside = PLACEHOLDER.sub("", self.text)
        if "{" in outside or "}" in outside:
            raise ValueError("a sentence holds a brace only around a placeholder name")
        if set(PLACEHOLDER.findall(self.text)) != set(self.placeholders):
            raise ValueError("a sentence lists exactly the placeholders it holds")
        return self


class Word(StrictModel):
    """How a display shows one code: its word, its plain form, its tone and icon, and the sentence that says what it
    means."""

    word: ShortText
    """The word a display shows for the code."""
    plain: Annotated[ShortText, AfterValidator(_printable_ascii)]
    """The form a terminal with no color or icons prints: a mark for the icon, a space, then the word, in printable
    ASCII (the basic English character set), such as ``[ok] Met``."""
    tone: Tone
    """The meaning of the word, never a color: ``positive``, ``negative``, ``caution`` or ``neutral``."""
    icon: Icon
    """The name of the icon a display draws for the code, such as ``check`` or ``cross``."""
    sentence: Text
    """The sentence that says what the code means."""

    @model_validator(mode="after")
    def _plain_ends_with_the_word(self) -> Word:
        if not self.plain.endswith(f" {self.word}"):
            raise ValueError("a plain form is a mark for its icon, a space, and the word")
        return self
