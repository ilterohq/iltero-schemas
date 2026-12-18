"""The words every report shows for the codes the contract defines, so the Iltero CLI and the server say the same thing:
the shipped file and its digest (``words``), the check that it covers every code (``complete``), and filling a
sentence's placeholders (``render``, ``render_with_code_values``). Its shape is in ``models.common.display_words``."""

from iltero_schemas.display.complete import completeness_problems
from iltero_schemas.display.render import CodeMarkup, render, render_with_code_values
from iltero_schemas.display.words import (
    DISPLAY_WORDS,
    DISPLAY_WORDS_BYTES,
    DISPLAY_WORDS_DIGEST,
    read_display_words,
    result_sentence,
)
from iltero_schemas.models.common.display_text import Text, Word
from iltero_schemas.models.common.display_words import DisplayWords, ProcessOutcome

__all__ = [
    "CodeMarkup",
    "DISPLAY_WORDS",
    "DISPLAY_WORDS_BYTES",
    "DISPLAY_WORDS_DIGEST",
    "DisplayWords",
    "ProcessOutcome",
    "Text",
    "Word",
    "completeness_problems",
    "read_display_words",
    "render",
    "render_with_code_values",
    "result_sentence",
]
