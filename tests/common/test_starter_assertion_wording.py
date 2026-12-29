"""The starter assertions state what must be true to pass, in the words the contract uses, and what they do not show."""

from __future__ import annotations

import re
from typing import Any

import pytest

from iltero_schemas.assertions.paths import SHIPPED_DOCUMENTS
from iltero_schemas.ast.document import load_document
from iltero_schemas.models.common.assertion import DESCRIPTION_MAX_LENGTH, TITLE_MAX_LENGTH
from iltero_schemas.models.common.assertion_id import ASSERTION_AREAS, check_assertion_id

# The sentence a description of a check a scanner decides carries, so a reader knows Iltero does not run the check.
SCANNER_DECIDED_SENTENCE = "Iltero does not check this itself; a scanner check mapped to it decides it."
# Words a title, description or remediation never uses: the contract says "checked" for "evaluated" and "author" for
# "writer".
FORBIDDEN_WORDS = re.compile(r"\b(?:evaluated|evaluates|evaluate|writer|writers)\b", re.IGNORECASE)
# The longest a starter title is, so a pipeline log line stays readable. The limit leaves room for a title to list the
# resource categories it covers or keep a limit a reader would otherwise assume away. A title joins its limits with
# "but", "though" or "except", never with a colon, a semicolon or a bracket.
TITLE_READABLE_MAX_LENGTH = 150
# A last sentence that says what the check does not show.
STATES_A_LIMIT = re.compile(
    r"\b(?:does not (?:show|cover|see|read|compare|verify)|not checked|is not signed)\b",
    re.IGNORECASE,
)

DOCUMENTS: dict[str, dict[str, Any]] = {
    assertion_id: load_document(path.read_text(encoding="utf-8")) for assertion_id, path in SHIPPED_DOCUMENTS.items()
}


@pytest.mark.parametrize("assertion_id", sorted(DOCUMENTS))
def test_a_starter_title_and_description_fit_their_limits_and_avoid_the_words_the_contract_retired(
    assertion_id: str,
) -> None:
    metadata = DOCUMENTS[assertion_id]["metadata"]
    assert 0 < len(metadata["title"]) <= TITLE_MAX_LENGTH
    assert 0 < len(metadata["description"]) <= DESCRIPTION_MAX_LENGTH
    assert FORBIDDEN_WORDS.search(metadata["title"]) is None
    assert FORBIDDEN_WORDS.search(metadata["description"]) is None
    assert FORBIDDEN_WORDS.search(metadata.get("remediation") or "") is None


@pytest.mark.parametrize("assertion_id", sorted(DOCUMENTS))
def test_a_starter_title_is_one_short_sentence_with_no_colon_semicolon_or_bracket(assertion_id: str) -> None:
    title = DOCUMENTS[assertion_id]["metadata"]["title"]
    assert len(title) <= TITLE_READABLE_MAX_LENGTH
    assert ":" not in title and ";" not in title and "(" not in title


def test_no_starter_title_names_iltero() -> None:
    """A title says what must be true. A description may name Iltero where a reader needs to know who acts."""
    assert [each for each, document in DOCUMENTS.items() if "iltero" in document["metadata"]["title"].lower()] == []


@pytest.mark.parametrize("assertion_id", sorted(DOCUMENTS))
def test_the_last_sentence_of_a_starter_description_says_what_the_check_does_not_show(assertion_id: str) -> None:
    sentences = re.split(r"(?<=\.)\s+", DOCUMENTS[assertion_id]["metadata"]["description"].strip())
    assert STATES_A_LIMIT.search(sentences[-1]) is not None, sentences[-1]


@pytest.mark.parametrize("assertion_id", sorted(DOCUMENTS))
def test_a_starter_a_scanner_decides_says_that_iltero_does_not_check_it_itself(assertion_id: str) -> None:
    document = DOCUMENTS[assertion_id]
    if document["spec"].get("assert") is None:
        assert SCANNER_DECIDED_SENTENCE in " ".join(document["metadata"]["description"].split())


def test_the_area_of_an_image_assertion_about_tests_is_tests_and_checks_is_not_an_area() -> None:
    assert "TESTS" in ASSERTION_AREAS and "CHECKS" not in ASSERTION_AREAS
    check_assertion_id("ILT.IMAGE.ARTIFACT.TESTS.AT_LEAST_ONE_RAN", "image_release", "artifact", None)
    with pytest.raises(ValueError, match="area"):
        check_assertion_id("ILT.IMAGE.ARTIFACT.CHECKS.AT_LEAST_ONE_RAN", "image_release", "artifact", None)
