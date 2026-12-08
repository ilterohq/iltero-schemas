from __future__ import annotations

import hashlib
import threading

import pytest

from iltero_schemas.ast import document as document_module
from iltero_schemas.ast.document import (
    MAX_CACHED_DOCUMENT_BYTES,
    MAX_CACHED_DOCUMENTS,
    MAX_DOCUMENT_BYTES,
    MAX_NESTING,
    DocumentError,
    clear_document_cache,
    load_document,
)


def test_a_plain_mapping_loads() -> None:
    assert load_document("a: 1\nb: [x, y]\n") == {"a": 1, "b": ["x", "y"]}


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("a: 1\na: 2\n", "duplicate key"),
        ("a: [1]\nb: *x\n", "aliases are not allowed"),
        ("a: &x [1]\n", "anchors are not allowed"),
        ("a: " + "[" * (MAX_NESTING + 1) + "]" * (MAX_NESTING + 1) + "\n", "nested deeper than"),
        ("a: " + "{b: " * (MAX_NESTING + 1) + "1" + "}" * (MAX_NESTING + 1) + "\n", "nested deeper than"),
        ("base: {a: 1}\nb:\n  <<: {a: 2}\n", "merge keys are not allowed"),
        ("on: 1\n", "mapping keys must be strings"),
        ("1: x\n", "mapping keys must be strings"),
        ("- a\n", "must be a mapping"),
        ("a: 1\n---\nb: 2\n", "not valid YAML"),
        ("a: [\n", "line 2: not valid YAML: while parsing a flow node"),
        ("a: !!binary aGVsbG8=\n", "tags are not allowed"),
        ("a: !!str 1\n", "tags are not allowed"),
        ("", "must be a mapping"),
        ("a: !!python/object:os.system x\n", "tags are not allowed"),
    ],
)
def test_anything_but_plain_data_is_refused(text: str, message: str) -> None:
    with pytest.raises(DocumentError, match=message):
        load_document(text)


def test_no_value_is_written_only_as_null() -> None:
    assert load_document("a: null\nb: [null]\n") == {"a": None, "b": [None]}


@pytest.mark.parametrize(
    "text", ["a:\n", "a: ~\n", "a: Null\n", "a: NULL\n", "a: [~]\n", "a: {b: }\n", "a: {b}\n", "~: 1\n"]
)
def test_any_other_spelling_of_no_value_is_refused_so_a_missing_value_is_never_read_as_null(text: str) -> None:
    with pytest.raises(DocumentError, match="line 1: no value is written as null, never as an empty value"):
        load_document(text)


def test_nested_mappings_are_checked_too() -> None:
    with pytest.raises(DocumentError, match="line 4: duplicate key"):
        load_document("a:\n  b:\n    k: 1\n    k: 2\n")


def test_nesting_up_to_the_bound_loads_and_deeper_never_reaches_the_composer() -> None:
    load_document("a: " + "[" * (MAX_NESTING - 1) + "]" * (MAX_NESTING - 1) + "\n")
    with pytest.raises(DocumentError, match="nested deeper than"):
        load_document("a: " + "[" * 5000 + "]" * 5000 + "\n")


def test_a_syntax_error_names_the_line_but_never_echoes_the_text() -> None:
    hidden = "value-that-must-not-be-echoed"
    with pytest.raises(DocumentError) as raised:
        load_document(f'token: "{hidden}" [\n')
    assert hidden not in str(raised.value) and "line 1" in str(raised.value)


def test_oversized_documents_are_refused() -> None:
    with pytest.raises(DocumentError, match="larger than"):
        load_document("a: " + "x" * MAX_DOCUMENT_BYTES)


def test_a_yaml_error_never_quotes_the_document() -> None:
    with pytest.raises(DocumentError, match="line 1: not valid YAML") as refused:
        load_document("a: !QUOTEDHANDLE!x 1\n")
    assert "QUOTEDHANDLE" not in str(refused.value)


def test_a_value_the_loader_cannot_construct_is_refused_as_not_valid_yaml() -> None:
    with pytest.raises(DocumentError, match="not valid YAML") as refused:
        load_document("a: 2026-13-45\n")
    assert refused.value.__cause__ is None


@pytest.fixture
def empty_cache() -> None:
    clear_document_cache()


def test_a_cached_document_reads_the_same_as_a_cold_one(empty_cache: None) -> None:
    text = "a: 1\nb: [x, {c: null}]\n"
    cold = load_document(text)
    warm = load_document(text)
    assert cold == warm == {"a": 1, "b": ["x", {"c": None}]}


def test_a_caller_changing_its_document_does_not_change_another_callers(empty_cache: None) -> None:
    text = "a: [1, 2]\nb: {c: 1}\n"
    first = load_document(text)
    first["a"].append(3)
    first["b"]["c"] = 9
    second = load_document(text)
    second["a"].clear()
    assert load_document(text) == {"a": [1, 2], "b": {"c": 1}}


def test_a_refused_document_is_refused_again_in_the_same_words(empty_cache: None) -> None:
    messages = []
    for _ in range(2):
        with pytest.raises(DocumentError) as raised:
            load_document("a: &x 1\nb: *x\n")
        messages.append(str(raised.value))
    assert messages[0] == messages[1] == "line 1: anchors are not allowed"


def test_the_least_recently_used_document_is_forgotten_at_the_size_bound(
    empty_cache: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(document_module, "MAX_CACHED_DOCUMENT_BYTES", 40)
    texts = [f"k: {n}{'x' * 8}\n" for n in range(4)]
    for text in texts[:3]:
        load_document(text)
    load_document(texts[0])
    load_document(texts[3])
    sizes = {size for size, _ in document_module._cache.values()}
    assert len(document_module._cache) == 3
    assert sizes == {len(texts[0])}
    keys = list(document_module._cache)
    assert keys[-1] == hashlib.sha256(texts[3].encode()).hexdigest()
    assert hashlib.sha256(texts[1].encode()).hexdigest() not in keys
    assert hashlib.sha256(texts[0].encode()).hexdigest() in keys


def test_the_cache_holds_at_most_the_set_number_of_documents(
    empty_cache: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(document_module, "MAX_CACHED_DOCUMENTS", 2)
    for n in range(5):
        load_document(f"k: {n}\n")
    assert len(document_module._cache) == 2
    assert MAX_CACHED_DOCUMENTS >= 1


def test_every_document_the_reader_accepts_fits_the_cache() -> None:
    assert MAX_DOCUMENT_BYTES <= MAX_CACHED_DOCUMENT_BYTES


def test_a_forked_child_starts_with_an_empty_cache_and_a_new_lock(empty_cache: None) -> None:
    load_document("a: 1\n")
    old_lock = document_module._cache_lock
    document_module._reset_cache_after_fork()
    assert not document_module._cache
    assert document_module._cached_bytes == 0
    assert document_module._cache_lock is not old_lock


def test_two_threads_reading_the_same_documents_get_independent_equal_results(empty_cache: None) -> None:
    texts = [f"a: [{n}, {{b: {n}}}]\n" for n in range(20)]
    results: list[list[dict[str, object]]] = [[], []]

    def read(slot: int) -> None:
        for _ in range(25):
            for text in texts:
                results[slot].append(load_document(text))

    threads = [threading.Thread(target=read, args=(slot,)) for slot in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results[0] == results[1]
    assert results[0][0] is not results[1][0]
    assert results[0][0] == {"a": [0, {"b": 0}]}
