"""A long list kept in numbered files: the cut, reading one file, and checking the files together."""

from __future__ import annotations

import copy
import pickle
from collections.abc import Iterator, Mapping
from dataclasses import replace
from typing import Any

import pytest

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common import numbered_files
from iltero_schemas.models.common.numbered_files import (
    ABSENT,
    NOT_CANONICAL,
    NOT_OF_THIS_FORM,
    NOT_THE_NAMED_FILE,
    OF_ANOTHER_LIST,
    TOO_LARGE,
    FileLimits,
    FileNotGiven,
    FileProblem,
    FileProblemType,
    ListedFile,
    NumberedFileKind,
    NumberedFilesError,
    NumberedFilesLimitError,
    NumberedFilesWriterFaultError,
    SplitFile,
    check_sequence,
    empty_file_size,
    file_document,
    file_size,
    listing_problems,
    problem_pairs,
    read_numbered_file,
    split_into_files,
)

IDENTITY = {"run": "run-1", "unit": "app"}
LIMITS = FileLimits(
    entries_per_file=3, bytes_per_file=10_000, values_per_file=1_000, files=50, entries_in_all=100, bytes_in_all=100_000
)


def _parse(written: Any, identity: Mapping[str, str]) -> dict[str, Any]:
    if not isinstance(written, dict) or set(written) != {"k"} or not isinstance(written["k"], str):
        raise ValueError("not an entry")
    return written


KIND: NumberedFileKind[dict[str, Any]] = NumberedFileKind(
    kind="TestEntries",
    entries_key="entries",
    limits=LIMITS,
    parse=_parse,
    dump=lambda entry: entry,
    order_key=lambda entry: (entry["k"],),
)


def _entries(count: int) -> list[dict[str, Any]]:
    return [{"k": f"{index:06d}"} for index in range(count)]


def _split(count: int, kind: NumberedFileKind[dict[str, Any]] = KIND) -> list[SplitFile]:
    return list(split_into_files(kind, IDENTITY, _entries(count)))


def _under(**limits: int) -> NumberedFileKind[dict[str, Any]]:
    return replace(KIND, limits=replace(LIMITS, **limits))


def _read(
    data: bytes | None, named: str | None = None, number: int = 1, kind: NumberedFileKind[dict[str, Any]] = KIND
) -> Any:
    return read_numbered_file(kind, IDENTITY, data, named or (digest(data) if data else digest(b"")), number)


def _problem(read: Any) -> FileProblemType:
    assert isinstance(read, FileProblem)
    return read.type


def test_no_entries_give_no_file() -> None:
    assert _split(0) == []


@pytest.mark.parametrize(("count", "counts"), [(1, [1]), (3, [3]), (4, [3, 1]), (7, [3, 3, 1])])
def test_a_file_takes_entries_until_the_next_would_pass_its_entry_limit(count: int, counts: list[int]) -> None:
    assert [each.summary.count for each in _split(count)] == counts


def test_a_file_takes_entries_until_the_next_would_pass_its_byte_limit() -> None:
    entry = len(canonical_bytes({"k": "000000"}))
    two = file_size(empty_file_size(KIND, IDENTITY, 1), [entry, entry])
    kind = _under(bytes_per_file=two)
    assert [each.summary.count for each in _split(5, kind)] == [2, 2, 1]
    assert [each.summary.count for each in _split(5, _under(bytes_per_file=two - 1))] == [1, 1, 1, 1, 1]


def test_a_files_size_is_its_empty_size_plus_its_entries_and_the_commas_between_them() -> None:
    for each in _split(7):
        size = file_size(
            empty_file_size(KIND, IDENTITY, each.summary.number),
            [len(canonical_bytes({"k": "x" * 6}))] * each.summary.count,
        )
        assert each.summary.size_bytes == len(each.data) == size


@pytest.mark.parametrize("last_with_fewer_digits", [9, 99])
def test_a_number_with_one_more_digit_makes_the_file_one_byte_larger(last_with_fewer_digits: int) -> None:
    entry = len(canonical_bytes({"k": "000000"}))
    fits_two = empty_file_size(KIND, IDENTITY, last_with_fewer_digits) + 2 * entry + 1
    kind = _under(bytes_per_file=fits_two, files=1_000, entries_per_file=10, entries_in_all=1_000)
    counts = [each.summary.count for each in _split(2 * last_with_fewer_digits + 5, kind)]
    assert counts[last_with_fewer_digits - 1] == 2
    assert counts[last_with_fewer_digits] == 1


def test_an_entry_larger_than_a_file_may_be_is_refused() -> None:
    kind = _under(bytes_per_file=empty_file_size(KIND, IDENTITY, 1) + 5)
    with pytest.raises(NumberedFilesLimitError, match="larger than the file it goes into"):
        _split(1, kind)


def test_an_entry_larger_than_the_file_it_goes_into_is_refused_after_the_cut_not_before_it() -> None:
    # Every file holds one entry; the entry that fills file 9 exactly alone is read into it, and the next entry, which
    # would have to go into file 10 with its one digit more, is larger than that file may be.
    entry = len(canonical_bytes({"k": "000000"}))
    kind = _under(bytes_per_file=empty_file_size(KIND, IDENTITY, 9) + entry, files=1_000, entries_in_all=1_000)
    assert [each.summary.count for each in _split(9, kind)] == [1] * 9
    with pytest.raises(NumberedFilesLimitError, match="larger than the file it goes into"):
        _split(10, kind)


def test_a_list_with_more_files_or_entries_than_a_list_may_have_is_refused_by_the_cut() -> None:
    with pytest.raises(NumberedFilesLimitError, match="more files"):
        _split(7, _under(files=2))
    with pytest.raises(NumberedFilesLimitError, match="more entries"):
        _split(7, _under(entries_in_all=6))
    assert len(_split(6, _under(files=2, entries_in_all=6))) == 2


def test_entries_out_of_order_or_repeated_are_refused() -> None:
    for entries in ([{"k": "b"}, {"k": "a"}], [{"k": "a"}, {"k": "a"}]):
        with pytest.raises(NumberedFilesWriterFaultError, match="strictly increasing"):
            list(split_into_files(KIND, IDENTITY, entries))


def test_a_file_is_given_before_the_entries_after_it_are_asked_for() -> None:
    asked: list[int] = []

    def entries() -> Iterator[dict[str, Any]]:
        for index, entry in enumerate(_entries(10)):
            asked.append(index)
            yield entry

    first = next(split_into_files(KIND, IDENTITY, entries()))
    assert first.summary.count == 3
    assert asked == [0, 1, 2, 3]


def test_a_file_that_was_cut_is_read_back_with_the_summary_it_was_cut_with() -> None:
    for each in _split(7):
        read = _read(each.data, each.summary.digest, each.summary.number)
        assert not isinstance(read, FileProblem)
        assert read.summary == each.summary
        assert len(read.entries) == each.summary.count


def test_a_file_is_hashed_once(monkeypatch: pytest.MonkeyPatch) -> None:
    each = _split(3)[0]
    hashed: list[bytes] = []

    def counting(data: bytes) -> str:
        hashed.append(data)
        return digest(data)

    monkeypatch.setattr(numbered_files, "digest", counting)
    read = _read(each.data, each.summary.digest, each.summary.number)
    assert not isinstance(read, FileProblem)
    assert read.summary == each.summary
    assert hashed == [each.data]


def test_a_file_that_is_not_given_is_absent_and_the_message_says_so() -> None:
    read = _read(None, digest(b"x"))
    assert _problem(read) == "absent"
    assert read.message == ABSENT
    assert "digest" not in read.message


def test_a_file_larger_than_a_file_may_be_is_refused_before_its_digest_is_looked_at() -> None:
    assert _problem(_read(b"x" * (LIMITS.bytes_per_file + 1), digest(b"another file"))) == "too_large"


def test_a_file_that_is_not_the_one_named_is_refused() -> None:
    each = _split(2)[0]
    assert _problem(_read(each.data, digest(b"another file"))) == "not_the_named_file"


@pytest.mark.parametrize(
    "data",
    [
        b"[]",
        b"[" * 80 + b"]" * 80,
        b"not json",
        b'{"a":1,"a":2}',
        canonical_bytes(file_document(KIND, IDENTITY, 1, _entries(1))) + b" ",
        canonical_bytes(file_document(KIND, IDENTITY, 1, [])),
    ],
)
def test_a_file_that_is_not_of_the_form_of_a_file_is_refused(data: bytes) -> None:
    problem = _problem(_read(data))
    assert problem in ("not_of_this_form", "not_canonical")


def test_a_file_with_more_values_than_a_file_may_hold_is_refused_before_it_is_parsed() -> None:
    kind = _under(values_per_file=5)
    each = _split(3)[0]
    assert _problem(_read(each.data, kind=kind)) == "not_of_this_form"


def test_a_file_with_a_key_missing_or_added_is_refused() -> None:
    document = file_document(KIND, IDENTITY, 1, _entries(1))
    for changed in ({**document, "spare": 1}, {key: value for key, value in document.items() if key != "run"}):
        assert _problem(_read(canonical_bytes(changed))) == "not_of_this_form"


def test_a_file_not_written_in_canonical_form_is_refused() -> None:
    each = _split(2)[0]
    spaced = each.data.replace(b",", b", ", 1)
    assert _problem(_read(spaced)) == "not_canonical"


def test_a_file_of_another_list_is_refused() -> None:
    for name, value in {"run": "run-2", "unit": "web", "apiVersion": "iltero.com/v2", "kind": "Other"}.items():
        document = {**file_document(KIND, IDENTITY, 1, _entries(1)), name: value}
        assert _problem(_read(canonical_bytes(document))) == "of_another_list"


def test_a_file_with_a_number_other_than_its_place_is_refused() -> None:
    each = _split(5)[1]
    assert _problem(_read(each.data, number=1)) == "of_another_place"
    assert not isinstance(_read(each.data, number=2), FileProblem)


def test_a_file_numbered_above_the_files_a_list_may_have_is_refused() -> None:
    kind = _under(files=2)
    data = canonical_bytes(file_document(KIND, IDENTITY, 3, _entries(1)))
    assert _problem(_read(data, number=3, kind=kind)) == "of_another_place"
    assert not isinstance(
        _read(canonical_bytes(file_document(KIND, IDENTITY, 2, _entries(1))), number=2, kind=kind), FileProblem
    )


def test_a_file_with_no_entry_is_refused_by_the_reader() -> None:
    data = canonical_bytes(file_document(KIND, IDENTITY, 1, []))
    assert _problem(_read(data)) == "not_of_this_form"


def test_a_number_that_is_not_a_whole_number_is_refused() -> None:
    for number in (True, 1.5, "1"):
        document = {**file_document(KIND, IDENTITY, 1, _entries(1)), "number": number}
        assert _problem(_read(canonical_bytes(document))) == "not_of_this_form"


def test_a_file_with_the_most_bytes_a_file_may_hold_is_read_and_one_byte_more_is_too_large() -> None:
    each = _split(1)[0]
    exact = _under(bytes_per_file=len(each.data))
    assert not isinstance(_read(each.data, kind=exact), FileProblem)
    assert _problem(_read(each.data, kind=_under(bytes_per_file=len(each.data) - 1))) == "too_large"


def test_a_file_too_deeply_nested_is_refused_before_it_is_parsed() -> None:
    called: list[Any] = []

    def parse(written: Any, identity: Mapping[str, str]) -> dict[str, Any]:
        called.append(written)
        return _parse(written, identity)

    kind = replace(KIND, parse=parse)
    deep = b"[" * 80 + b"]" * 80
    inside = canonical_bytes(file_document(KIND, IDENTITY, 1, _entries(1))).removesuffix(b"]}") + b"," + deep + b"]}"
    assert _problem(_read(inside, kind=kind)) == "not_of_this_form"
    assert called == []


def test_a_file_with_more_entries_than_a_file_may_hold_is_refused() -> None:
    data = canonical_bytes(file_document(KIND, IDENTITY, 1, _entries(4)))
    assert _problem(_read(data)) == "too_many_entries"


def test_a_file_with_an_entry_that_is_not_well_formed_is_refused() -> None:
    data = canonical_bytes(file_document(KIND, IDENTITY, 1, [{"k": 1}]))
    assert _problem(_read(data)) == "entry_not_well_formed"


def test_a_file_whose_entries_are_out_of_order_is_refused() -> None:
    for entries in ([{"k": "b"}, {"k": "a"}], [{"k": "a"}, {"k": "a"}]):
        data = canonical_bytes(file_document(KIND, IDENTITY, 1, entries))
        assert _problem(_read(data)) == "entries_out_of_order"


def test_a_problem_names_no_value() -> None:
    data = canonical_bytes(file_document(KIND, {**IDENTITY, "run": "a-secret-run"}, 1, _entries(1)))
    read = _read(data)
    assert "a-secret-run" not in read.message


def _summaries(count: int, kind: NumberedFileKind[dict[str, Any]] = KIND) -> tuple[list[ListedFile], list[Any]]:
    read = [each.summary for each in _split(count, kind)]
    return [ListedFile(each.digest, each.count, each.size_bytes) for each in read], read


def _types(problems: list[FileProblem]) -> list[tuple[str, int | None]]:
    return [(each.type, each.place) for each in problems]


def test_files_cut_by_the_rule_are_in_order_and_add_up() -> None:
    listed, read = _summaries(7)
    assert check_sequence(KIND, listed, 7, read) == []


def test_a_missing_file_is_reported_once_as_absent_at_its_place_and_not_as_a_changed_file() -> None:
    listed, read = _summaries(7)
    read[1] = FileProblem("absent", ABSENT, 2)
    problems = check_sequence(KIND, listed, 7, read)
    assert _types(problems) == [("absent", 2)]
    assert "digest" not in problems[0].message


def test_a_changed_file_keeps_the_problem_its_reading_gave() -> None:
    listed, read = _summaries(7)
    read[1] = FileProblem("not_the_named_file", "A file of the list is not the file its digest names.", 2)
    assert _types(check_sequence(KIND, listed, 7, read)) == [("not_the_named_file", 2)]


def test_a_file_that_could_not_be_read_skips_only_the_checks_that_need_it() -> None:
    listed, read = _summaries(7)
    read[1] = FileProblem("absent", ABSENT, 2)
    read[2] = replace(read[2], number=5)
    assert _types(check_sequence(KIND, listed, 7, read)) == [("absent", 2), ("numbering", 3)]


def test_a_file_the_record_lists_that_is_not_the_one_given_is_found() -> None:
    listed, read = _summaries(7)
    assert _types(check_sequence(KIND, [ListedFile(digest(b"x"), 3, listed[0].size_bytes), *listed[1:]], 7, read)) == [
        ("files_not_as_listed", 1)
    ]
    assert _types(check_sequence(KIND, listed[:2], 7, read)) == [
        ("count_not_as_listed", None),
        ("files_not_as_listed", None),
    ]


def test_a_file_that_holds_other_entries_than_the_record_says_is_found() -> None:
    listed, read = _summaries(7)
    changed = [ListedFile(listed[0].digest, 2, listed[0].size_bytes), *listed[1:]]
    assert ("count_not_as_listed", 1) in _types(check_sequence(KIND, changed, 7, read))


def test_files_numbered_one_after_the_other_from_1_in_the_order_listed_are_checked_by_themselves() -> None:
    listed, read = _summaries(7)
    read[2] = replace(read[2], number=4)
    assert _types(check_sequence(KIND, listed, 7, read)) == [("numbering", 3)]


def test_files_in_another_order_are_found() -> None:
    listed, read = _summaries(7)
    types = {each.type for each in check_sequence(KIND, listed, 7, [read[1], read[0], read[2]])}
    assert {"files_not_as_listed", "numbering", "order_across_files"} <= types


def test_a_count_that_does_not_add_up_is_found() -> None:
    listed, read = _summaries(7)
    assert _types(check_sequence(KIND, listed, 8, read)) == [("count_not_as_listed", None)]


def test_an_entry_in_two_files_is_found_because_the_order_does_not_go_on() -> None:
    first = _read(canonical_bytes(file_document(KIND, IDENTITY, 1, _entries(3))), number=1)
    second = _read(canonical_bytes(file_document(KIND, IDENTITY, 2, _entries(3))), number=2)
    listed = [ListedFile(each.summary.digest, each.summary.count, each.summary.size_bytes) for each in (first, second)]
    problems = check_sequence(KIND, listed, 6, [first.summary, second.summary])
    assert _types(problems) == [("order_across_files", 2)]


def test_an_entry_sent_again_after_a_file_not_given_is_found_because_the_order_goes_on_across_it() -> None:
    first = _read(canonical_bytes(file_document(KIND, IDENTITY, 1, _entries(2))), number=1)
    third = _read(canonical_bytes(file_document(KIND, IDENTITY, 3, _entries(1))), number=3)
    listed = [
        ListedFile(first.summary.digest, 2, first.summary.size_bytes),
        ListedFile(digest(b"a file not given"), 2, 0),
        ListedFile(third.summary.digest, 1, third.summary.size_bytes),
    ]
    absent = FileProblem("absent", ABSENT, 2)
    problems = check_sequence(KIND, listed, 5, [first.summary, absent, third.summary])
    assert _types(problems) == [("absent", 2), ("order_across_files", 3)]
    # The same files in order, with the third after the first's last entry, are only missing the file not given.
    after = _read(canonical_bytes(file_document(KIND, IDENTITY, 3, _entries(4)[2:])), number=3)
    listed[2] = ListedFile(after.summary.digest, 2, after.summary.size_bytes)
    assert _types(check_sequence(KIND, listed, 6, [first.summary, absent, after.summary])) == [("absent", 2)]


def test_a_cut_where_the_rule_does_not_cut_is_found() -> None:
    first = _read(canonical_bytes(file_document(KIND, IDENTITY, 1, _entries(3)[:2])), number=1)
    second = _read(canonical_bytes(file_document(KIND, IDENTITY, 2, _entries(5)[2:])), number=2)
    listed = [ListedFile(each.summary.digest, each.summary.count, each.summary.size_bytes) for each in (first, second)]
    problems = check_sequence(KIND, listed, 5, [first.summary, second.summary])
    assert _types(problems) == [("cut_not_by_rule", 1)]


def test_a_file_cut_by_its_bytes_is_not_a_cut_where_the_rule_does_not_cut() -> None:
    entry = len(canonical_bytes({"k": "000000"}))
    kind = _under(bytes_per_file=file_size(empty_file_size(KIND, IDENTITY, 1), [entry, entry]))
    listed, read = _summaries(5, kind)
    assert check_sequence(kind, listed, 5, read) == []


def test_the_list_a_record_gives_is_checked_before_any_file_is_opened() -> None:
    ok = ListedFile(digest(b"x"), 3, 100)
    assert listing_problems(KIND, [ok, ok], 6) == []
    assert _types(listing_problems(_under(files=1), [ok, ok], 6)) == [("too_many_files", None)]
    assert _types(listing_problems(_under(entries_in_all=5), [ok, ok], 6)) == [("too_many_entries_in_all", None)]
    assert _types(listing_problems(KIND, [ListedFile(ok.digest, 4, 100)], 4)) == [("listed_count_over_limit", 1)]
    assert _types(listing_problems(KIND, [ok, ListedFile(ok.digest, 0, 100)], 3)) == [("listed_file_holds_no_entry", 2)]
    assert _types(listing_problems(KIND, [ok], 4)) == [("count_not_as_listed", None)]


def test_a_listed_size_over_a_file_and_sizes_over_the_bytes_of_a_list_are_found() -> None:
    big = ListedFile(digest(b"x"), 3, LIMITS.bytes_per_file + 1)
    assert _types(listing_problems(KIND, [big], 3)) == [("listed_size_over_limit", 1)]
    each = ListedFile(digest(b"x"), 3, 600)
    assert _types(listing_problems(_under(bytes_in_all=1_000), [each, each], 6)) == [("too_many_bytes_in_all", None)]
    assert listing_problems(_under(bytes_in_all=1_200), [each, each], 6) == []


def test_a_list_with_more_bytes_than_a_list_may_have_is_refused_by_the_cut() -> None:
    each_file = [each.summary.size_bytes for each in _split(7)]
    exact = _under(bytes_in_all=sum(each_file))
    assert len(_split(7, exact)) == 3
    with pytest.raises(NumberedFilesLimitError, match="more bytes"):
        _split(7, _under(bytes_in_all=sum(each_file) - 1))


def test_a_file_given_with_another_size_than_listed_is_found() -> None:
    listed, read = _summaries(7)
    changed = [ListedFile(listed[0].digest, listed[0].count, listed[0].size_bytes + 1), *listed[1:]]
    assert _types(check_sequence(KIND, changed, 7, read)) == [("files_not_as_listed", 1)]


def test_check_sequence_gives_the_listing_problems_whatever_the_files_read() -> None:
    listed, read = _summaries(7)
    assert _types(check_sequence(_under(files=2), listed, 7, read)) == [("too_many_files", None)]
    assert _types(check_sequence(_under(entries_in_all=6), listed, 7, read)) == [("too_many_entries_in_all", None)]


def test_a_number_of_files_read_other_than_the_number_listed_is_found() -> None:
    listed, read = _summaries(7)
    assert ("files_not_as_listed", None) in _types(check_sequence(KIND, listed, 7, read[:2]))


def test_every_problem_is_a_full_sentence_that_names_no_value() -> None:
    for message in (ABSENT, TOO_LARGE, NOT_THE_NAMED_FILE, NOT_OF_THIS_FORM, NOT_CANONICAL, OF_ANOTHER_LIST):
        assert message[0].isupper() and message.endswith(".")


def test_every_file_the_reader_refuses_for_its_shape_is_one_the_model_of_the_file_cannot_be_read_as() -> None:
    # The reader is the one rule for what a file is: a file with no entry or a number past the files a list may have is
    # refused by it, and nothing it refuses for its shape is read.
    for entries, number in ((_entries(0), 1), (_entries(1), 0), (_entries(1), 51)):
        data = canonical_bytes(file_document(KIND, IDENTITY, number, entries))
        assert isinstance(_read(data, number=number), FileProblem)


def test_a_refusal_for_a_limit_is_a_limit_error_and_not_a_writer_error() -> None:
    with pytest.raises(NumberedFilesLimitError) as raised:
        _split(7, _under(files=2))
    assert isinstance(raised.value, NumberedFilesError)
    assert not isinstance(raised.value, NumberedFilesWriterFaultError)


def test_a_refusal_for_the_writer_s_own_fault_is_a_writer_error_and_not_a_limit_error() -> None:
    with pytest.raises(NumberedFilesWriterFaultError) as raised:
        list(split_into_files(KIND, IDENTITY, [{"k": "b"}, {"k": "a"}]))
    assert isinstance(raised.value, NumberedFilesError)
    assert not isinstance(raised.value, NumberedFilesLimitError)


def test_the_message_of_a_file_not_given_keeps_its_digest_and_name_when_copied_or_pickled() -> None:
    message = FileNotGiven(ABSENT, "sha256:abc", "runtime/resolutions/001.json")
    for again in (copy.copy(message), copy.deepcopy(message), pickle.loads(pickle.dumps(message))):  # noqa: S301
        assert isinstance(again, FileNotGiven) and again.digest == "sha256:abc" and again == ABSENT
        assert again.ref_id == "runtime/resolutions/001.json"


def test_a_file_not_given_carries_the_name_the_register_gives_its_file() -> None:
    listed = [ListedFile("sha256:aaa", 1, 10), ListedFile("sha256:bbb", 1, 10)]
    pairs = problem_pairs([FileProblem("absent", ABSENT, 2)], listed, "files", lambda place: f"part/{place:03d}.json")
    assert [(where, what) for where, what in pairs] == [("files.1", ABSENT)]
    given = pairs[0][1]
    assert isinstance(given, FileNotGiven) and given.digest == "sha256:bbb" and given.ref_id == "part/002.json"
