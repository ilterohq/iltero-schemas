"""A long list kept in numbered files, so no one file is larger than a reader can hold.

A list of entries in a fixed order is cut into files of canonical JSON (RFC 8785). Each file says what kind of file it
is, the facts every file of the list shares (``identity``: for example the run and the unit), its number, counted from
1, and its entries. The cut is fixed, so two programs that write the same entries write the same files: a file takes
entries until the next one would pass its entry limit or its byte limit. A file's size is the size of its canonical
bytes, which include its number, so a number with one more digit makes the file a little larger.

``split_into_files`` writes the files one at a time from entries given one at a time, in their order.
``read_numbered_file`` reads one file against the digest the record lists for it, and is the one rule for what a file
is. ``listing_problems`` checks what the record lists before any file is opened. ``check_sequence`` checks the files
together, from what reading each one gave (``FileSummary``), so a reader never needs two files in memory at once.
A problem is typed and names what is wrong, never a value. A file that is not given is ``absent``, never a changed
file, and the checks that need it are skipped. What a reader gives for a file, and what it leaves out, is in
``kept_files.KeptFiles``.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Generic, Literal, TypeVar

from iltero_schemas.canonical.common.encoding import CanonicalizationError, canonical_bytes, digest
from iltero_schemas.models.common.base import API_VERSION
from iltero_schemas.models.common.sent_documents import within_json_shape
from iltero_schemas.models.common.strict_json import strict_json

__all__ = [
    "ABSENT",
    "COUNT_NOT_AS_LISTED",
    "CUT_NOT_BY_RULE",
    "ENTRIES_OUT_OF_ORDER",
    "ENTRY_NOT_WELL_FORMED",
    "Entry",
    "FILES_NOT_AS_LISTED",
    "FIRST_FILE_NUMBER",
    "FileLimits",
    "FileNotGiven",
    "FileProblem",
    "FileProblemType",
    "FileSummary",
    "LISTED_COUNT_OVER_LIMIT",
    "LISTED_FILE_HOLDS_NO_ENTRY",
    "LISTED_SIZE_OVER_LIMIT",
    "ListedFile",
    "NOT_CANONICAL",
    "NOT_OF_THIS_FORM",
    "NOT_THE_NAMED_FILE",
    "NUMBERING",
    "NumberedFileKind",
    "NumberedFilesError",
    "NumberedFilesLimitError",
    "NumberedFilesWriterFaultError",
    "OF_ANOTHER_LIST",
    "OF_ANOTHER_PLACE",
    "ORDER_ACROSS_FILES",
    "OrderKey",
    "ReadFile",
    "SplitFile",
    "TOO_LARGE",
    "TOO_MANY_BYTES_IN_ALL",
    "TOO_MANY_ENTRIES",
    "TOO_MANY_ENTRIES_IN_ALL",
    "TOO_MANY_FILES",
    "check_sequence",
    "empty_file_size",
    "file_document",
    "file_size",
    "listing_problems",
    "problem_pairs",
    "read_numbered_file",
    "split_into_files",
]

Entry = TypeVar("Entry")
# What entries are put in order by: compared as text, one part after the other.
OrderKey = tuple[str, ...]
# The number of the first file of a list.
FIRST_FILE_NUMBER = 1

FileProblemType = Literal[
    # Reading one file.
    "absent",
    "too_large",
    "not_the_named_file",
    "not_of_this_form",
    "not_canonical",
    "of_another_list",
    "of_another_place",
    "too_many_entries",
    "entry_not_well_formed",
    "entries_out_of_order",
    # What the record lists.
    "too_many_files",
    "too_many_entries_in_all",
    "listed_file_holds_no_entry",
    "listed_count_over_limit",
    "listed_size_over_limit",
    "too_many_bytes_in_all",
    # The files together.
    "files_not_as_listed",
    "count_not_as_listed",
    "numbering",
    "order_across_files",
    "cut_not_by_rule",
]

ABSENT = "A file the record lists is not given."


class FileNotGiven(str):
    """The message of a file the record lists that is not given, with the digest the record names for it and the name
    the record's register gives it (``ref_id``). A problem whose message is a ``FileNotGiven`` is of that kind, whatever
    its wording; it compares equal to its text."""

    digest: str
    ref_id: str

    def __new__(cls, text: str, digest: str, ref_id: str) -> FileNotGiven:
        found = super().__new__(cls, text)
        found.digest = digest
        found.ref_id = ref_id
        return found

    def __getnewargs__(self) -> tuple[str, str, str]:  # type: ignore[override]
        return (str(self), self.digest, self.ref_id)


TOO_LARGE = "A file of the list is larger than a file of its kind may be."
NOT_THE_NAMED_FILE = "A file of the list is not the file its digest names."
NOT_OF_THIS_FORM = (
    "A file of the list is not a numbered file of its kind with at least one entry, or it nests or counts more values "
    "than a file may."
)
NOT_CANONICAL = "A file of the list is not written in canonical JSON form."
OF_ANOTHER_LIST = "A file of the list belongs to another list than the record's."
OF_ANOTHER_PLACE = "A file of the list has a number other than its place in the record's list."
TOO_MANY_ENTRIES = "A file of the list holds more entries than a file may."
ENTRY_NOT_WELL_FORMED = "A file of the list holds an entry that is not well formed."
ENTRIES_OUT_OF_ORDER = "A file of the list holds entries that are not in strictly increasing order."
TOO_MANY_FILES = "The record lists more files than a list may have."
TOO_MANY_ENTRIES_IN_ALL = "The record counts more entries than a list may have."
LISTED_FILE_HOLDS_NO_ENTRY = "The record lists a file that holds no entry."
LISTED_COUNT_OVER_LIMIT = "The record lists a file with more entries than a file may hold."
LISTED_SIZE_OVER_LIMIT = "The record lists a file larger than a file may be."
TOO_MANY_BYTES_IN_ALL = "The files the record lists are larger together than a list may be."
FILES_NOT_AS_LISTED = "The files given are not the files the record lists."
COUNT_NOT_AS_LISTED = "The entries of the files do not add up to the count the record gives."
NUMBERING = "The files are not numbered one after the other from 1, in the order the record lists them."
ORDER_ACROSS_FILES = "The order of the entries does not go on from one file to the next."
CUT_NOT_BY_RULE = "A file ends where the rule for cutting the list does not end it."


@dataclass(frozen=True)
class FileLimits:
    """What bounds a list of numbered files: the entries, bytes and JSON values of one file, and the files, entries
    and bytes of the list (the bytes of all the files together)."""

    entries_per_file: int
    bytes_per_file: int
    values_per_file: int
    files: int
    entries_in_all: int
    bytes_in_all: int


@dataclass(frozen=True)
class NumberedFileKind(Generic[Entry]):
    """One kind of numbered file: its ``kind`` word, the key its entries are under, its limits, how an entry is read
    (given the shared facts of the list, raising ``ValueError`` when it is not well formed) and written, and what
    entries are put in order by. The writer does not count JSON values, so a kind must keep a file of its largest
    entries, cut by the entry and byte limits, within ``values_per_file``."""

    kind: str
    entries_key: str
    limits: FileLimits
    parse: Callable[[Any, Mapping[str, str]], Entry]
    dump: Callable[[Entry], Mapping[str, Any]]
    order_key: Callable[[Entry], OrderKey]


@dataclass(frozen=True)
class FileProblem:
    """Why a file, or the list of files, cannot be used: its type, a full sentence, and the place in the record's list
    of the file it is about (counted from 1), or None for a problem of the list as a whole."""

    type: FileProblemType
    message: str
    place: int | None


@dataclass(frozen=True)
class ListedFile:
    """What a record says of one of its files: its digest, how many entries it holds and its size."""

    digest: str
    count: int
    size_bytes: int


@dataclass(frozen=True)
class FileSummary:
    """What reading one file gave, enough to check the list of files without reading the file again: its place, digest,
    entries and size, the size of its first entry, and the order keys of its first and last entry."""

    number: int
    digest: str
    count: int
    size_bytes: int
    first_entry_size_bytes: int
    first_key: OrderKey
    last_key: OrderKey


@dataclass(frozen=True)
class SplitFile:
    """One file of a list the writer cut, its bytes and its summary."""

    data: bytes
    summary: FileSummary


@dataclass(frozen=True)
class ReadFile(Generic[Entry]):
    """A file that was read: its entries, in order, and its summary."""

    entries: list[Entry]
    summary: FileSummary


class NumberedFilesError(ValueError):
    """The writer could not write the list of files: it was given what no list can hold, or it was itself at fault.
    Catch ``NumberedFilesLimitError`` or ``NumberedFilesWriterFaultError`` to tell the two apart."""


class NumberedFilesLimitError(NumberedFilesError):
    """The list passes a limit: an entry larger than a file may be, or more entries, files or bytes than a list may
    have."""


class NumberedFilesWriterFaultError(NumberedFilesError):
    """The writer's own fault, whatever the list holds: entries not in strictly increasing order, a file that does not
    name its entries once, or entries that disagree with the record they belong to."""


def file_document(
    kind: NumberedFileKind[Entry], identity: Mapping[str, str], number: int, entries: Sequence[Any]
) -> dict[str, Any]:
    """The document of the file ``number`` of a list with ``entries`` (each already written as plain JSON)."""
    return {
        "apiVersion": API_VERSION,
        "kind": kind.kind,
        **identity,
        "number": number,
        kind.entries_key: list(entries),
    }


def _empty_file(kind: NumberedFileKind[Entry], identity: Mapping[str, str], number: int) -> tuple[bytes, bytes]:
    """The canonical bytes of the file ``number`` before its entries and after them: the file is these, with the
    entries joined by commas between square brackets in the middle."""
    empty = canonical_bytes(file_document(kind, identity, number, []))
    marker = f'"{kind.entries_key}":[]'.encode()
    before, found, after = empty.partition(marker)
    if not found or marker in after:
        raise NumberedFilesWriterFaultError("a file names its entries once")
    return before + marker[:-1], b"]" + after


def empty_file_size(kind: NumberedFileKind[Entry], identity: Mapping[str, str], number: int) -> int:
    """The size of the file ``number`` with no entry. With entries, its size is this, plus the size of each entry,
    plus one for each comma between two entries."""
    return len(canonical_bytes(file_document(kind, identity, number, [])))


def file_size(empty_size: int, entry_sizes: Iterable[int]) -> int:
    """The size of a file whose entries have ``entry_sizes``, given its ``empty_size`` (``empty_file_size``)."""
    sizes = list(entry_sizes)
    return empty_size + sum(sizes) + max(len(sizes) - 1, 0)


def split_into_files(
    kind: NumberedFileKind[Entry],
    identity: Mapping[str, str],
    entries: Iterable[Entry],
    encode: Callable[[Entry], bytes] | None = None,
) -> Iterator[SplitFile]:
    """The files that hold ``entries``, each given as soon as it is full.

    ``entries`` come one at a time, in strictly increasing order of ``kind.order_key``; a file takes entries until the
    next would pass the entries or the bytes a file may hold. No entries give no file. Raises
    ``NumberedFilesWriterFaultError`` when the entries are not in order, and ``NumberedFilesLimitError`` when one is
    larger than the file it would go into, or the list would pass the files, the entries or the bytes a list may have.
    ``encode`` gives an entry's canonical bytes, for a caller that has them already; it is the canonical form of the
    entry as ``kind.dump`` writes it unless given.
    """
    limits = kind.limits
    number = FIRST_FILE_NUMBER
    start, end = _empty_file(kind, identity, number)
    size = len(start) + len(end)
    pieces: list[bytes] = []
    keys: list[OrderKey] = []
    previous: OrderKey | None = None
    in_all = 0
    bytes_done = 0

    def finished() -> SplitFile:
        nonlocal bytes_done
        data = start + b",".join(pieces) + end
        bytes_done += len(data)
        summary = FileSummary(number, digest(data), len(pieces), len(data), len(pieces[0]), keys[0], keys[-1])
        return SplitFile(data, summary)

    for entry in entries:
        key = kind.order_key(entry)
        if previous is not None and key <= previous:
            raise NumberedFilesWriterFaultError("entries are given in strictly increasing order")
        previous = key
        piece = canonical_bytes(kind.dump(entry)) if encode is None else encode(entry)
        in_all += 1
        if in_all > limits.entries_in_all:
            raise NumberedFilesLimitError("the list has more entries than a list may have")
        if pieces and (len(pieces) + 1 > limits.entries_per_file or size + 1 + len(piece) > limits.bytes_per_file):
            yield finished()
            number += 1
            if number > limits.files:
                raise NumberedFilesLimitError("the list has more files than a list may have")
            start, end = _empty_file(kind, identity, number)
            size = len(start) + len(end)
            pieces, keys = [], []
        if size + (1 if pieces else 0) + len(piece) > limits.bytes_per_file:
            raise NumberedFilesLimitError("an entry is larger than the file it goes into may be")
        size += (1 if pieces else 0) + len(piece)
        if bytes_done + size > limits.bytes_in_all:
            raise NumberedFilesLimitError("the list has more bytes than a list may have")
        pieces.append(piece)
        keys.append(key)
    if pieces:
        yield finished()


def read_numbered_file(
    kind: NumberedFileKind[Entry],
    identity: Mapping[str, str],
    data: bytes | None,
    named_digest: str,
    number: int,
) -> ReadFile[Entry] | FileProblem:
    """The file ``number`` of a list that ``identity`` describes, read from ``data`` (None when it is not given), which
    the record names by ``named_digest``; or the first problem, in this order: not given, larger than a file may be,
    another digest, not of the form of a file (checked before anything is parsed), not canonical JSON, another list,
    another place, too many entries, an entry not well formed, entries out of order.

    A file holds at least one entry, and its number is at most the files a list may have. A reader gives at most
    ``bytes_per_file`` plus one byte of a file, which is then too large, and no more. The problem is about the file at
    place ``number``. The digest of ``data`` is worked out once; it is ``named_digest`` once it matches."""
    limits = kind.limits

    def refused(type_: FileProblemType, message: str) -> FileProblem:
        return FileProblem(type_, message, number)

    if data is None:
        return refused("absent", ABSENT)
    if len(data) > limits.bytes_per_file:
        return refused("too_large", TOO_LARGE)
    if digest(data) != named_digest:
        return refused("not_the_named_file", NOT_THE_NAMED_FILE)
    if not within_json_shape(data, limits.values_per_file):
        return refused("not_of_this_form", NOT_OF_THIS_FORM)
    try:
        document = strict_json(data, "a numbered file")
        canonical = canonical_bytes(document)
    except (ValueError, CanonicalizationError):
        return refused("not_of_this_form", NOT_OF_THIS_FORM)
    if canonical != data:
        return refused("not_canonical", NOT_CANONICAL)
    # The canonical copy is the same bytes as ``data``; it is let go of before the entries are parsed.
    del canonical
    shared = {"apiVersion": API_VERSION, "kind": kind.kind, **identity}
    if not isinstance(document, dict) or set(document) != {*shared, "number", kind.entries_key}:
        return refused("not_of_this_form", NOT_OF_THIS_FORM)
    if any(document[name] != value for name, value in shared.items()):
        return refused("of_another_list", OF_ANOTHER_LIST)
    entries_written = document[kind.entries_key]
    file_number = document["number"]
    if not isinstance(entries_written, list) or isinstance(file_number, bool) or not isinstance(file_number, int):
        return refused("not_of_this_form", NOT_OF_THIS_FORM)
    if not entries_written:
        return refused("not_of_this_form", NOT_OF_THIS_FORM)
    if file_number != number or number < FIRST_FILE_NUMBER or number > limits.files:
        return refused("of_another_place", OF_ANOTHER_PLACE)
    if len(entries_written) > limits.entries_per_file:
        return refused("too_many_entries", TOO_MANY_ENTRIES)
    try:
        entries = [kind.parse(each, identity) for each in entries_written]
    except ValueError:
        return refused("entry_not_well_formed", ENTRY_NOT_WELL_FORMED)
    keys = [kind.order_key(each) for each in entries]
    if any(earlier >= later for earlier, later in zip(keys, keys[1:], strict=False)):
        return refused("entries_out_of_order", ENTRIES_OUT_OF_ORDER)
    first_size = len(canonical_bytes(entries_written[0]))
    summary = FileSummary(number, named_digest, len(entries), len(data), first_size, keys[0], keys[-1])
    return ReadFile(entries, summary)


def listing_problems(kind: NumberedFileKind[Entry], listed: Sequence[ListedFile], count: int) -> list[FileProblem]:
    """What is wrong with what a record lists, before any file is opened: more files than a list may have, more entries
    than a list may have, a listed file with no entry or with more entries than a file may hold, and entries that do
    not add up to ``count``."""
    limits = kind.limits
    problems: list[FileProblem] = []
    if len(listed) > limits.files:
        problems.append(FileProblem("too_many_files", TOO_MANY_FILES, None))
    if count > limits.entries_in_all:
        problems.append(FileProblem("too_many_entries_in_all", TOO_MANY_ENTRIES_IN_ALL, None))
    for place, each in enumerate(listed, FIRST_FILE_NUMBER):
        if each.count < 1:
            problems.append(FileProblem("listed_file_holds_no_entry", LISTED_FILE_HOLDS_NO_ENTRY, place))
        elif each.count > limits.entries_per_file:
            problems.append(FileProblem("listed_count_over_limit", LISTED_COUNT_OVER_LIMIT, place))
        if each.size_bytes > limits.bytes_per_file:
            problems.append(FileProblem("listed_size_over_limit", LISTED_SIZE_OVER_LIMIT, place))
    if sum(each.size_bytes for each in listed) > limits.bytes_in_all:
        problems.append(FileProblem("too_many_bytes_in_all", TOO_MANY_BYTES_IN_ALL, None))
    if sum(each.count for each in listed) != count:
        problems.append(FileProblem("count_not_as_listed", COUNT_NOT_AS_LISTED, None))
    return problems


def check_sequence(
    kind: NumberedFileKind[Entry],
    listed: Sequence[ListedFile],
    count: int,
    read: Sequence[FileSummary | FileProblem],
) -> list[FileProblem]:
    """What is wrong with the files together, given what the record lists for them (``listed``, in order), the entries
    it says all of them hold (``count``) and what reading each gave (``read``, in the same order: its summary, or the
    problem that reading it gave).

    First what the record lists (``listing_problems``). A file that could not be read is reported once, at its place,
    as the problem its reading gave; an absent file stays ``absent``, and only the checks that need that file are
    skipped. Each file read is the digest and the entries the record lists for it, and is at its place. The order of
    entries goes on from each file read to the next one read, even when a file is not given between them, so none
    repeats; this holds for evaluation files and resolution files alike. Each cut is where the rule puts it: a file
    is followed by another only when it holds as many entries as a file may, or the next file's first entry would not
    have fitted."""
    limits = kind.limits
    problems = listing_problems(kind, listed, count)
    if len(listed) != len(read):
        return [*problems, FileProblem("files_not_as_listed", FILES_NOT_AS_LISTED, None)]
    for place, (given, found) in enumerate(zip(listed, read, strict=True), FIRST_FILE_NUMBER):
        if isinstance(found, FileProblem):
            problems.append(found if found.place == place else FileProblem(found.type, found.message, place))
            continue
        if found.digest != given.digest or found.size_bytes != given.size_bytes:
            problems.append(FileProblem("files_not_as_listed", FILES_NOT_AS_LISTED, place))
        if found.count != given.count:
            problems.append(FileProblem("count_not_as_listed", COUNT_NOT_AS_LISTED, place))
        if found.number != place:
            problems.append(FileProblem("numbering", NUMBERING, place))
    # Each file read follows the nearest file before it that was read: a file not given, or refused, is stepped over, so
    # an entry sent again after a file not given is found too. Only two files side by side have their cut checked.
    earlier: FileSummary | None = None
    earlier_place = 0
    for place, later in enumerate(read, FIRST_FILE_NUMBER):
        if isinstance(later, FileProblem):
            continue
        if earlier is not None:
            if earlier.last_key >= later.first_key:
                problems.append(FileProblem("order_across_files", ORDER_ACROSS_FILES, place))
            if earlier_place == place - 1:
                full = earlier.count >= limits.entries_per_file
                no_room = earlier.size_bytes + 1 + later.first_entry_size_bytes > limits.bytes_per_file
                if not (full or no_room):
                    problems.append(FileProblem("cut_not_by_rule", CUT_NOT_BY_RULE, place - 1))
        earlier, earlier_place = later, place
    return problems


def problem_pairs(
    problems: Sequence[FileProblem], listed: Sequence[ListedFile], where: str, ref_id_of: Callable[[int], str]
) -> list[tuple[str, str]]:
    """``problems`` of the files ``listed`` as (where, what) pairs: ``where`` for a problem of the list as a whole, and
    ``where`` and the file's place counted from 0 for a problem of one file. A file not given is given as a
    ``FileNotGiven``, with the digest the record names for it and its name in the register (``ref_id_of`` its place,
    counted from 1)."""
    return [
        (
            where if each.place is None else f"{where}.{each.place - 1}",
            FileNotGiven(each.message, listed[each.place - 1].digest, ref_id_of(each.place))
            if each.type == "absent" and each.place is not None
            else each.message,
        )
        for each in problems
    ]
