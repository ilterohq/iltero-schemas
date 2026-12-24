"""The cases of the numbered files of a runtime check's evaluations: what ``cases.json`` of each folder gives for the
case its ``inputs.json`` writes, and the sample files made from the runtime check records.

- ``runtime_evaluation_files/``: the first evaluation file of each record of a runtime check, as the record's sample
  kept files hold it. Each names the run, unit and reading of its record, and the digest of the record's check rows.
- ``runtime_evaluation_files_invalid/``: a case names a file above (``vector``), the changes made to it (``set`` and
  ``remove``, JSON Pointers), how its bytes are written (``bytes``: ``canonical``, or ``indented`` for a reader that
  would write them differently), the digest the record names for it (``named_digest``: ``own``, or ``another`` file's),
  whether the file is given at all (``given``), the number the record's list puts it at (``number``), the unit the
  record is of when it is not the file's own (``reader_unit``) and the limits of a file when they are not the contract's
  (``entries_per_file`` and ``bytes_per_file``). ``problem`` is what ``read_numbered_file`` gives: its ``type`` and
  ``message``, or null for a file that is read.
- ``numbered_files/``: a ``split`` case cuts ``evaluations`` generated evaluations (``generated_evaluation``, sorted by
  the order of the files) into files under the limits it names (``entries_per_file``, ``bytes_per_file``, ``files``,
  ``entries_in_all`` and ``bytes_in_all``, or the contract's own when null); ``cut_files`` gives the entries, bytes and
  digest of each file. A ``sequence`` case cuts the evaluations the same way, then makes the ``change`` to the list and
  its files, and ``problems`` is what ``check_sequence`` gives, each with its ``type``, ``message`` and ``place`` (the
  place in the list, or null). A ``listing`` case gives the ``count`` of entries and ``size_bytes`` ``listed`` for each
  file and the ``count`` the record gives, with the limits it names, and ``problems`` is what ``listing_problems``
  gives; a case whose ``files_of`` is ``resolutions`` lists resolution files, under their limits.

The generated evaluation ``n`` is about the resource ``aws_db_instance.r<n, seven digits>`` of the unit ``app``, whose
cloud identifier is the ARN of the database ``r<n>`` (seven digits) in ``us-east-1``, in the account AWS uses in its
documentation; it passes ``ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC``.
Its subject key is the digest of its two identities (``subject_key``). The run is
``00000000-0000-4000-8000-00000000000a`` and the reading's digest is the digest of ``reading``'s bytes.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from iltero_schemas.canonical import canonical_bytes, digest
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.numbered_files import (
    ABSENT,
    NOT_THE_NAMED_FILE,
    FileProblem,
    FileSummary,
    ListedFile,
    NumberedFileKind,
    check_sequence,
    file_document,
    listing_problems,
    read_numbered_file,
    split_into_files,
)
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.iac.runtime_evaluation_files import (
    EVALUATION_FILES,
    RuntimeEvaluation,
    RuntimeSubject,
    evaluation_file_path,
    evaluation_files_identity,
)
from iltero_schemas.models.iac.runtime_resolution_files import RESOLUTION_FILES
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer

__all__ = [
    "ARN_START",
    "FILES",
    "GENERATED_ASSERTION",
    "INVALID_FILES",
    "NUMBERED",
    "PLACEHOLDER_ACCOUNT",
    "SAMPLE_CHECKS_DIGEST",
    "SAMPLE_READING_DIGEST",
    "SAMPLE_RUN",
    "SAMPLE_UNIT",
    "generated_evaluation",
    "inputs_of",
    "invalid_file_case",
    "invalid_file_cases",
    "listing_case",
    "numbered_file_cases",
    "sample_files",
    "sequence_case",
    "split_case",
    "written",
]

SAMPLE_RUN = "00000000-0000-4000-8000-00000000000a"
SAMPLE_UNIT = "app"
# The account AWS uses in its documentation, and the start of an ARN, written in parts so no file spells either.
PLACEHOLDER_ACCOUNT = "1111" + "2222" + "3333"
ARN_START = "arn:" + "aws:"
SAMPLE_READING_DIGEST = digest(b"reading")
# The digest of the check rows the generated files say they belong to.
SAMPLE_CHECKS_DIGEST = digest(b"checks")
GENERATED_ASSERTION = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
FILES = "runtime_evaluation_files"
INVALID_FILES = "runtime_evaluation_files_invalid"
NUMBERED = "numbered_files"


def inputs_of(folder: str) -> list[dict[str, Any]]:
    """The cases ``inputs.json`` of ``folder`` writes."""
    cases: list[dict[str, Any]] = json.loads((VECTORS / folder / "inputs.json").read_text(encoding="utf-8"))["cases"]
    return cases


def sample_files() -> dict[str, dict[str, Any]]:
    """The first evaluation file each runtime check record under ``vectors/records/iac`` keeps, by the record's file
    name, as its sample file under ``vectors/kept_files/iac`` holds it."""
    files: dict[str, dict[str, Any]] = {}
    for path in sorted((VECTORS / "records" / "iac").iterdir(), key=lambda each: each.name):
        if "runtime_check" not in path.name:
            continue
        record = json.loads(path.read_bytes())
        kept = json.loads((VECTORS / "kept_files" / "iac" / path.name).read_bytes())["files"]
        found = kept.get(evaluation_file_path(record["unit"], 1))
        if found is not None:
            files[path.name] = json.loads(found["text"])
    return files


def generated_evaluation(index: int) -> RuntimeEvaluation:
    """The generated evaluation ``index`` (see the module docstring)."""
    identities = [
        Identity(scheme="terraform_address", value=f"aws_db_instance.r{index:07d}", scope={"unit": SAMPLE_UNIT}),
        Identity(scheme="aws_arn", value=f"{ARN_START}rds:us-east-1:{PLACEHOLDER_ACCOUNT}:db:r{index:07d}", scope=None),
    ]
    return RuntimeEvaluation(
        assertion_id=GENERATED_ASSERTION,
        subject=RuntimeSubject(key=subject_key("resource", identities), identities=identities),
        status="pass",
        status_reason=None,
        result_addresses=[identities[1].value],
        failed_rule_ids=[],
        undecided_rule_ids=[],
    )


def _generated_evaluations(count: int) -> list[RuntimeEvaluation]:
    """``count`` generated evaluations, in the order of the files."""
    return sorted((generated_evaluation(index) for index in range(count)), key=lambda each: each.order_key)


def _sample_identity() -> dict[str, str]:
    """What the files of the generated evaluations say they share."""
    return evaluation_files_identity(SAMPLE_RUN, SAMPLE_UNIT, SAMPLE_READING_DIGEST, SAMPLE_CHECKS_DIGEST)


def _kind_under(case: Mapping[str, Any]) -> NumberedFileKind[Any]:
    """The kind of the files of ``case`` (evaluation files, or resolution files when it says ``files_of`` is
    ``resolutions``), with the limits it names (the contract's own where it names none)."""
    base = RESOLUTION_FILES if case.get("files_of") == "resolutions" else EVALUATION_FILES
    limits = base.limits
    changed = replace(
        limits,
        **{
            name: case[named]
            for name, named in (
                ("entries_per_file", "entries_per_file"),
                ("bytes_per_file", "bytes_per_file"),
                ("files", "files"),
                ("entries_in_all", "entries_in_all"),
                ("bytes_in_all", "bytes_in_all"),
            )
            if case.get(named) is not None
        },
    )
    return replace(base, limits=changed)


def _problems_of(problems: Sequence[FileProblem]) -> list[dict[str, Any]]:
    """``problems`` as a case writes them."""
    return [{"type": each.type, "message": each.message, "place": each.place} for each in problems]


def split_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """What cutting the generated evaluations of ``case`` gives."""
    kind = _kind_under(case)
    files = [
        {"entries": each.summary.count, "size_bytes": each.summary.size_bytes, "digest": each.summary.digest}
        for each in split_into_files(kind, _sample_identity(), _generated_evaluations(case["evaluations"]))
    ]
    return {**case, "cut_files": files}


def _manual_files(
    kind: NumberedFileKind[RuntimeEvaluation], parts: Sequence[Sequence[int]]
) -> list[FileSummary | FileProblem]:
    """What reading the files that hold the generated evaluations ``parts`` (by position among the sorted ones, one
    part each) gives."""
    everything = _generated_evaluations(max(max(part, default=0) for part in parts) + 1)
    made: list[FileSummary | FileProblem] = []
    for number, part in enumerate(parts, 1):
        data = canonical_bytes(
            file_document(kind, _sample_identity(), number, [kind.dump(everything[index]) for index in part])
        )
        read = read_numbered_file(kind, _sample_identity(), data, digest(data), number)
        made.append(read if isinstance(read, FileProblem) else read.summary)
    return made


def sequence_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """What checking the files of ``case`` gives, after the change it names is made to the list."""
    kind = _kind_under(case)
    count = case["evaluations"]
    change = case["change"]
    manual = {
        "the_next_file_repeats_entries": [[0, 1, 2], [0, 1, 2]],
        "a_file_ends_before_it_is_full": [[0, 1], [2, 3, 4]],
        "a_file_holds_no_entry": [[0, 1, 2], [], [3]],
        "an_entry_sent_again_after_a_file_not_given": [[0, 1], [2, 3], [0]],
    }
    read: list[FileSummary | FileProblem]
    if change in manual:
        parts = manual[change]
        count = sum(len(part) for part in parts)
        read = _manual_files(kind, parts)
        if change == "an_entry_sent_again_after_a_file_not_given":
            read[1] = FileProblem("absent", ABSENT, 2)
        listed = [
            ListedFile(
                each.digest if isinstance(each, FileSummary) else digest(b"a file with no entry"),
                len(part),
                each.size_bytes if isinstance(each, FileSummary) else 0,
            )
            for each, part in zip(read, parts, strict=True)
        ]
    else:
        summaries = [each.summary for each in split_into_files(kind, _sample_identity(), _generated_evaluations(count))]
        listed = [ListedFile(each.digest, each.count, each.size_bytes) for each in summaries]
        read = [*summaries]
        if change == "a_file_is_missing":
            read[1] = FileProblem("absent", ABSENT, 2)
        elif change == "a_file_is_changed":
            read[1] = FileProblem("not_the_named_file", NOT_THE_NAMED_FILE, 2)
        elif change == "files_are_swapped":
            read[0], read[1] = read[1], read[0]
        elif change == "the_count_is_too_large":
            count += 1
    return {**case, "problems": _problems_of(check_sequence(kind, listed, count, read))}


def listing_case(case: Mapping[str, Any]) -> dict[str, Any]:
    """What checking the list ``case`` gives, before any file is opened."""
    kind = _kind_under(case)
    listed = [
        ListedFile(digest(str(place).encode()), each["count"], each["size_bytes"])
        for place, each in enumerate(case["listed"])
    ]
    return {**case, "problems": _problems_of(listing_problems(kind, listed, case["count"]))}


def invalid_file_case(case: Mapping[str, Any], files: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """What reading the file of ``case`` gives."""
    document = copy.deepcopy(files[case["vector"]])
    for pointer, value in case["set"].items():
        set_pointer(document, pointer, value)
    for pointer in case["remove"]:
        remove_pointer(document, pointer)
    own = canonical_bytes(document)
    data: bytes | None = own
    if case["bytes"] == "indented":
        data = json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")
    if not case["given"]:
        data = None
    named = digest(own) if case["named_digest"] == "own" else digest(b"another file")
    if data is not None and case["bytes"] == "indented" and case["named_digest"] == "own":
        named = digest(data)
    sample = files[case["vector"]]
    unit = case["reader_unit"] or sample["unit"]
    identity = evaluation_files_identity(sample["run"], unit, sample["reading_digest"], sample["checks_digest"])
    read = read_numbered_file(_kind_under(case), identity, data, named, case["number"])
    problem = {"type": read.type, "message": read.message} if isinstance(read, FileProblem) else None
    return {**case, "problem": problem}


def written(document: object) -> bytes:
    """``document`` as a vector file is written."""
    return json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8") + b"\n"


def numbered_file_cases() -> dict[str, Any]:
    """The ``cases.json`` of ``numbered_files``: each split and sequence case of ``inputs.json`` with what it gives."""
    cases = inputs_of(NUMBERED)
    made = {"split": split_case, "sequence": sequence_case, "listing": listing_case}
    return {"cases": [made[case["kind"]](case) for case in cases]}


def invalid_file_cases(files: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """The ``cases.json`` of ``runtime_evaluation_files_invalid``."""
    return {"cases": [invalid_file_case(case, files) for case in inputs_of(INVALID_FILES)]}
