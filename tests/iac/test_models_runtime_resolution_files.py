"""The numbered files that hold a runtime check's resolved resources: the model of a file, the limits of the files of
a unit and the writer that cuts a list of resolutions into files."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import replace

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.numbered_files import (
    OF_ANOTHER_LIST,
    FileProblem,
    NumberedFileKind,
    NumberedFilesLimitError,
    NumberedFilesWriterFaultError,
    read_numbered_file,
    split_into_files,
)
from iltero_schemas.models.common.sent_documents import within_json_shape
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH
from iltero_schemas.models.iac import runtime_resolution_files as files_module
from iltero_schemas.models.iac.identity_resolution import read_identity_named
from iltero_schemas.models.iac.runtime_evaluation_files import (
    BYTES_PER_FILE,
    EVALUATION_FILE_REF_ID_FOLDER,
    MAX_CITED_FILES_BYTES,
    MAX_EVALUATION_FILES,
    MAX_EVALUATION_FILES_BYTES,
    MAX_FILES_PER_UNIT_AND_STAGE,
    VALUES_PER_FILE,
)
from iltero_schemas.models.iac.runtime_resolution_files import (
    MAX_RESOLUTION_FILES,
    MAX_RESOLUTION_FILES_BYTES,
    MAX_RESOLUTIONS,
    RESOLUTION_FILE_REF_ID_FOLDER,
    RESOLUTION_FILES,
    RESOLUTIONS_PER_FILE,
    RUNTIME_FILE_REF_ID_FOLDERS,
    ListedResolutionFile,
    RuntimeCheckResolutions,
    RuntimeResolutionEntry,
    RuntimeResolutionFile,
    resolution_file_path,
    resolution_file_ref_id,
    resolution_files_identity,
    write_resolutions,
)
from iltero_schemas.models.providers.aws import ARN_MAX_LENGTH
from tests.conftest import ACCOUNT, REGION, arn

UNIT = "app"
IDENTITY = resolution_files_identity("run-1", UNIT, "sha256:" + "a" * 64, "sha256:" + "b" * 64)


def _entry(index: int, address_length: int | None = None) -> RuntimeResolutionEntry:
    address = f"aws_db_instance.r{index:07d}"
    if address_length is not None:
        address = address + "x" * (address_length - len(address))
    return RuntimeResolutionEntry(
        identity=read_identity_named("aws", arn("rds", REGION, ACCOUNT, f"db:r{index:07d}")),
        tool="terraform",
        address=address,
    )


def _entries(count: int) -> list[RuntimeResolutionEntry]:
    return [_entry(index) for index in range(count)]


@pytest.fixture
def lowered(monkeypatch: pytest.MonkeyPatch) -> Callable[..., None]:
    """Lower the limits of the files of resolutions the writer works under."""

    def lower(**limits: int) -> None:
        kind: NumberedFileKind[RuntimeResolutionEntry] = replace(
            RESOLUTION_FILES, limits=replace(RESOLUTION_FILES.limits, **limits)
        )
        monkeypatch.setattr(files_module, "RESOLUTION_FILES", kind)

    return lower


def test_five_thousand_resolutions_fill_one_file_and_one_more_a_second() -> None:
    assert [each.summary.count for each in split_into_files(RESOLUTION_FILES, IDENTITY, _sorted(5_000))] == [5_000]
    cut = [each.summary.count for each in split_into_files(RESOLUTION_FILES, IDENTITY, _sorted(5_001))]
    assert cut == [RESOLUTIONS_PER_FILE, 1]


def _sorted(count: int) -> list[RuntimeResolutionEntry]:
    return sorted(_entries(count), key=RESOLUTION_FILES.order_key)


def test_a_file_of_the_longest_resolutions_is_cut_by_its_bytes_and_is_read_within_every_limit() -> None:
    longest = _entry(0, ADDRESS_MAX_LENGTH).model_copy(
        update={"identity": read_identity_named("aws", arn("s3", "", "", "b" * (ARN_MAX_LENGTH - 13)))}
    )
    one = len(canonical_bytes(RESOLUTION_FILES.dump(longest)))
    fits = BYTES_PER_FILE // (one + 1)
    assert fits < RESOLUTIONS_PER_FILE
    entries = sorted(
        (
            longest.model_copy(
                update={"identity": read_identity_named("aws", arn("s3", "", "", f"{index:05d}" + "b" * 2030))}
            )
            for index in range(fits + 1)
        ),
        key=RESOLUTION_FILES.order_key,
    )
    first = next(split_into_files(RESOLUTION_FILES, IDENTITY, entries))
    assert first.summary.count < len(entries) and first.summary.size_bytes <= BYTES_PER_FILE
    read = read_numbered_file(RESOLUTION_FILES, IDENTITY, first.data, first.summary.digest, 1)
    assert not isinstance(read, FileProblem)
    assert within_json_shape(first.data, VALUES_PER_FILE)


def test_a_file_of_the_most_resolutions_stays_under_the_most_values_a_file_may_hold() -> None:
    written = write_resolutions(_entries(RESOLUTIONS_PER_FILE), IDENTITY)
    assert len(written.files) == 1 and within_json_shape(written.files[0], VALUES_PER_FILE)


def test_the_writer_orders_the_resolutions_by_their_cloud_identity_whatever_order_it_is_given() -> None:
    entries = _entries(4)
    forward = write_resolutions(entries, IDENTITY)
    assert write_resolutions(list(reversed(entries)), IDENTITY) == forward
    document = json.loads(forward.files[0])
    assert [each["identity"]["value"] for each in document["resolutions"]] == sorted(
        each["identity"]["value"] for each in document["resolutions"]
    )
    RuntimeResolutionFile.model_validate(document)


def test_the_writer_refuses_one_cloud_identity_named_twice() -> None:
    with pytest.raises(NumberedFilesWriterFaultError):
        write_resolutions([_entry(1), _entry(1)], IDENTITY)


def test_the_writer_refuses_two_resolutions_of_one_resource_of_the_configuration() -> None:
    other = _entry(2).model_copy(update={"address": _entry(1).address})
    with pytest.raises(NumberedFilesWriterFaultError):
        write_resolutions([_entry(1), other], IDENTITY)


def test_a_file_of_another_unit_reading_or_applied_identities_document_is_of_another_list() -> None:
    written = write_resolutions(_entries(2), IDENTITY)
    data, named = written.files[0], written.body.files[0].digest
    for other in (
        resolution_files_identity("run-1", "another", "sha256:" + "a" * 64, "sha256:" + "b" * 64),
        resolution_files_identity("run-1", UNIT, "sha256:" + "c" * 64, "sha256:" + "b" * 64),
        resolution_files_identity("run-1", UNIT, "sha256:" + "a" * 64, "sha256:" + "c" * 64),
    ):
        read = read_numbered_file(RESOLUTION_FILES, other, data, named, 1)
        assert isinstance(read, FileProblem) and read.message == OF_ANOTHER_LIST


def test_the_writer_refuses_more_resolutions_than_a_unit_may_keep_before_it_gives_anything(
    lowered: Callable[..., None],
) -> None:
    lowered(entries_in_all=3)
    with pytest.raises(NumberedFilesLimitError):
        write_resolutions(_entries(4), IDENTITY)


def test_the_writer_refuses_more_files_than_a_unit_may_keep(lowered: Callable[..., None]) -> None:
    lowered(entries_per_file=1, files=2)
    with pytest.raises(NumberedFilesLimitError):
        write_resolutions(_entries(3), IDENTITY)


def test_the_writer_refuses_more_bytes_than_all_the_files_of_a_unit_may_hold(lowered: Callable[..., None]) -> None:
    lowered(bytes_in_all=1_000)
    with pytest.raises(NumberedFilesLimitError):
        write_resolutions(_entries(50), IDENTITY)


def test_the_writer_refuses_an_entry_larger_than_a_file_may_be(lowered: Callable[..., None]) -> None:
    lowered(bytes_per_file=100)
    with pytest.raises(NumberedFilesLimitError):
        write_resolutions(_entries(1), IDENTITY)


def test_the_limits_of_the_files_of_resolutions_are_those_the_contract_names() -> None:
    limits = RESOLUTION_FILES.limits
    assert (limits.entries_per_file, limits.files, limits.entries_in_all) == (5_000, 120, 100_000)
    assert limits.bytes_in_all == MAX_RESOLUTION_FILES_BYTES == 512 * 1024 * 1024
    assert MAX_RESOLUTIONS == 100_000 and MAX_RESOLUTION_FILES == 120


def test_the_files_of_resolutions_and_of_evaluations_fit_in_the_bytes_a_record_may_cite() -> None:
    assert MAX_EVALUATION_FILES_BYTES + MAX_RESOLUTION_FILES_BYTES == MAX_CITED_FILES_BYTES
    # Files of the largest resolutions, cut by their bytes, fill the bytes a unit may keep before its files run out.
    assert MAX_RESOLUTION_FILES * BYTES_PER_FILE > MAX_RESOLUTION_FILES_BYTES
    assert MAX_RESOLUTION_FILES >= MAX_RESOLUTION_FILES_BYTES // (BYTES_PER_FILE - 20 * 1024)


def test_a_unit_may_send_two_records_of_the_most_files() -> None:
    assert MAX_FILES_PER_UNIT_AND_STAGE == 1_100
    assert 2 * (MAX_EVALUATION_FILES + MAX_RESOLUTION_FILES + 1) <= MAX_FILES_PER_UNIT_AND_STAGE


def test_the_paths_and_names_of_the_resolution_files_sort_in_the_order_of_their_numbers() -> None:
    assert resolution_file_path(UNIT, 7) == "units/app/runtime/resolutions/007.json"
    assert resolution_file_ref_id(7) == "runtime/resolutions/007.json"
    paths = [resolution_file_path(UNIT, number) for number in range(1, MAX_RESOLUTION_FILES + 1)]
    assert paths == sorted(paths)


def test_one_constant_names_the_folders_of_the_names_of_both_numbered_kinds() -> None:
    assert RUNTIME_FILE_REF_ID_FOLDERS == (EVALUATION_FILE_REF_ID_FOLDER, RESOLUTION_FILE_REF_ID_FOLDER)
    assert all(folder.endswith("/") for folder in RUNTIME_FILE_REF_ID_FOLDERS)


def test_a_file_names_no_key_it_does_not_have_and_holds_at_least_one_entry() -> None:
    document = json.loads(write_resolutions(_entries(2), IDENTITY).files[0])
    RuntimeResolutionFile.model_validate(document)
    for changed in ({**document, "spare": 1}, {**document, "resolutions": []}, {**document, "number": 121}):
        with pytest.raises(ValidationError):
            RuntimeResolutionFile.model_validate(changed)


def test_the_resolutions_of_a_file_are_in_strictly_increasing_order_of_their_identities() -> None:
    document = json.loads(write_resolutions(_entries(2), IDENTITY).files[0])
    document["resolutions"].reverse()
    with pytest.raises(ValidationError, match="strictly increasing order"):
        RuntimeResolutionFile.model_validate(document)


def test_the_files_a_record_lists_add_up_to_its_count_and_name_each_file_once() -> None:
    first = ListedResolutionFile(digest="sha256:" + "a" * 64, count=2)
    second = ListedResolutionFile(digest="sha256:" + "b" * 64, count=3)
    assert RuntimeCheckResolutions(count=5, files=[first, second]).count == 5
    with pytest.raises(ValidationError, match="add up to the count"):
        RuntimeCheckResolutions(count=4, files=[first, second])
    with pytest.raises(ValidationError, match="lists each file of resolutions once"):
        RuntimeCheckResolutions(count=4, files=[first, first])
