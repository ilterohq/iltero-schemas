"""A runtime check's files read in one pass (``models.iac.runtime_file_checks``) and checked one assertion at a time."""

from __future__ import annotations

import gc
import json
import weakref
from collections import Counter
from collections.abc import Iterator, Sequence
from dataclasses import replace

from iltero_schemas.change_types import IacRuntimeCheck
from iltero_schemas.models.common.assertion import ResourceTarget, Stage, ToolSelector
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.numbered_files import ORDER_ACROSS_FILES
from iltero_schemas.models.iac.resolved_resources import ResolvedResources
from iltero_schemas.models.iac.runtime_evaluation_files import EVALUATIONS_PER_FILE
from iltero_schemas.models.iac.runtime_evaluations import AssertionCheck, OneAssertionAtATime, assertion_reference_of
from iltero_schemas.models.iac.runtime_file_checks import runtime_file_problems
from iltero_schemas.models.iac.runtime_resolution_reading import runtime_resolution_problems
from iltero_schemas.models.iac.runtime_resolutions import RuntimeResolution
from iltero_schemas.models.iac.runtime_scanner_problems import (
    _ResourceVerdictsCheck,
    _SharedFacts,
    runtime_scanner_problems,
)
from iltero_schemas.models.iac.scanner_evidence_reading import Problems
from iltero_schemas.models.iac.scanner_reports.prowler import read_prowler
from iltero_schemas.models.iac.scanner_reports.prowler_reading import prowler_reading
from iltero_schemas.scanner_check_mappings.iac.shipped import SHIPPED_MAPPING
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.prowler_report_cases import source_of
from iltero_schemas.vectors.reader_files import reader_kept_files
from tests.conftest import ACCOUNT, REGION, VECTORS, arn
from tests.iac.runtime_records import (
    FilesAskedFor,
    events_of,
    local_record_of_many_evaluations,
    local_record_repeating_an_evaluation_beyond_a_file_not_given,
)

TRACKED = "iac/tracked_run_runtime_check"
LOCAL = "iac/local_run_runtime_check"
WITHOUT_A_SCANNER_CHECK = "iac/tracked_run_runtime_check_assertion_without_a_scanner_check"


def _record(name: str) -> tuple[CAR, IacRuntimeCheck, KeptFiles]:
    document = json.loads((VECTORS / "records" / f"{name}.json").read_text(encoding="utf-8"))
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    assert isinstance(car.change, IacRuntimeCheck)
    return car, car.change, reader_kept_files(document, dict(kept_files_of(name)))


class _Collected:
    def __init__(self) -> None:
        self.seen: list[tuple[int, AssuranceEvent]] = []

    def see(self, index: int, event: AssuranceEvent) -> None:
        self.seen.append((index, event))


def test_each_applied_identities_document_is_read_once_in_a_pass() -> None:
    car, change, files = _record(TRACKED)
    asked = FilesAskedFor(files.identities)
    runtime_file_problems(car, change, replace(files, identities=asked))
    counts = Counter(asked.asked)
    assert change.applied_identities
    assert [counts[each.digest] for each in change.applied_identities] == [1] * len(change.applied_identities)


def test_the_unresolved_resources_document_is_read_once_in_a_pass() -> None:
    car, change, files = _record(TRACKED)
    asked = FilesAskedFor(files.identities)
    runtime_file_problems(car, change, replace(files, identities=asked))
    assert Counter(asked.asked)[change.unresolved_resources_digest] == 1


def test_the_files_are_read_once_to_feed_an_observer_and_give_the_resolutions() -> None:
    car, change, files = _record(TRACKED)
    evaluations = FilesAskedFor(files.evaluation_files)
    resolutions = FilesAskedFor(files.resolution_files)
    observer = _Collected()
    found = runtime_file_problems(
        car, change, replace(files, evaluation_files=evaluations, resolution_files=resolutions), observer
    )
    assert evaluations.asked == [each.digest for each in change.evaluations.files]
    assert resolutions.asked == [each.digest for each in change.resolutions.files]
    assert [index for index, _ in observer.seen] == list(range(len(observer.seen))) != []
    assert found.resolutions_read.files_read == "complete"
    assert found.resolutions_read.resolutions and len(found.resolutions_read.resources) == len(
        found.resolutions_read.resolutions
    )


def test_the_pass_lists_what_the_two_checks_list_apart() -> None:
    for name in (TRACKED, WITHOUT_A_SCANNER_CHECK):
        car, change, files = _record(name)
        found = runtime_file_problems(car, change, files)
        assert found.resolution_problems == runtime_resolution_problems(car, change, files)
        assert found.scanner_problems == runtime_scanner_problems(car, change, files)
    car, change, files = _record(TRACKED)
    without = replace(files, identities={})
    found = runtime_file_problems(car, change, without)
    assert found.resolution_problems
    assert found.resolution_problems == runtime_resolution_problems(car, change, without)
    assert found.scanner_problems == runtime_scanner_problems(car, change, without)


class _Probe:
    """A check of one assertion's evaluations that lists nothing."""

    def see(self, index: int, event: AssuranceEvent) -> bool:
        return True

    def problems(self, *, all_seen: bool) -> Problems:
        return []


def _another_assertion(event: AssuranceEvent) -> AssuranceEvent:
    return event.model_copy(update={"assertion": event.assertion.model_copy(update={"id": "ILT.OTHER.ASSERTION"})})


def test_an_assertions_check_is_let_go_once_its_last_evaluation_is_seen() -> None:
    first = events_of(LOCAL)[0]
    other = _another_assertion(first)
    made: list[weakref.ref[_Probe]] = []

    def checks_of(event: AssuranceEvent) -> list[AssertionCheck]:
        probe = _Probe()
        made.append(weakref.ref(probe))
        return [probe]

    held = OneAssertionAtATime(checks_of)
    held.see(0, first)
    held.see(1, first)
    gc.collect()
    assert len(made) == 1 and made[0]() is not None
    held.see(2, other)
    gc.collect()
    assert len(made) == 2 and made[0]() is None and made[1]() is not None
    assert list(held.finished()) == [assertion_reference_of(first), assertion_reference_of(other)]
    gc.collect()
    assert made[1]() is None


class _Counting(ResolvedResources):
    """Resources that count how many places have been walked."""

    def __init__(self, resolutions: Sequence[RuntimeResolution]) -> None:
        super().__init__(resolutions)
        self.walked = 0

    def in_order(self, groups: Sequence[int]) -> Iterator[int]:
        for place in super().in_order(groups):
            self.walked += 1
            yield place


def _resolution(number: int) -> RuntimeResolution:
    return RuntimeResolution.model_validate(
        {
            "identity": {
                "provider": "aws",
                "scheme": "aws_arn",
                "value": arn("rds", REGION, ACCOUNT, f"db:resource-{number:07d}"),
            },
            "resolution": {
                "outcome": "matched_by_identifier",
                "tool": "terraform",
                "unit": "root",
                "address": f"aws_db_instance.resource_{number}",
                "bound_by_run": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                "bound_at": "2026-11-25T10:00:00.000Z",
            },
        }
    )


def _verdicts_check(resources: ResolvedResources) -> tuple[_ResourceVerdictsCheck, list[int]]:
    car, change, files = _record(TRACKED)
    id_of_assertion = events_of(TRACKED)[0].assertion.id
    entry = next(each for each in SHIPPED_MAPPING.spec.assertion_mappings if each.assertion.id == id_of_assertion)
    checks = next(each for each in entry.scanner_checks if each.tool == "prowler" and each.stage is Stage.RUNTIME)
    report = json.loads((VECTORS / "scanner_reports" / "iac" / "prowler" / "report.json").read_bytes())
    mapped = ["rds_instance_storage_encrypted"]
    reading = prowler_reading(report, mapped)
    observed = read_prowler(report, mapped, source_of(report, mapped))
    shared = _SharedFacts(car, change, reading, files, {}, observed, None, resources)
    selector = ToolSelector(tool="terraform", provider="aws", resource_types=["aws_db_instance"])
    groups = resources.selected_groups(ResourceTarget(kind="resource", resources=[selector]))
    return _ResourceVerdictsCheck(shared, entry, checks, groups), groups


def test_finding_the_first_missing_resource_walks_no_further_than_the_resources_met() -> None:
    resources = _Counting([_resolution(number) for number in range(1000)])
    check, _ = _verdicts_check(resources)
    check._met = {0, 1, 2}
    lacking = ("stages.runtime.scanners", "keeps a prowler report that gives an evaluation the record lacks")
    assert check.problems(all_seen=True) == [lacking]
    assert resources.walked == 4
    # Evaluations not given may be the missing ones, so nothing is listed and nothing is walked.
    assert check.problems(all_seen=False) == []
    assert resources.walked == 4
    check._met = set(range(1000))
    assert check.problems(all_seen=True) == []


def test_an_assertion_seen_again_after_another_leaves_the_files_refused() -> None:
    """The same assertion and subject in two files with a file not given between them: the files are refused, whatever
    the check of one assertion at a time made of it."""
    car, change, files = local_record_repeating_an_evaluation_beyond_a_file_not_given()
    found = runtime_file_problems(car, change, files, _Collected())
    assert found.evaluations_read == "refused"
    assert [where for where, _ in found.scanner_problems] == [
        "change.evaluations.files.1",
        "change.evaluations.files.2",
    ]
    assert found.scanner_problems[1][1] == ORDER_ACROSS_FILES


def test_the_observer_is_given_only_the_files_read_when_a_file_is_not_given() -> None:
    car, change, files = local_record_of_many_evaluations(EVALUATIONS_PER_FILE + 1)
    second = change.evaluations.files[1].digest
    observer = _Collected()
    without = replace(
        files, evaluation_files={key: value for key, value in files.evaluation_files.items() if key != second}
    )
    found = runtime_file_problems(car, change, without, observer)
    assert found.evaluations_read == "some_not_given"
    assert [index for index, _ in observer.seen] == list(range(EVALUATIONS_PER_FILE))


def test_the_observer_is_given_each_evaluation_of_a_record_whose_reading_is_empty() -> None:
    car, change, files = _record("iac/tracked_run_runtime_check_empty_reading")
    observer = _Collected()
    found = runtime_file_problems(car, change, files, observer)
    assert found.evaluations_read == "complete"
    assert found.scanner_problems == []
    assert [index for index, _ in observer.seen] == list(range(change.evaluations.count)) != []


def test_each_problem_of_the_report_that_gives_an_evaluation_the_record_lacks_is_listed_once() -> None:
    resources = _Counting([_resolution(number) for number in range(1000)])
    check, _ = _verdicts_check(resources)
    check._met = {0, 1, 2}
    assert len(check.problems(all_seen=True)) == 1


def test_resource_problems_before_and_after_the_first_missing_resource_keep_their_place_around_its_problem() -> None:
    resources = _Counting([_resolution(number) for number in range(5)])
    check, _ = _verdicts_check(resources)
    check._met = {0, 1, 3}
    check._issues = {3: ("evaluations.3", "after"), 0: ("evaluations.0", "before")}
    lacking = ("stages.runtime.scanners", "keeps a prowler report that gives an evaluation the record lacks")
    assert check.problems(all_seen=True) == [("evaluations.0", "before"), lacking, ("evaluations.3", "after")]
    assert check.problems(all_seen=False) == [("evaluations.0", "before"), ("evaluations.3", "after")]
