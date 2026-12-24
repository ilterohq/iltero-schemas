"""The record a run statement vector case names, as the case changes it: its document, the files it kept and the files
a reader gives the checks."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from iltero_schemas.canonical.common.encoding import canonical_bytes, digest
from iltero_schemas.change_types.common.pre_deploy_given_parts import (
    pre_deploy_given_parts_digest,
    pre_deploy_given_parts_of,
)
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.events_file import events_file_bytes
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.profiles.stage import pre_deploy_given_parts
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_run_statements import PACKAGED_RECORD, RECORDS

__all__ = ["case_kept_by_digest", "case_kept_files", "case_record"]


def _case_record_and_files(case: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The document of the record ``case["record"]`` names, with each JSON Pointer of ``case["record_set"]`` and, in the
    copy of the exceptions the server served that the record kept, of ``case["served_exceptions_set"]`` (when given)
    set, and the files the changed record kept, by path; and, when ``case["kept_input_set"]`` is given, the evaluation
    inputs of its stage changed (see ``_change_kept_inputs``). Only the first stage that names served exceptions
    changes its copy; ``ValueError`` when no stage names any."""
    document = json.loads((RECORDS / case["record"]).read_bytes())
    for pointer, value in case.get("record_set", {}).items():
        set_pointer(document, pointer, value)
    files = dict(kept_files_of(case["record"]))
    changes = case.get("served_exceptions_set", {})
    if changes:
        used = next(
            (stage["served_exceptions"] for stage in document["stages"].values() if stage.get("served_exceptions")),
            None,
        )
        if used is None:
            raise ValueError(f"{case['record']} names no served exceptions for the case to change")
        copy = json.loads(files[used["copy_path"]])
        for pointer, value in changes.items():
            set_pointer(copy, pointer, value)
        data = canonical_bytes(copy)
        for ref in document["evidence_refs"]:
            if ref["digest"] == used["digest"]:
                ref.update(digest=digest(data), size_bytes=len(data))
        used["digest"] = digest(data)
        files[used["copy_path"]] = data
    if "kept_input_set" in case:
        _change_kept_inputs(document, files, case["kept_input_set"])
    return document, files


def _change_kept_inputs(document: dict[str, Any], files: dict[str, bytes], change: Mapping[str, Any]) -> None:
    """Change the evaluation inputs the record's evaluations of the stage ``change["stage"]`` name, in place. With
    ``set``, each JSON Pointer of it is set in the input, which is kept under its new digest (the register and the
    evaluations name it); with ``unreadable``, the file is replaced by bytes that are not the input, so its digest is
    no longer the one the register names."""
    changed: dict[str, str] = {}
    changed_paths: list[str] = []
    for event in document["events"]:
        named = event["provenance"].get("input_digest")
        if event["evaluation"]["stage"] != change["stage"] or named is None:
            continue
        ref = next(each for each in document["evidence_refs"] if each["digest"] == named)
        if change.get("unreadable"):
            files[ref["path"]] = b"not an evaluation input"
            continue
        if named not in changed:
            context = json.loads(files[ref["path"]])
            for pointer, value in change["set"].items():
                set_pointer(context, pointer, value)
            data = canonical_bytes(context)
            files[ref["path"]] = data
            ref.update(digest=digest(data), size_bytes=len(data))
            changed[named] = ref["digest"]
            changed_paths.append(ref["path"])
        event["provenance"]["input_digest"] = changed[named]
    if changed:
        # Every input of the stage gets the same edits, and a reader refuses a stage whose inputs hold different given
        # parts, so the last input changed stands for all of them.
        _keep_the_stage_consistent(document, files, change["stage"], files[changed_paths[-1]])


def _keep_the_stage_consistent(
    document: dict[str, Any], files: dict[str, bytes], stage: str, changed_input: bytes
) -> None:
    """Name the digests a stage derives from its evaluation inputs: of the given parts the pre-deploy inputs hold, and
    of the stage's events file, which is kept again."""
    record = document["stages"][stage]
    if stage == "pre_deploy":
        parts = pre_deploy_given_parts(document["change"]["activity"])
        given = pre_deploy_given_parts_digest(pre_deploy_given_parts_of(json.loads(changed_input), parts))
        record["redaction"]["input"]["digest"] = given
    car = CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True})
    data = events_file_bytes([event for event in car.listed_events if event.evaluation.stage.value == stage])
    record["events"]["digest"] = digest(data)
    files[record["events"]["path"]] = data
    for each in document["evidence_refs"]:
        if each["path"] == record["events"]["path"]:
            each.update(digest=digest(data), size_bytes=len(data))


def case_record(case: Mapping[str, Any]) -> CAR:
    """The record ``case["record"]`` names, with each JSON Pointer of ``case["record_set"]`` (when given) set first, and
    its served exceptions changed by ``case["served_exceptions_set"]`` (which the record's own checks accept), and the
    evaluation inputs of one stage changed by ``case["kept_input_set"]``; a record changed by ``record_set`` or
    ``kept_input_set`` is read without its integrity checks, which compare values the change does not touch, and so is
    the packaged record, which cites the package's paths."""
    document, _files = _case_record_and_files(case)
    changed = "record_set" in case or "kept_input_set" in case
    return CAR.model_validate(
        document, context={SKIP_INTEGRITY_CHECKS: True} if changed or case["record"] == PACKAGED_RECORD else None
    )


def case_kept_by_digest(case: Mapping[str, Any]) -> dict[str, bytes]:
    """The files the record ``case["record"]`` names kept, as the case changes them, by the digest its register names
    each by: what a statement is made from."""
    document, files = _case_record_and_files(case)
    return {ref["digest"]: files[ref["path"]] for ref in document["evidence_refs"] if ref["path"] in files}


def case_kept_files(case: Mapping[str, Any]) -> KeptFiles:
    """The files a reader gives the checks of the record ``case["record"]`` names, as the case changes them: what
    ``compare_record`` reads the stages' inputs and served exceptions from."""
    document, files = _case_record_and_files(case)
    return reader_kept_files(document, files)
