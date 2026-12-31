"""The closed lists of values that a stored record, event, run statement, verification report, run list, audit package
statement or admission decision carries, collected from the code, and the file that pins what a release shipped.

A value that a release shipped stays readable in every later version, so ``tests/common/shipped_vocabularies.json``
only grows. This module collects the lists six ways:

1. every module-level ``Literal`` whose name contains ``Reason``;
2. every ``Literal`` or enumeration reachable from a field of the stored documents' models, keyed
   ``<module>.<Model>.<field>`` (``ROOTS``), except the fields of ``NOT_PINNED``;
3. the named lists of ``NAMED`` that the code holds as tables of open strings, and every module-level name of the
   modules that hold the codes of a refusal (``CODE_MODULES``);
4. every module-level constant whose name contains ``REASON``;
5. the digest of each table of resource categories a reader accepts: the one the code ships and each earlier one it
   keeps (``CATEGORY_TABLES_KEY``);
6. the words that name a change type in an assertion id, such as ``IAC`` (``CHANGE_TYPE_SEGMENTS_KEY``).

Run ``python -m tests.shipped_vocabularies`` to write the collected lists into the file; it never removes a
pinned value. A renamed value adds the new spelling and keeps the old.
"""

from __future__ import annotations

import ast
import dataclasses
import enum
import importlib
import json
import pkgutil
import types
import typing
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Final, Literal, get_args, get_origin

from pydantic import BaseModel

import iltero_schemas
from iltero_schemas.categories.common.shipped import EARLIER_CATEGORY_TABLES, RESOURCE_CATEGORIES_DIGEST
from iltero_schemas.models.common.change_type import CHANGE_TYPE_SEGMENT, COMMON_SEGMENT

PIN_FILE: Final = Path(__file__).resolve().parent / "common" / "shipped_vocabularies.json"
# The modules whose names are not collected: the sample documents and their builders are not part of a stored document.
SKIPPED_PACKAGES: Final = ("iltero_schemas.vectors",)
# The documents a record, an evaluation's input, a statement, a report, a run list, an audit package or an admission
# decision is read as.
ROOTS: Final = (
    ("iltero_schemas.models.common.car", "CAR"),
    ("iltero_schemas.models.common.event", "AssuranceEvent"),
    ("iltero_schemas.models.common.context", "AssuranceContext"),
    ("iltero_schemas.models.common.served_exceptions", "ServedExceptions"),
    ("iltero_schemas.models.iac.local_exceptions", "LocalExceptions"),
    ("iltero_schemas.models.iac.runtime_resolution_files", "RuntimeResolutionFile"),
    ("iltero_schemas.models.common.run_statement", "RunStatement"),
    ("iltero_schemas.models.common.verification", "VerificationReport"),
    ("iltero_schemas.models.common.run_list", "RunListPredicate"),
    ("iltero_schemas.models.common.audit_package", "AuditPackageStatement"),
    ("iltero_schemas.models.common.audit_package", "UnsignedAuditPackageStatement"),
    ("iltero_schemas.admission.image.decision", "AdmissionDecision"),
)
# Fields reached from ``ROOTS`` that are not pinned on their own, with the reason: a document's own ``api_version`` and
# ``kind`` when each holds one value.
NOT_PINNED: Final[dict[str, str]] = {
    "api_version": "the version of the document itself, one value in each model",
    "kind": "a document's own kind, one value in each model; a field that is a union of models pins its members' kinds",
}
# The lists the code holds as tables of open strings, or a constant a consumer keeps, named by module and name.
# A constant holding a single string is one value of its own list.
NAMED: Final = (
    ("iltero_schemas.models.common.event_reasons", "STATUS_REASONS"),
    ("iltero_schemas.models.common.event_reasons", "EVALUATOR_FAULT_REASONS"),
    ("iltero_schemas.models.common.event_reasons", "NO_EVALUATOR_REASONS"),
    ("iltero_schemas.models.common.report_trust", "NO_STATEMENT_REASONS"),
    ("iltero_schemas.models.common.report_trust", "WITH_A_PROBLEM_REASONS"),
    ("iltero_schemas.models.image.vulnerability_markers", "VULNERABILITY_SCAN_REASONS"),
    ("iltero_schemas.models.common.verdicts", "SCANNER_REQUIREMENT_GAP_REASONS"),
    ("iltero_schemas.models.common.coverage_gaps", "IDENTITY_REASONS"),
    ("iltero_schemas.models.common.provenance", "OPA_ERROR_REASONS"),
    ("iltero_schemas.models.iac.scanner_evaluator", "SCANNER_ONLY_REASONS"),
    ("iltero_schemas.models.common.display_words", "PROCESS_OUTCOME_REASONS"),
    ("iltero_schemas.models.common.verification_results", "PROPERTY_RESULTS"),
    ("iltero_schemas.models.common.report_trust", "TRUST_LEVEL_RESULTS"),
    ("iltero_schemas.models.common.fields", "RUN_STAGES"),
    ("iltero_schemas.models.common.fields", "RunStage"),
    ("iltero_schemas.models.common.fields", "EnforcementMode"),
    ("iltero_schemas.models.common.fields", "Status"),
    ("iltero_schemas.models.common.change_type", "ActivityName"),
    ("iltero_schemas.models.common.change_type", "ChangeTypeName"),
    ("iltero_schemas.models.common.assertion_id", "ASSERTION_AREAS"),
    ("iltero_schemas.assertions.paths", "SHIPPED_IDS"),
    ("iltero_schemas.change_types.common.activity", "RunType"),
    ("iltero_schemas.models.common.assertion", "TargetKind"),
    ("iltero_schemas.models.common.setting_sources", "SettingSource"),
    ("iltero_schemas.models.common.run_settings_values", "ExceptionsApprovedByTheRunStarter"),
    ("iltero_schemas.models.common.commit_review", "CommitReviewOutcome"),
    ("iltero_schemas.models.common.audit_package", "AuditPackageReissueReason"),
    ("iltero_schemas.models.common.car", "OutOfScopeReason"),
    ("iltero_schemas.models.iac.resource_exceptions", "RESOURCES_KIND"),
    ("iltero_schemas.models.image.vulnerability_exceptions", "VULNERABILITY_FINDINGS_KIND"),
    ("iltero_schemas.models.common.git", "GitHost"),
    ("iltero_schemas.categories.common.vocabulary", "RESOURCE_CATEGORIES"),
    ("iltero_schemas.models.iac.tool_names", "IacTool"),
)
# The modules whose every public name is a code of a refusal or of a difference.
CODE_MODULES: Final = (
    "iltero_schemas.run_list.reasons",
    "iltero_schemas.statement.reasons",
    "iltero_schemas.audit_package.reasons",
)
# The names of the audit package's limits are pinned as a list of names: a consumer may keep which limit refused. The
# limits of the unsigned kind are named apart, and are pinned with the others.
CAP_PREFIXES: Final = ("MAX_AUDIT_PACKAGE_", "MAX_UNSIGNED_AUDIT_PACKAGE_")
CAPS_KEY: Final = "iltero_schemas.MAX_AUDIT_PACKAGE_CAPS"
# The key of the reasons that a module-level constant holds one by one.
SINGLE_REASONS_KEY: Final = "iltero_schemas.reason_constants"
# The key of the digests of the tables of resource categories. A release that replaces the table must keep the one it
# replaces in ``EARLIER_CATEGORIES.json``, or a record that names it could no longer be read.
CATEGORY_TABLES_KEY: Final = "iltero_schemas.categories.common.shipped.digests_of_readable_tables"
# The key of the words that name a change type, or every change type, as the second part of an assertion id.
CHANGE_TYPE_SEGMENTS_KEY: Final = "iltero_schemas.models.common.change_type.assertion_id_segments"
# Fields named ``reason`` or ``reasons`` that hold an open string, each with the key of the list its values come from
# (a pinned key, or the start of one), ``FREE_TEXT`` for a sentence a person writes, or ``SERVER_CODE`` for a code the
# server gives, or ``TOOL_VALUE`` for one the infrastructure tool gives, which the contract does not close. A new open
# reason field fails the guard test until it is placed here.
FREE_TEXT: Final = "free text"
SERVER_CODE: Final = "a code the server gives"
TOOL_VALUE: Final = "a value the infrastructure tool gives"
_MODELS: Final = "iltero_schemas.models"
_STATUS_REASONS_KEY: Final = f"{_MODELS}.common.event_reasons.STATUS_REASONS"
OPEN_REASON_FIELDS: Final[dict[str, str]] = {
    f"{_MODELS}.common.car.Execution.reason": f"{_MODELS}.common.event_reasons.NO_EVALUATOR_REASONS",
    f"{_MODELS}.common.commit_review.ReviewStartingPoint.reason": FREE_TEXT,
    f"{_MODELS}.common.coverage_parts.Truncated.reason": SINGLE_REASONS_KEY,
    f"{_MODELS}.common.coverage_gaps.EvaluatorDidNotDecideGap.reason": _STATUS_REASONS_KEY,
    f"{_MODELS}.common.event.Evaluation.policy_reason": FREE_TEXT,
    f"{_MODELS}.common.event.Evaluation.status_reason": _STATUS_REASONS_KEY,
    f"{_MODELS}.common.evidence_status.EvidenceStatus.reasons": f"{_MODELS}.common.evidence_status.GapReasonValue",
    f"{_MODELS}.common.redaction.ExemptPathRule.reason": FREE_TEXT,
    f"{_MODELS}.common.redaction.ExemptedPath.reason": FREE_TEXT,
    f"{_MODELS}.common.report_trust.AssignedTrustLevel.reason": f"{_MODELS}.common.report_trust.TRUST_LEVEL_RESULTS",
    f"{_MODELS}.common.report_trust.StatementFinding.reason": "iltero_schemas.statement.reasons.codes",
    f"{_MODELS}.common.run_statement_gaps.RefusedRecord.reason": SERVER_CODE,
    f"{_MODELS}.common.run_statement_gaps.RefusedUpload.reason": SERVER_CODE,
    f"{_MODELS}.common.verification.PropertyResult.reason": f"{_MODELS}.common.verification_results.PROPERTY_RESULTS",
    f"{_MODELS}.image.external_images.AcceptedExternalImage.reason": FREE_TEXT,
    f"{_MODELS}.common.served_exceptions.ServedException.reason": FREE_TEXT,
    f"{_MODELS}.iac.local_exceptions.LocalException.reason": FREE_TEXT,
    f"{_MODELS}.iac.runtime_check_rows.RuntimeOutcome.status_reason": _STATUS_REASONS_KEY,
    f"{_MODELS}.iac.runtime_evaluation_files.RuntimeEvaluation.status_reason": _STATUS_REASONS_KEY,
    f"{_MODELS}.iac.tools.terraform.TerraformResourceData.action_reason": TOOL_VALUE,
}

Value = str | int | bool | None


def _walk_modules() -> list[types.ModuleType]:
    found = []
    for info in pkgutil.walk_packages(iltero_schemas.__path__, "iltero_schemas."):
        if info.ispkg or info.name.startswith(SKIPPED_PACKAGES):
            continue
        found.append(importlib.import_module(info.name))
    return found


def literal_values(annotation: Any) -> list[Value] | None:
    """The values ``annotation`` allows when it is only literals, enumeration members or a union of them; ``None``
    when it holds anything else, such as an open string."""
    origin = get_origin(annotation)
    if origin is Literal:
        return list(get_args(annotation))
    if origin is typing.Annotated:
        return literal_values(get_args(annotation)[0])
    if origin in (typing.Union, types.UnionType):
        values: list[Value] = []
        for member in get_args(annotation):
            if member is type(None):
                continue
            inner = literal_values(member)
            if inner is None:
                return None
            values += inner
        return values
    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        return [member.value for member in annotation]
    if origin in (list, set, frozenset, tuple) and get_args(annotation):
        return literal_values(get_args(annotation)[0])
    return None


def closed_part(annotation: Any) -> list[Value] | None:
    """The literal values among the members of ``annotation``, skipping the models a union also allows; ``None`` when
    a member is anything else, such as an open string."""
    if isinstance(annotation, type) and (issubclass(annotation, BaseModel) or dataclasses.is_dataclass(annotation)):
        return []
    if get_origin(annotation) in (typing.Union, types.UnionType):
        values: list[Value] = []
        for member in get_args(annotation):
            inner = [] if member is type(None) else closed_part(member)
            if inner is None:
                return None
            values += inner
        return values
    if get_origin(annotation) is typing.Annotated:
        return closed_part(get_args(annotation)[0])
    return literal_values(annotation)


def _sorted(values: Iterable[Value]) -> list[Value]:
    return sorted(set(values), key=lambda value: (type(value).__name__, str(value)))


def _owner(cls: type, name: str) -> type:
    """The class of ``cls``'s ancestry that declares the field ``name``."""
    for base in cls.__mro__:
        if name in getattr(base, "__annotations__", {}):
            return base
    return cls


def _fields(cls: type) -> dict[str, Any]:
    if isinstance(cls, type) and issubclass(cls, BaseModel):
        return {name: info.annotation for name, info in cls.model_fields.items()}
    if dataclasses.is_dataclass(cls):
        hints = typing.get_type_hints(cls)
        return {field.name: hints[field.name] for field in dataclasses.fields(cls)}
    return {}


def _members(annotation: Any) -> list[Any]:
    """The types inside ``annotation``: the arguments of a union, a list, a mapping or an annotated type."""
    origin = get_origin(annotation)
    if origin is Literal:
        return []
    if origin is typing.Annotated:
        return [get_args(annotation)[0]]
    return [argument for argument in get_args(annotation) if argument is not Ellipsis]


def _is_documents_own(cls: type, name: str) -> bool:
    """Whether ``name`` is the ``api_version`` or ``kind`` of a document with an ``api_version``."""
    return name in NOT_PINNED and (name == "api_version" or "api_version" in _fields(cls))


class Walk:
    """Every closed field reachable from a model: ``closed`` by ``<module>.<Model>.<field>`` and ``open_reasons``,
    the fields named like a reason that hold an open string."""

    def __init__(self) -> None:
        self.closed: dict[str, list[Value]] = {}
        self.open_reasons: set[str] = set()
        self._seen: set[type] = set()

    def visit(self, cls: type) -> None:
        if cls in self._seen:
            return
        self._seen.add(cls)
        for name, annotation in _fields(cls).items():
            owner = _owner(cls, name)
            key = f"{owner.__module__}.{owner.__qualname__}.{name}"
            values = closed_part(annotation)
            if values and not (_is_documents_own(cls, name) and len(set(values)) == 1):
                self.closed[key] = _sorted(values)
            elif values is None and (name in ("reason", "reasons") or name.endswith(("_reason", "_reasons"))):
                self.open_reasons.add(key)
            self._pin_union_and_keys(key, annotation)
            self._descend(annotation)

    def _pin_union_and_keys(self, key: str, annotation: Any) -> None:
        """Pin, under ``key``, the one value each member of a union of models holds in a field two members or more close
        (its ``kind``, its ``outcome``), and the values a mapping's keys may take."""
        models = _models_of(annotation)
        if len(models) > 1:
            fixed = [{name: closed_part(a) for name, a in _fields(model).items() if closed_part(a)} for model in models]
            for name in {name for held in fixed for name in held}:
                members = [held for held in fixed if name in held]
                if len(members) < 2:
                    continue
                values = [value for held in members for value in held[name] or []]
                self.closed[f"{key}.{name}"] = _sorted(values)
        for member in _walk_types(annotation):
            if get_origin(member) in (dict, Mapping) and (keys := closed_part(get_args(member)[0])):
                self.closed[f"{key}.keys"] = _sorted(keys)

    def _descend(self, annotation: Any) -> None:
        if isinstance(annotation, type) and (issubclass(annotation, BaseModel) or dataclasses.is_dataclass(annotation)):
            self.visit(annotation)
            return
        for member in _members(annotation):
            self._descend(member)


def _walk_types(annotation: Any) -> list[Any]:
    """``annotation`` and every type inside it."""
    found = [annotation]
    for member in _members(annotation):
        found += _walk_types(member)
    return found


def _models_of(annotation: Any) -> list[type]:
    """The models and dataclasses ``annotation`` names, looking through unions, lists and annotations."""
    return [
        member
        for member in _walk_types(annotation)
        if isinstance(member, type) and (issubclass(member, BaseModel) or dataclasses.is_dataclass(member))
    ]


def _constant_values(value: Any) -> dict[str, list[Value]] | None:
    """The values of a module-level constant, by the part of the name each belongs to ("" for the whole): a string, a
    collection of strings, a table whose keys are the values, or a table of collections of strings by key."""
    if isinstance(value, str):
        return {"": [value]}
    if isinstance(value, Mapping):
        parts: dict[str, list[Value]] = {"": _sorted(str(key) for key in value)}
        for key, inner in value.items():
            if isinstance(inner, (set, frozenset, tuple, list)):
                parts[str(key)] = _sorted(_flat(item) for item in inner)
            elif isinstance(inner, Mapping):
                for inner_key, pairs in inner.items():
                    if isinstance(pairs, Mapping):
                        parts[f"{key}.{inner_key}"] = _sorted(f"{a}:{b}" for a, b in pairs.items())
        return parts
    if isinstance(value, (set, frozenset, tuple, list)):
        return {"": _sorted(_flat(item) for item in value)}
    return None


def _flat(item: Any) -> str:
    """A member of a collection as one string: a pair is written ``first:second``."""
    if isinstance(item, tuple):
        return ":".join("" if part is None else str(part) for part in item)
    return str(item)


def _from_literal(value: Any) -> list[Value] | None:
    values = literal_values(value)
    return None if values is None else _sorted(values)


def _defined_names(module: types.ModuleType) -> list[str]:
    """The names ``module`` assigns at its top level, so a name it only imports is not counted twice."""
    source = Path(str(module.__file__)).read_text(encoding="utf-8")
    names: list[str] = []
    for node in ast.parse(source).body:
        if isinstance(node, ast.Assign):
            names += [target.id for target in node.targets if isinstance(target, ast.Name)]
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            names.append(node.target.id)
    return [name for name in names if not name.startswith("_")]


def collect() -> dict[str, list[Value]]:
    """Every closed list the code holds, by key, with its values sorted."""
    found: dict[str, list[Value]] = {}
    caps: set[str] = set()
    singles: dict[str, set[str]] = {}
    for module in _walk_modules():
        for name in _defined_names(module):
            value = getattr(module, name)
            key = f"{module.__name__}.{name}"
            if name.startswith(CAP_PREFIXES):
                caps.add(name)
            if "Reason" in name and get_origin(value) in (Literal, typing.Union, types.UnionType):
                values = _from_literal(value)
                if values is not None:
                    found[key] = values
            in_codes = module.__name__ in CODE_MODULES and name.isupper()
            if "REASON" in name or in_codes:
                parts = _constant_values(value)
                if parts is None:
                    continue
                if isinstance(value, str):
                    # One code is a value of a list that no name holds, so a renamed constant leaves the list whole.
                    singles.setdefault(module.__name__ if in_codes else SINGLE_REASONS_KEY, set()).add(value)
                    continue
                found.update({f"{key}.{part}" if part else key: v for part, v in parts.items() if v})
                if in_codes:
                    singles.setdefault(module.__name__, set()).update(str(v) for v in parts[""])
    found.update(
        {f"{owner}.codes" if owner in CODE_MODULES else owner: _sorted(list(codes)) for owner, codes in singles.items()}
    )
    found[CAPS_KEY] = _sorted(caps)
    found[CATEGORY_TABLES_KEY] = _sorted([RESOURCE_CATEGORIES_DIGEST, *EARLIER_CATEGORY_TABLES])
    found[CHANGE_TYPE_SEGMENTS_KEY] = _sorted([*CHANGE_TYPE_SEGMENT.values(), COMMON_SEGMENT])
    for module_name, name in NAMED:
        value = getattr(importlib.import_module(module_name), name)
        values = _from_literal(value)
        parts = {"": values} if values is not None else _constant_values(value)
        if parts is None:
            raise TypeError(f"{module_name}.{name} is not a list of values")
        key = f"{module_name}.{name}"
        found.update({f"{key}.{part}" if part else key: v for part, v in parts.items() if v})
    walk = Walk()
    for module_name, name in ROOTS:
        walk.visit(getattr(importlib.import_module(module_name), name))
    found.update(walk.closed)
    return dict(sorted(found.items()))


def open_reason_fields() -> set[str]:
    """The fields named like a reason, reachable from ``ROOTS``, that hold an open string."""
    walk = Walk()
    for module_name, name in ROOTS:
        walk.visit(getattr(importlib.import_module(module_name), name))
    return walk.open_reasons


def pinned() -> dict[str, list[Value]]:
    """The lists the file pins."""
    return dict(json.loads(PIN_FILE.read_text(encoding="utf-8"))["vocabularies"])


def merged(old: Mapping[str, list[Value]], new: Mapping[str, list[Value]]) -> dict[str, list[Value]]:
    """``old`` with every list of ``new`` added: a value that was pinned stays."""
    return {key: _sorted([*old.get(key, []), *new.get(key, [])]) for key in sorted({*old, *new})}


def write() -> None:
    """Write the collected lists into the pin file, keeping every value already pinned."""
    old = pinned() if PIN_FILE.exists() else {}
    lists = merged(old, collect())
    lines = ",\n".join(f" {json.dumps(key)}: {json.dumps(values, ensure_ascii=False)}" for key, values in lists.items())
    PIN_FILE.write_text('{"vocabularies": {\n' + lines + "\n}}\n", encoding="utf-8")


if __name__ == "__main__":
    write()
