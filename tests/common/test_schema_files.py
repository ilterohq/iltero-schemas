"""The shipped JSON Schema files match their models and accept the contract's sample documents."""

from __future__ import annotations

import importlib
import json
import pkgutil
import re
import typing
from functools import cache
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator
from pydantic import BaseModel

import iltero_schemas
from iltero_schemas.display import DISPLAY_WORDS_BYTES
from iltero_schemas.schema_files import JSON_SCHEMA_DIALECT, SCHEMA_FILE_MODELS, SCHEMA_FOLDER, _unwrapped, schema_files
from iltero_schemas.vectors.paths import VECTORS as PACKAGED_VECTORS
from tests.bundles import DESCRIPTOR
from tests.conftest import ARNS
from tests.exceptions import FILE as LOCAL_EXCEPTIONS

VECTORS = Path(str(PACKAGED_VECTORS))
DOCS_TABLE = Path(__file__).parents[2] / "docs" / "02-documents" / "README.md"
# Documents no model reads, and why each has no schema file.
KINDS_WITHOUT_A_SCHEMA_FILE: dict[str, str] = {
    "AssuranceEvents": "A function writes the events file; no model reads it, so there is no schema to generate.",
    "AssertionBundle": "A function reads the bundle's description from its manifest; no model reads it.",
    "SigningKeys": "A function reads the signing keys Iltero publishes; no model reads them.",
    "OperatorSigningKeys": "A function reads the signing keys of a self-hosted server; no model reads them.",
}
# A model with a kind and an apiVersion that is not read as a document of its own, and why it has no schema file.
MODELS_WITHOUT_A_SCHEMA_FILE: dict[type[BaseModel], str] = {}
NOT_A_DOCUMENT = "unexpected_key_for_the_refusal_test"
PORTABLE_ESCAPES = set("dDwWsSbBtnrfv")


def _kind_of(model: type[BaseModel]) -> str:
    return str(typing.get_args(model.model_fields["kind"].annotation)[0])


def _load(name: str) -> dict[str, Any]:
    loaded: dict[str, Any] = json.loads((SCHEMA_FOLDER / f"{name}.schema.json").read_text(encoding="utf-8"))
    return loaded


def _policy_source() -> dict[str, Any]:
    return {
        "apiVersion": "iltero.com/v1",
        "kind": "PolicySource",
        "metadata": {"name": "acme-policies"},
        "spec": {
            "policies": [
                {
                    "title": "A production change happens inside an approved window",
                    "assertion": {"id": "ACME.COMMON.CHANGE.WINDOW.WINDOW_RESPECTED", "version": "1.0.0"},
                    "stage": "pre_deploy",
                    "target": {"kind": "change"},
                    "file": "change_window.rego",
                }
            ]
        },
    }


def _unresolved_resources() -> dict[str, Any]:
    return {
        "apiVersion": "iltero.com/v1",
        "kind": "UnresolvedResources",
        "run": "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "read_at": "2026-11-26T00:30:00.000Z",
        "reading_digest": "sha256:" + "d" * 64,
        "resources": [
            {
                "identity": {"provider": "aws", "scheme": "aws_arn", "value": ARNS["iam_role"]},
                "resolution": {"outcome": "unresolved", "reason": "not_in_any_applied_identities_served"},
            }
        ],
    }


@cache
def _sample_documents() -> dict[str, list[dict[str, Any]]]:
    """Valid documents by file name: vector documents the model accepts, the shipped words and starter assertions, and
    one built by the tests for each kind that has no vector."""
    samples: dict[str, list[dict[str, Any]]] = {name: [] for name in SCHEMA_FILE_MODELS}
    for path in sorted(VECTORS.rglob("*.json")):
        if "invalid" in path.as_posix() or path.name == "digests.json":
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if not isinstance(document, dict):
            continue
        for name, model in SCHEMA_FILE_MODELS.items():
            if document.get("kind") == _kind_of(model):
                try:
                    model.model_validate(document)
                except ValueError:
                    continue
                samples[name].append(document)
    samples["DisplayWords"].append(json.loads(DISPLAY_WORDS_BYTES))
    for path in sorted((VECTORS.parent / "assertions").rglob("*.yaml")):
        samples["TechnicalAssertion"].append(yaml.safe_load(path.read_text(encoding="utf-8")))
    samples["AssertionBundleDescriptor"].append(DESCRIPTOR.model_dump(mode="json", by_alias=True))
    samples["LocalExceptions"].append(LOCAL_EXCEPTIONS)
    samples["PolicySource"].append(_policy_source())
    samples["UnresolvedResources"].append(_unresolved_resources())
    return samples


def test_every_kind_has_a_file() -> None:
    assert sorted(f"{name}.schema.json" for name in SCHEMA_FILE_MODELS) == sorted(
        path.name for path in SCHEMA_FOLDER.iterdir()
    )


def test_files_equal_what_the_models_give() -> None:
    for name, data in schema_files().items():
        assert (SCHEMA_FOLDER / name).read_bytes() == data, f"{name} is out of date: run scripts/refresh_vectors.py"


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_a_file_is_a_valid_schema_in_the_named_dialect(name: str) -> None:
    schema = _load(name)
    assert schema["$schema"] == JSON_SCHEMA_DIALECT
    Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_a_file_says_what_a_schema_cannot_hold(name: str) -> None:
    description = _load(name)["description"]
    assert description.startswith(f"The shape of the {_kind_of(SCHEMA_FILE_MODELS[name])} document.")
    assert "rules a JSON Schema cannot hold" in description


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_kind_property_is_the_kinds_constant(name: str) -> None:
    schema = _load(name)
    assert schema["properties"]["kind"]["const"] == _kind_of(SCHEMA_FILE_MODELS[name])
    assert "kind" in schema["required"]


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_every_kind_has_a_sample_document_and_the_schema_accepts_each(name: str) -> None:
    documents = _sample_documents()[name]
    assert documents, f"no sample document for {name}"
    validator = Draft202012Validator(_load(name))
    for document in documents:
        errors = list(validator.iter_errors(document))
        assert not errors, f"{name} refuses a document its model accepts: {errors[0].message}"


@pytest.mark.parametrize(
    "name", ["AssertionBundleDescriptor", "LocalExceptions", "PolicySource", "UnresolvedResources"]
)
def test_the_samples_built_by_the_tests_are_accepted_by_the_model(name: str) -> None:
    for document in _sample_documents()[name]:
        SCHEMA_FILE_MODELS[name].model_validate(document)


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_the_schema_refuses_a_document_with_a_required_field_missing(name: str) -> None:
    schema = _load(name)
    validator = Draft202012Validator(schema)
    document = _sample_documents()[name][0]
    for field in sorted(set(schema["required"]) & set(document)):
        assert not validator.is_valid({key: value for key, value in document.items() if key != field}), field


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_the_schema_refuses_a_key_it_does_not_define(name: str) -> None:
    document = _sample_documents()[name][0]
    assert not Draft202012Validator(_load(name)).is_valid({**document, NOT_A_DOCUMENT: 1})


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_the_schema_refuses_a_wrong_kind_and_a_wrong_version(name: str) -> None:
    validator = Draft202012Validator(_load(name))
    document = _sample_documents()[name][0]
    assert not validator.is_valid({**document, "kind": "SomethingElse"})
    assert not validator.is_valid({**document, "apiVersion": "iltero.com/v0"})


def test_the_schemas_of_the_two_image_scanner_reports_refuse_each_others_documents() -> None:
    grype, trivy = _sample_documents()["ImageScannerReport.grype"], _sample_documents()["ImageScannerReport.trivy"]
    assert grype
    assert trivy
    assert not Draft202012Validator(_load("ImageScannerReport.trivy")).is_valid(grype[0])
    assert not Draft202012Validator(_load("ImageScannerReport.grype")).is_valid(trivy[0])


def _models_with_a_kind_and_a_version() -> set[type[BaseModel]]:
    for module in pkgutil.walk_packages(iltero_schemas.__path__, "iltero_schemas."):
        importlib.import_module(module.name)
    found: set[type[BaseModel]] = set()
    pending = list(BaseModel.__subclasses__())
    while pending:
        model = pending.pop()
        pending.extend(model.__subclasses__())
        kind = model.model_fields.get("kind")
        has_version = any(
            name == "api_version" or field.alias == "apiVersion" for name, field in model.model_fields.items()
        )
        if kind is not None and typing.get_origin(kind.annotation) is typing.Literal and has_version:
            found.add(model)
    return found


def test_every_model_of_a_document_has_a_schema_file_or_a_reason_it_has_none() -> None:
    models = _models_with_a_kind_and_a_version()
    assert models, "the walk found no model"
    missing = {
        f"{model.__module__}.{model.__qualname__}"
        for model in models - set(SCHEMA_FILE_MODELS.values()) - set(MODELS_WITHOUT_A_SCHEMA_FILE)
    }
    assert not missing, f"add each to SCHEMA_FILE_MODELS or to the exclusions with a reason: {sorted(missing)}"
    assert set(SCHEMA_FILE_MODELS.values()) <= models


def test_every_kind_the_documents_table_names_has_a_schema_file_or_a_reason_it_has_none() -> None:
    named = set(re.findall(r"^\| `([A-Z][A-Za-z]+)` \|", DOCS_TABLE.read_text(encoding="utf-8"), re.MULTILINE))
    assert "AssuranceEvents" in named
    with_a_file = {_kind_of(model) for model in SCHEMA_FILE_MODELS.values()}
    assert named - with_a_file == set(KINDS_WITHOUT_A_SCHEMA_FILE)
    assert with_a_file <= named


def test_every_exclusion_has_a_reason_and_none_has_a_file() -> None:
    reasons = [*KINDS_WITHOUT_A_SCHEMA_FILE.values(), *MODELS_WITHOUT_A_SCHEMA_FILE.values()]
    assert all(len(reason.split()) >= 5 for reason in reasons)
    assert not set(KINDS_WITHOUT_A_SCHEMA_FILE) & {_kind_of(model) for model in SCHEMA_FILE_MODELS.values()}


def _not_portable(pattern: str) -> str | None:
    """Why ``pattern`` is not the regular expression subset JSON Schema (ECMA-262) and Python share, or None."""
    in_class = False
    index = 0
    previous = ""
    while index < len(pattern):
        char = pattern[index]
        if char == "\\":
            escaped = pattern[index + 1] if index + 1 < len(pattern) else ""
            if escaped.isalnum() and escaped not in PORTABLE_ESCAPES:
                return f"the escape \\{escaped}"
            index += 2
            previous = "x"
            continue
        if in_class:
            in_class = char != "]"
        elif char == "[":
            in_class = True
        elif char == "(" and pattern[index + 1 : index + 2] == "?" and pattern[index + 2 : index + 3] != ":":
            return "a group that is not a plain or non-capturing group"
        elif char == "+" and previous in "*+?}":
            return "a possessive quantifier"
        previous = char
        index += 1
    return None


@pytest.mark.parametrize(
    "pattern",
    ["\\Aa", "a\\z", "a\\Z", "(?P<name>a)", "(?i)a", "(?>a)", "(?<=a)b", "a++", "a*+", "\\h"],
)
def test_the_portable_pattern_check_refuses_what_ecma_262_lacks(pattern: str) -> None:
    assert _not_portable(pattern)


@pytest.mark.parametrize("pattern", ["^[A-Za-z0-9_-]+$", "^(?:a|b)+?\\.c{1,2}$", "^\\d+[\\w.]\\$$"])
def test_the_portable_pattern_check_accepts_the_shared_subset(pattern: str) -> None:
    assert _not_portable(pattern) is None


def _patterns(node: Any) -> list[str]:
    if isinstance(node, dict):
        own = [node["pattern"]] if isinstance(node.get("pattern"), str) else []
        return own + [pattern for value in node.values() for pattern in _patterns(value)]
    if isinstance(node, list):
        return [pattern for value in node for pattern in _patterns(value)]
    return []


@pytest.mark.parametrize("name", sorted(SCHEMA_FILE_MODELS))
def test_every_pattern_in_a_file_uses_only_what_python_and_json_schema_share(name: str) -> None:
    patterns = _patterns(_load(name))
    for pattern in patterns:
        assert _not_portable(pattern) is None, f"{name}: {pattern} uses {_not_portable(pattern)}"
        assert pattern.startswith("^")
        assert pattern.endswith("$")


def test_a_definition_is_named_for_what_it_describes_not_for_its_type_arguments() -> None:
    for name in SCHEMA_FILE_MODELS:
        for definition in _load(name).get("$defs", {}):
            assert "Literal" not in definition, f"{name}: {definition}"


def test_a_description_has_markdown_code_marks_and_keeps_its_lists() -> None:
    wrapped = {"description": "Lines of one\nparagraph with ``code``.\n\nA list:\n- first item\n  that wraps\n* second"}
    assert _unwrapped(wrapped)["description"] == (
        "Lines of one paragraph with `code`.\n\nA list:\n- first item that wraps\n* second"
    )
    assert not [
        name
        for name in SCHEMA_FILE_MODELS
        if "``" in (SCHEMA_FOLDER / f"{name}.schema.json").read_text(encoding="utf-8")
    ]
