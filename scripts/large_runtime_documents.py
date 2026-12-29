"""The documents of a generated runtime check: its checks, the report of the deployed resources, the applied identities
documents and the resolved resources, for ``large_runtime_records.py``.

Everything is worked out from a shape (``Shape``) and the sample records of the conformance vectors, one resource at a
time where it can be, so the same shape always gives the same bytes. Resource ``n`` is ``db-{n:07d}``, padded to the
longest legal identifier when the shape asks for it.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from iltero_schemas.ast import parse_document
from iltero_schemas.ast.document import load_document
from iltero_schemas.ast.nodes import to_json
from iltero_schemas.bundle.build import Member, member
from iltero_schemas.canonical import canonical_bytes
from iltero_schemas.models.common.fields import Identity
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH, MAX_RESOURCES
from iltero_schemas.models.common.subjects import subject_key
from iltero_schemas.models.iac.scanner_reports.prowler import MAX_FINDINGS
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS

TRACKED_SAMPLE = "iac/tracked_run_runtime_check"
LOCAL_SAMPLE = "iac/local_run_runtime_check"
UNIT = "database"
# Cloud identifiers are built from parts, so no tracked line holds one. The account is the one AWS reserves for
# documentation.
ACCOUNT = "1111" + "2222" + "3333"
REGION = "us-east-1"
# Every this many resources one fails its check, so some evaluations are listed as failed.
FAIL_EVERY = 50
# The checks of the sample's own assertion that every generated check is a copy of.
SAMPLE_ASSERTION = "ILT.IAC.RESOURCE.AWS.RDS.DEPLOYED_STORAGE_ENCRYPTED"
SAMPLE_RULE = "rds_instance_storage_encrypted"
USUAL_IDENTITY_LENGTH = "usual"
LONGEST_IDENTITY_LENGTH = "longest"
# What the identifiers of one resource are padded with to be the longest the contract allows.
_PADDING = "x"
# The most characters an RDS instance name has in its ARN.
RDS_NAME_MAX_LENGTH = 63


@dataclass(frozen=True)
class Shape:
    """What a generated runtime check is made of."""

    evaluations: int
    checks: int
    resources: int
    run: str = "tracked"
    identity_length: str = USUAL_IDENTITY_LENGTH
    applied_documents: int = 1
    applied_document_bytes: int = 0
    unresolved: int = 0
    # How many resources each check is evaluated about, the first ones in the order of the files; fewer than the
    # resources only to make a record that lists evaluations it lacks.
    evaluated: int = 0
    # The documents of the units other than the record's own each list ``MAX_RESOURCES`` resources of their own.
    dense_documents: bool = False
    # With ``dense_documents``, how many resources the last of them lists (0: ``MAX_RESOURCES``, as each of the others).
    dense_last_document_resources: int = 0
    # With ``dense_documents``, how many resources each of them lists (0: ``MAX_RESOURCES``), and whether their
    # addresses are the longest the contract allows.
    dense_document_resources: int = 0
    long_addresses: bool = False
    # With ``long_addresses``, how long they are (0: the longest the contract allows).
    long_address_length: int = 0
    # With ``dense_documents``, whether the documents of the other units list unresolved entries only, each of a
    # resource type of its own, as long as the addresses (``long_address_length``) allow.
    distinct_types: bool = False

    def problem(self) -> str | None:
        """Why no record is made of this shape, or None."""
        if self.checks < 1 or self.resources < 1 or self.resources > MAX_FINDINGS:
            return f"a report names from 1 to {MAX_FINDINGS} resources"
        if self.checks * (self.evaluated or self.resources) != self.evaluations:
            return "the evaluations are the checks times the resources each is evaluated about"
        if self.run not in ("tracked", "local"):
            return "a run is tracked or local"
        if self.run == "local" and (self.applied_documents != 1 or self.unresolved):
            return "a local run is served no applied identities document"
        return None


def checks_and_resources(evaluations: int, checks: int | None) -> tuple[int, int]:
    """The number of checks and of resources that give ``evaluations``: the fewest checks that keep the resources
    within what one report may name, unless ``checks`` is given."""
    chosen = checks if checks is not None else -(-evaluations // MAX_FINDINGS)
    if evaluations % chosen:
        raise ValueError(f"{evaluations} evaluations are not a whole number of {chosen} checks of one set of resources")
    return chosen, evaluations // chosen


def _name(number: int, length: str, longest: int) -> str:
    """The name of resource ``number``: its usual one, or padded to the ``longest`` name a place allows."""
    short = f"db-{number:07d}"
    if length == USUAL_IDENTITY_LENGTH:
        return short
    return short + _PADDING * (longest - len(short))


def arn_of(number: int, length: str) -> str:
    """The identifier of resource ``number`` in the cloud."""
    prefix = ":".join(("arn", "aws", "rds", REGION, ACCOUNT, "db")) + ":"
    return prefix + _name(number, length, RDS_NAME_MAX_LENGTH)


def address_of(number: int, length: str) -> str:
    """The address of resource ``number`` in the unit's configuration."""
    prefix = "aws_db_instance."
    return prefix + _name(number, length, RDS_NAME_MAX_LENGTH).replace("-", "_")


def identities_of(number: int, length: str, *, resolved: bool) -> list[Identity]:
    """The identities an evaluation about resource ``number`` names: its address in the unit and its identifier, or the
    identifier alone when no resolution gave it an address."""
    cloud = Identity(scheme="aws_arn", value=arn_of(number, length), scope=None)
    if not resolved:
        return [cloud]
    return [Identity(scheme="terraform_address", value=address_of(number, length), scope={"unit": UNIT}), cloud]


def key_of(number: int, length: str, *, resolved: bool) -> str:
    """The key of the resource an evaluation is about (``models.common.subjects``)."""
    return subject_key("resource", identities_of(number, length, resolved=resolved))


def resources_in_the_order_of_the_files(shape: Shape) -> list[int]:
    """The resource numbers, in the order of their keys: the order the files list one check's evaluations in."""
    resolved = shape.run == "tracked"
    return sorted(range(shape.resources), key=lambda number: key_of(number, shape.identity_length, resolved=resolved))


def check_id(index: int) -> str:
    """The identifier of generated check ``index``."""
    return f"ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED_{index:04d}"


def rule_of(index: int) -> str:
    """The scanner check generated check ``index`` is decided by."""
    return f"{SAMPLE_RULE}_{index:04d}"


def _sample_files(run: str) -> Any:
    return kept_files_of(TRACKED_SAMPLE if run == "tracked" else LOCAL_SAMPLE)


def assertion_members(shape: Shape) -> list[Member]:
    """Every generated check as a compiled assertion, sorted by identifier."""
    source = _sample_files(shape.run)[f"units/{UNIT}/runtime/assertions/{SAMPLE_ASSERTION}@1.0.0.yaml"].decode()
    return [member(source.replace(SAMPLE_ASSERTION, check_id(index))) for index in range(shape.checks)]


def assertion_files(shape: Shape, members: list[Member]) -> dict[str, bytes]:
    """The files of the checks a stage keeps: each one's document, tree and module, and the index that lists them."""
    folder = f"units/{UNIT}/runtime/assertions/"
    files: dict[str, bytes] = {}
    index_entries = []
    for each in members:
        name = f"{each.id}@{each.version}"
        tree = json.dumps(_tree_of(each.source), indent=2, sort_keys=True) + "\n"
        files[f"{folder}{name}.yaml"] = each.source.encode()
        files[f"{folder}{name}.ast.json"] = tree.encode()
        files[f"{folder}{name}.rego"] = each.module
        index_entries.append(
            {
                "assertion_source": "server_bundle" if shape.run == "tracked" else "local",
                "ast_file": f"{name}.ast.json",
                "compiled_digest": each.compiled_digest,
                "document_digest": each.digest,
                "document_file": f"{name}.yaml",
                "entrypoint": f'data.iltero.assertions["{each.id}"].evaluate',
                "id": each.id,
                "module_file": f"{name}.rego",
                "package": f'iltero.assertions["{each.id}"]',
                "source_digest": each.source_digest,
                "source_file": f"{name}.yaml",
                "title": "RDS instance storage encryption is on",
                "version": each.version,
            }
        )
    sample = json.loads(_sample_files(shape.run)[f"{folder}compiled.json"])
    files[f"{folder}compiled.json"] = (
        json.dumps({"assertions": index_entries, "compiler": sample["compiler"]}, indent=2, sort_keys=True) + "\n"
    ).encode()
    return files


def _tree_of(source: str) -> Any:
    return to_json(parse_document(load_document(source)))


def mapping_document(shape: Shape, members: list[Member]) -> dict[str, Any]:
    """The scanner check mapping the checks are decided by: each is mapped to its own scanner check."""
    document: dict[str, Any] = json.loads(_sample_files(shape.run)[f"units/{UNIT}/runtime/scanner-check-mapping.json"])
    if shape.run == "local":
        # The mapping a run the tool opened reads is the one the package ships, whatever the checks.
        return document
    entry = next(each for each in document["spec"]["assertion_mappings"] if each["assertion"]["id"] == SAMPLE_ASSERTION)
    runtime = next(checks for checks in entry["scanner_checks"] if checks["stage"] == "runtime")
    mappings = []
    for index, each in enumerate(members):
        mapped = {**runtime, "rule_ids": [rule_of(index)], "tool_version_constraint": ">=5.53,<5.54"}
        mappings.append(
            {"assertion": {"digest": each.digest, "id": each.id, "version": each.version}, "scanner_checks": [mapped]}
        )
    document["spec"]["assertion_mappings"] = mappings
    return document


def mapped_checks(shape: Shape) -> list[str]:
    """The scanner checks the mapping names."""
    return [rule_of(index) for index in range(shape.checks)] if shape.run == "tracked" else [SAMPLE_RULE]


def report_of(shape: Shape) -> list[dict[str, Any]]:
    """The report of the deployed resources: one finding for each resource, of the check the resource's number gives,
    failed for every ``FAIL_EVERY``-th resource. Resources the reading names beyond the unit's follow."""
    sample = json.loads(_sample_files(shape.run)[f"units/{UNIT}/runtime/sha256-{_sample_report_digest(shape.run)}"])
    template = sample[0]
    findings = []
    for number in range(shape.resources + shape.unresolved):
        finding = copy.deepcopy(template)
        finding["metadata"]["event_code"] = rule_of(number % shape.checks) if shape.run == "tracked" else SAMPLE_RULE
        finding["resources"][0]["uid"] = arn_of(number, shape.identity_length)
        finding["status_code"] = "FAIL" if number % FAIL_EVERY == 0 else "PASS"
        findings.append(finding)
    return findings


def _sample_report_digest(run: str) -> str:
    names = [path for path in _sample_files(run) if path.rsplit("/", 1)[-1].startswith("sha256-")]
    return str(names[0].rsplit("sha256-", 1)[1])


def sample_record(run: str) -> dict[str, Any]:
    """The sample record of the conformance vectors a generated record is made from."""
    name = TRACKED_SAMPLE if run == "tracked" else LOCAL_SAMPLE
    document: dict[str, Any] = json.loads((VECTORS / "records" / f"{name}.json").read_bytes())
    return document


def sample_file(run: str, name: str) -> bytes:
    """A file the sample record kept, by its name inside the unit's runtime folder."""
    return bytes(_sample_files(run)[f"units/{UNIT}/runtime/{name}"])


def applied_document(shape: Shape, resolved_numbers: Iterator[int] | None, unit: str, fill_bytes: int) -> bytes:
    """The canonical bytes of the applied identities document of ``unit``: the resources of ``resolved_numbers`` bound
    to the unit, and, up to ``fill_bytes`` in all, resources of other kinds the resolvers do not read."""
    document: dict[str, Any] = json.loads(sample_file("tracked", "applied-identities-database.json"))
    document["unit"] = unit
    if shape.distinct_types and unit != UNIT:
        document["resolved"] = []
        document["unresolved"] = sorted(
            (
                {"address": _distinct_type_address(shape, number), "reason": "no_resolver"}
                for number in (resolved_numbers or iter(()))
            ),
            key=lambda found: found["address"],
        )
        return canonical_bytes(document)
    bound = [
        {
            "cloud": {
                "identifier": {"scheme": "aws_arn", "value": arn_of(number, shape.identity_length)},
                "provider": "aws",
                "resource_type": "rds_instance",
            },
            "iac": {"address": _address_in(shape, number, unit), "tool": "terraform", "unit": unit},
            "resolution": "resolved",
        }
        for number in (resolved_numbers or iter(()))
    ]
    document["resolved"] = sorted(bound, key=lambda each: each["iac"]["address"])
    document["unresolved"] = []
    data = canonical_bytes(document)
    if len(data) >= fill_bytes:
        return data
    document["unresolved"] = _filler(len(data), fill_bytes)
    return canonical_bytes(document)


def _distinct_type_address(shape: Shape, number: int) -> str:
    """The address of an unresolved entry whose resource type is its own, padded to the length the shape asks for."""
    length = (shape.long_address_length or ADDRESS_MAX_LENGTH) - len(".main")
    return f"aws_{number:07d}".ljust(length, _PADDING) + ".main"


def _address_in(shape: Shape, number: int, unit: str) -> str:
    """The address of resource ``number`` in the document of ``unit``: padded to the longest address the contract allows
    in the documents of other units when the shape asks for it."""
    address = address_of(number, shape.identity_length)
    if shape.long_addresses and unit != UNIT:
        return address + _PADDING * ((shape.long_address_length or ADDRESS_MAX_LENGTH) - len(address))
    return address


def _filler(size: int, wanted: int) -> list[dict[str, str]]:
    """Entries the resolvers do not read, which take the document from ``size`` to about ``wanted`` bytes: short ones,
    and when a document may list no more than ``MAX_RESOURCES`` of them, that many with the addresses made longer."""
    short = {"address": f"aws_subnet.filler_{0:07d}", "reason": "no_resolver"}
    each = len(json.dumps(short, separators=(",", ":"))) + 1
    count = min(MAX_RESOURCES, max(0, (wanted - size) // each))
    if count == 0:
        return []
    padding = min(ADDRESS_MAX_LENGTH - len(short["address"]), max(0, (wanted - size) // count - each))
    return sorted(
        (
            {"address": f"aws_subnet.filler_{number:07d}" + "a" * padding, "reason": "no_resolver"}
            for number in range(count)
        ),
        key=lambda found: found["address"],
    )
