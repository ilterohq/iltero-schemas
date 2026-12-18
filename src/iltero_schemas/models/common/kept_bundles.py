"""The served bundle a stage kept, against the trust set, the stage and its events.

A stage of a run the server opened evaluates the assertions of the bundle the server served it, and keeps that bundle's
tarball beside the record as an entry of its evidence register. A reader finds the entry by the tarball digest the stage
names, the stage's own entry first (named ``<stage>/bundle.tar.gz``, ``SERVED_BUNDLE_REF_ID``), so it finds it in a
record package too, which moves every file and keeps each entry's name and digest. The stage's own entry, when the
register holds one, names the stage's tarball. Given the kept tarballs, its trust set and its signature check, it reads
each back with ``bundle.read_back.read_signed_bundle``: the key the stage names is in the trust set, for signing
assertion bundles, the tarball holds its manifest and modules only, the manifest's revision is the digest of its
metadata, and the signed bytes cover exactly its files under that key. The key must not be revoked, the signature must
verify under it, and the content digest and the allowlist digest (``capabilities_digest``) the stage names must be the
ones the signed manifest gives. The signed manifest must list its assertions in a form the contract can read, and
exactly its modules, each by the digest of its module. It then checks that every event that ran over a served bundle
names its stage's, and that each such event's assertion is a module of the tarball whose digest is the event's
``compiled_digest``. Every event at a stage whose bundle was read back, whatever ran it, names an assertion the signed
manifest lists, by version, document digest and source digest, and every assertion the stage excluded is one the signed
manifest lists, by version and document digest. That shows each listed exclusion is an assertion of the signed bundle;
whether the list is complete, and whether the activity evaluates an entry, stays the record's word, and when a run
statement is given the list is compared with the statement's by id. A tarball the bundle reader refuses is a problem,
never an exception.

This package holds no cryptography: the reader passes the function that verifies an ES256 signature
(``trust.SignatureCheck``), and the check calls it for each bundle it read back.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from iltero_schemas.bundle.build import MANIFEST, SIGNATURES, BundleError
from iltero_schemas.bundle.read_back import (
    KEY_NEVER_HELD,
    PINNED_KEY_OF_ANOTHER_PURPOSE,
    REVISION_NOT_ITS_METADATA,
    SIGNATURE_DOES_NOT_COVER,
    ReadBackBundle,
    read_signed_bundle,
)
from iltero_schemas.canonical.common.encoding import digest
from iltero_schemas.models.common.strict_json import strict_json
from iltero_schemas.models.iac.runtime_record_rows import row_events
from iltero_schemas.trust import SignatureCheck, SigningKey
from iltero_schemas.trust.operator import TrustedKey

if TYPE_CHECKING:
    from iltero_schemas.models.common.car import CAR, ExecutionBundle
    from iltero_schemas.models.common.event import AssuranceEvent
    from iltero_schemas.models.common.excluded_from_stage import ExcludedFromStage

__all__ = [
    "ANOTHER_BUNDLE",
    "ANOTHER_CAPABILITIES_DIGEST",
    "ANOTHER_CONTENT_DIGEST",
    "ANOTHER_MANIFEST_ENTRY",
    "ANOTHER_MANIFEST_ENTRY_OF_AN_EXCLUDED_ASSERTION",
    "ANOTHER_MODULE",
    "ANOTHER_TARBALL",
    "ASSERTION_NOT_IN_THE_MANIFEST",
    "BUNDLE_NOT_IN_THE_REGISTER",
    "EXCLUDED_NOT_IN_THE_MANIFEST",
    "KEY_NOT_IN_THE_TRUST_SET",
    "KEY_OF_ANOTHER_PURPOSE",
    "KEY_REVOKED",
    "MANIFEST_ASSERTIONS_NOT_READABLE",
    "MANIFEST_NOT_ITS_MODULES",
    "MODULE_NOT_IN_THE_BUNDLE",
    "ManifestEntry",
    "REVISION_NOT_THE_METADATA",
    "SERVED_BUNDLE_REF_ID",
    "SIGNATURE_NOT_COVERING_THE_FILES",
    "SIGNATURE_NOT_VALID",
    "ServedBundleResults",
    "TARBALL_NOT_GIVEN",
    "TARBALL_NOT_READABLE",
    "key_id_of",
    "served_bundle_problems",
    "served_bundle_results",
    "stages_with_bundles_signed_by_iltero",
]

# The name (``ref_id``) of the register entry a stage keeps the tarball of its served bundle as. Readers find the entry
# by its digest, and take the stage's own entry first when stages share a tarball.
SERVED_BUNDLE_REF_ID = "{stage}/bundle.tar.gz"

ANOTHER_TARBALL = "is the stage's served bundle entry, and its digest is not the tarball digest the stage names"
BUNDLE_NOT_IN_THE_REGISTER = (
    "names a served bundle, and the evidence register holds no entry with the digest of its tarball"
)
TARBALL_NOT_GIVEN = (
    "is the stage's served bundle tarball, and the files given do not hold it with the digest the entry names"
)
KEY_NOT_IN_THE_TRUST_SET = (
    "is the stage's served bundle tarball, and the trust set given holds no key with the id the stage names"
)
REVISION_NOT_THE_METADATA = (
    "is the stage's served bundle tarball, and the revision its manifest names is not the digest of its metadata"
)
KEY_OF_ANOTHER_PURPOSE = (
    "is the stage's served bundle tarball, and the key the stage names is not for signing assertion bundles"
)
KEY_REVOKED = "is the stage's served bundle tarball, and the key the stage names is revoked"
SIGNATURE_NOT_VALID = (
    "is the stage's served bundle tarball, and its signature does not verify under the key the stage names"
)
ANOTHER_CONTENT_DIGEST = (
    "is the stage's served bundle tarball, and the content digest the stage names is not the one its signed manifest "
    "gives"
)
ANOTHER_CAPABILITIES_DIGEST = (
    "is the stage's served bundle tarball, and the allowlist digest the stage names is not the one its signed manifest "
    "gives"
)
SIGNATURE_NOT_COVERING_THE_FILES = (
    "is the stage's served bundle tarball, and the bytes it signed do not cover exactly its files under the key the "
    "stage names"
)
TARBALL_NOT_READABLE = "is the stage's served bundle tarball, and it is not a bundle tarball the contract can read"
ANOTHER_BUNDLE = "is not the served bundle the stage ran over"
MODULE_NOT_IN_THE_BUNDLE = "names an assertion that has no module in the stage's kept bundle"
ANOTHER_MODULE = "is not the digest of the module the stage's kept bundle holds for the event's assertion"
MANIFEST_ASSERTIONS_NOT_READABLE = (
    "is the stage's served bundle tarball, and its signed manifest does not list its assertions in a form the contract "
    "can read"
)
MANIFEST_NOT_ITS_MODULES = (
    "is the stage's served bundle tarball, and its signed manifest does not list exactly its modules, each by the "
    "digest of the module"
)
ASSERTION_NOT_IN_THE_MANIFEST = "names an assertion that the signed manifest of the stage's kept bundle does not list"
ANOTHER_MANIFEST_ENTRY = (
    "is not the value the signed manifest of the stage's kept bundle gives for the event's assertion"
)
EXCLUDED_NOT_IN_THE_MANIFEST = (
    "names an assertion that the stage excluded and that the signed manifest of the stage's kept bundle does not list"
)
ANOTHER_MANIFEST_ENTRY_OF_AN_EXCLUDED_ASSERTION = (
    "is not the value the signed manifest of the stage's kept bundle gives for the assertion the stage excluded"
)
# The fields of a signed manifest's entry for an assertion, each a string.
_ENTRY_FIELDS: Final = ("id", "version", "digest", "source_digest", "compiled_digest")
# The problem each refusal of the bundle reader gives; any other refusal gives ``TARBALL_NOT_READABLE``.
_REFUSALS = {
    KEY_NEVER_HELD: KEY_NOT_IN_THE_TRUST_SET,
    PINNED_KEY_OF_ANOTHER_PURPOSE: KEY_OF_ANOTHER_PURPOSE,
    REVISION_NOT_ITS_METADATA: REVISION_NOT_THE_METADATA,
    SIGNATURE_DOES_NOT_COVER: SIGNATURE_NOT_COVERING_THE_FILES,
}


@dataclass(frozen=True)
class ManifestEntry:
    """What a bundle's signed manifest says of one assertion: its version, its document digest, its source digest and
    the digest of its compiled module."""

    id: str
    version: str
    digest: str
    source_digest: str
    compiled_digest: str


@dataclass(frozen=True)
class _ReadStage:
    """A stage's served bundle read back and verified, with the assertions its signed manifest lists, by id."""

    read: ReadBackBundle
    entries: Mapping[str, ManifestEntry]


@dataclass(frozen=True)
class ServedBundleResults:
    """What ``served_bundle_results`` found: its problems, and the stages whose kept served bundle passed every check:
    read back under a key the trust set holds and has not revoked, its signature verified, its content and allowlist
    digests the stage's, the signed manifest lists exactly its modules, each by its module's digest, every event at
    the stage names an assertion the manifest lists, matching it by version, document digest and source digest, and
    every assertion the stage excluded is one the manifest lists, by version and document digest."""

    problems: list[tuple[str, str]]
    verified_stages: frozenset[str]


def key_id_of(bundle: ExecutionBundle) -> str:
    """The id of the key a served bundle names: the event and stage models require it."""
    return bundle.key_id or ""


def _signed_metadata(read: ReadBackBundle) -> dict[str, object] | None:
    """The signed manifest's ``metadata.iltero``, or None when it holds none that is an object."""
    try:
        metadata = strict_json(read.files[MANIFEST], MANIFEST)["metadata"]["iltero"]
    except (ValueError, KeyError, TypeError):
        return None
    return metadata if isinstance(metadata, dict) else None


def _signed_capabilities_digest(metadata: Mapping[str, object] | None) -> object:
    """The allowlist digest the bundle's signed manifest gives, or None when it gives none."""
    return None if metadata is None else metadata.get("capabilities_digest")


def _signed_assertions(metadata: Mapping[str, object] | None) -> dict[str, ManifestEntry] | None:
    """The assertions the signed manifest lists, by id; None when it lists them as anything but a list of objects that
    each hold the five string fields, or lists an id twice. Only types are checked, so it cannot raise."""
    listed = None if metadata is None else metadata.get("assertions")
    if not isinstance(listed, list):
        return None
    entries: dict[str, ManifestEntry] = {}
    for item in listed:
        if not isinstance(item, dict) or not all(isinstance(item.get(name), str) for name in _ENTRY_FIELDS):
            return None
        entry = ManifestEntry(**{name: item[name] for name in _ENTRY_FIELDS})
        if entry.id in entries:
            return None
        entries[entry.id] = entry
    return entries


def _lists_exactly_its_modules(entries: Mapping[str, ManifestEntry], read: ReadBackBundle) -> bool:
    """Whether ``entries`` are the modules of the tarball, one each, every entry naming its module's digest."""
    modules = {name: data for name, data in read.files.items() if name not in (MANIFEST, SIGNATURES)}
    return {f"{entry.id}.rego" for entry in entries.values()} == set(modules) and all(
        digest(modules[f"{entry.id}.rego"]) == entry.compiled_digest for entry in entries.values()
    )


def _read_back(
    car: CAR,
    stage: str,
    bundle: ExecutionBundle,
    bundles: Mapping[str, bytes],
    keys: Mapping[str, SigningKey],
    verify: SignatureCheck,
) -> tuple[tuple[str, str] | None, _ReadStage | None]:
    """The problem of the tarball the stage kept, or the bundle read back from it, signed and verified, with the
    assertions its signed manifest lists."""
    own = SERVED_BUNDLE_REF_ID.format(stage=stage)
    named = next(((i, r) for i, r in enumerate(car.evidence_refs) if r.ref_id == own), None)
    if named is not None and named[1].digest != bundle.tarball_digest:
        return (f"evidence_refs.{named[0]}", ANOTHER_TARBALL), None
    entries = [(index, ref) for index, ref in enumerate(car.evidence_refs) if ref.digest == bundle.tarball_digest]
    if not entries:
        return (f"stages.{stage}.execution.bundle", BUNDLE_NOT_IN_THE_REGISTER), None
    index, ref = named if named is not None else entries[0]
    where = f"evidence_refs.{index}"
    data = bundles.get(ref.digest)
    if data is None or digest(data) != ref.digest:
        return (where, TARBALL_NOT_GIVEN), None
    try:
        read = read_signed_bundle(data, tarball_digest=bundle.tarball_digest, key_id=key_id_of(bundle), keys=keys)
    except BundleError as error:
        return (where, _REFUSALS.get(str(error), TARBALL_NOT_READABLE)), None
    if not read.key.can_verify:
        return (where, KEY_REVOKED), None
    if not verify(read.key.public_key_der, read.signed, read.signature):
        return (where, SIGNATURE_NOT_VALID), None
    if read.content_digest != bundle.content_digest:
        return (where, ANOTHER_CONTENT_DIGEST), None
    metadata = _signed_metadata(read)
    if _signed_capabilities_digest(metadata) != bundle.capabilities_digest:
        return (where, ANOTHER_CAPABILITIES_DIGEST), None
    listed = _signed_assertions(metadata)
    if listed is None:
        return (where, MANIFEST_ASSERTIONS_NOT_READABLE), None
    if not _lists_exactly_its_modules(listed, read):
        return (where, MANIFEST_NOT_ITS_MODULES), None
    return None, _ReadStage(read, listed)


def _event_problems(where: str, event: AssuranceEvent, stage: _ReadStage) -> list[tuple[str, str]]:
    """The problems of one event at a stage whose bundle was read back: the first of the module its bundle names and the
    assertion the signed manifest lists, or every field of the event that is not the manifest's."""
    provenance = event.provenance
    if provenance.bundle is not None and provenance.bundle.kind == "server":
        module = stage.read.files.get(f"{event.assertion.id}.rego")
        if module is None:
            return [(f"{where}.assertion.id", MODULE_NOT_IN_THE_BUNDLE)]
        if digest(module) != provenance.compiled_digest:
            return [(f"{where}.provenance.compiled_digest", ANOTHER_MODULE)]
    entry = stage.entries.get(event.assertion.id)
    if entry is None:
        return [(f"{where}.assertion.id", ASSERTION_NOT_IN_THE_MANIFEST)]
    return [
        (where, ANOTHER_MANIFEST_ENTRY)
        for where, named, signed in (
            (f"{where}.assertion.version", event.assertion.version, entry.version),
            (f"{where}.assertion.digest", event.assertion.digest, entry.digest),
            (
                f"{where}.provenance.assertion_source_digest",
                provenance.assertion_source_digest,
                entry.source_digest,
            ),
        )
        if named != signed
    ]


def _excluded_problems(stage: str, excluded: list[ExcludedFromStage], read: _ReadStage) -> list[tuple[str, str]]:
    """The problems of the assertions a stage whose bundle was read back excluded: each is one the signed manifest
    lists, by the same version and document digest, since the server's bundle holds every assertion it serves."""
    problems: list[tuple[str, str]] = []
    for index, assertion in enumerate(excluded):
        where = f"stages.{stage}.excluded_assertions.{index}"
        entry = read.entries.get(assertion.id)
        if entry is None:
            problems.append((f"{where}.id", EXCLUDED_NOT_IN_THE_MANIFEST))
            continue
        problems += [
            (f"{where}.{field}", ANOTHER_MANIFEST_ENTRY_OF_AN_EXCLUDED_ASSERTION)
            for field, named, signed in (
                ("version", assertion.version, entry.version),
                ("digest", assertion.digest, entry.digest),
            )
            if named != signed
        ]
    return problems


def served_bundle_results(
    car: CAR, bundles: Mapping[str, bytes], keys: Mapping[str, SigningKey], verify: SignatureCheck
) -> ServedBundleResults:
    """The problems of the served bundles ``car``'s stages kept, as (where, what) pairs, given the kept tarballs
    ``bundles`` by digest, the trust set ``keys`` and the reader's signature check ``verify``, and the stages whose
    bundle passed every check.

    Each stage that ran over the server's bundle keeps its tarball as an entry of the register with the digest it names;
    the bundle reader reads it back under the key the stage names, which is not revoked, whose signature ``verify``
    accepts, and whose signed manifest gives the content and allowlist digests the stage names. Each event that ran
    over a served bundle names its stage's, and its assertion is a module of the tarball whose digest is the event's
    ``compiled_digest``. The signed manifest must list exactly the tarball's modules, each by its module's digest, or
    the bundle is a problem at read-back. Every event at a stage whose bundle read back must name an assertion the
    manifest lists, matching it by version, document digest and source digest, and every assertion the stage excluded
    must be one the manifest lists, matching it by version and document digest.
    """
    problems: list[tuple[str, str]] = []
    read: dict[str, _ReadStage] = {}
    failed: set[str] = set()
    for name, record in car.stages.items():
        bundle = record.execution.bundle
        if bundle is None or bundle.kind != "server":
            continue
        problem, read_back = _read_back(car, name.value, bundle, bundles, keys, verify)
        if problem is not None:
            problems.append(problem)
        if read_back is not None:
            read[name.value] = read_back
    # A runtime check's record lists no event: each check's row stands for its evaluations, which name the same
    # assertion and where it came from.
    listed = [(f"events.{index}", event) for index, event in enumerate(car.events_if_listed)]
    listed += [(f"change.evaluations.checks.{index}", event) for index, event in enumerate(row_events(car))]
    for where, event in listed:
        stage_name = event.evaluation.stage.value
        named = event.provenance.bundle
        if named is not None and named.kind == "server":
            stage = car.stages.get(event.evaluation.stage)
            ran = stage.execution.bundle if stage is not None else None
            if ran is None or (named.kind, named.tarball_digest, named.content_digest, named.key_id) != (
                ran.kind,
                ran.tarball_digest,
                ran.content_digest,
                ran.key_id,
            ):
                problems.append((f"{where}.provenance.bundle", ANOTHER_BUNDLE))
                failed.add(stage_name)
                continue
        read_stage = read.get(stage_name)
        if read_stage is None:
            continue
        found = _event_problems(where, event, read_stage)
        problems += found
        if found:
            failed.add(stage_name)
    for name, record in car.stages.items():
        read_stage = read.get(name.value)
        if read_stage is None:
            continue
        found = _excluded_problems(name.value, record.excluded_assertions, read_stage)
        problems += found
        if found:
            failed.add(name.value)
    return ServedBundleResults(problems=problems, verified_stages=frozenset(set(read) - failed))


def served_bundle_problems(
    car: CAR, bundles: Mapping[str, bytes], keys: Mapping[str, SigningKey], verify: SignatureCheck
) -> list[tuple[str, str]]:
    """The problems ``served_bundle_results`` lists."""
    return served_bundle_results(car, bundles, keys, verify).problems


def stages_with_bundles_signed_by_iltero(
    car: CAR, bundles: Mapping[str, bytes], keys: Mapping[str, TrustedKey], verify: SignatureCheck
) -> frozenset[str]:
    """The stages whose kept served bundle was signed with a key of Iltero's own: each stage that
    ``served_bundle_results`` verifies, with the same ``bundles``, ``keys`` and ``verify``, whose bundle names a key
    that ``keys`` lists in Iltero's trust file (``listed_in == "iltero"``) and that can still verify (it is not
    revoked, by Iltero or by the operator).

    The report's ``bundle_signature`` result names the file that lists each key in words; this function gives the stages
    as data, for ``assertion_origin``. A stage whose tarball was not kept, or did not verify, is
    never in the set. The one trust set ``keys`` reads the bundles and labels their keys, so the two cannot come from
    different sets.
    """
    verified = served_bundle_results(car, bundles, keys, verify).verified_stages
    signed: set[str] = set()
    for stage, record in car.stages.items():
        bundle = record.execution.bundle
        if bundle is None or bundle.kind != "server" or stage.value not in verified:
            continue
        key = keys.get(key_id_of(bundle))
        if key is not None and key.listed_in == "iltero" and key.can_verify:
            signed.add(stage.value)
    return frozenset(signed)
