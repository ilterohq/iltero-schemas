"""The run statements of the conformance vectors: which records they are of and what each states.

``RUN_STATEMENT_KEY_ID`` is the development key that signs them, and ``OPERATOR_RUN_STATEMENT_KEY_ID`` one of the sample
operator's server (``OPERATOR_SERVER``), for the cases of a statement another server signed. Both are listed in a
development trust file of their own, ``signing_keys/run_statements.json`` (``RUN_STATEMENT_KEYS_FILE``), not in
``signing_keys/development.json``: the records name the digest of that file, and the statements name the digests of
the records, so signing the statements again never changes the records. ``run_statement_vector_keys`` reads the
keys of ``signing_keys/development.json`` and of that file, by key id.
``tracked_records`` names every record of a tracked run a statement is made of.
``served_scan_settings`` gives what the server held a record's scanners to, as the record's stages say it.
``vector_run_statement_predicate`` gives the predicate of the statement of a record, as the server that opened its run
would sign it: the CI job the served verified source names and a facts document for each stage served facts
(``served_facts``), with stand-ins for what only that server knows: the rest of its CI job, its environment policy,
the facts it issued, its retention rule, and the records each stage before the record's latest accepted
(``earlier_record_digest``), since the vectors keep only each run's final record. The settings name the required
assertions of each expected stage the record never reached as the empty set
(``NOT_REPORTED_STAGE_REQUIRED_ASSERTIONS``). Each accepted record names the
contract version its stage was compiled with.
The trust sets their cases name are defined in ``run_statements_valid/trust_sets.json``
(``vector_trust_sets.RUN_STATEMENT_TRUST_SETS``).
``case_record`` reads the record a case names, changed by the JSON Pointers of its ``record_set``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from pydantic import ValidationError

from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.facts import ServerFactsUnavailable
from iltero_schemas.models.common.fields import RUN_STAGES, parse_timestamp
from iltero_schemas.profiles.stage import SERVER_FACTS
from iltero_schemas.scanners.image.database_publishers import DATABASE_PUBLISHERS, from_the_publisher
from iltero_schemas.statement.differences import kept_served_parts
from iltero_schemas.trust import SigningKey, parse_signing_keys
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.vector_signing_keys import DEVELOPMENT_SERVER, vector_signing_keys

RUN_STATEMENT_KEY_ID = "dev-run-statements"
# A development key of the run statement purpose that belongs to another server, the sample operator's: a statement it
# signs names that server.
OPERATOR_RUN_STATEMENT_KEY_ID = "dev-operator-run-statements"
OPERATOR_SERVER = "iltero.operator.example"
RUN_STATEMENT_KEYS_FILE = VECTORS / "signing_keys" / "run_statements.json"
RECORDS = VECTORS / "records"
# The packaged record, and the record it was packaged from, whose statement it is read with.
PACKAGED_RECORD = "iac/tracked_run_post_verify_packaged.json"
UNPACKAGED_RECORD = "iac/tracked_run_post_verify.json"
CI_JOB = {
    "ci_provider": "github_actions",
    "ci_instance": "github.com",
    "repository_id": "7001",
    "repository": "example/payments",
    "ci_run_id": "9876543",
    "ci_run_attempt": 1,
    "workflow": ".github/workflows/deploy.yml@refs/heads/main",
    "ci_job_id": "28471930012",
}
# The fields of the CI job a statement names that the verified source of the served facts names too.
VERIFIED_CI_FIELDS = ("ci_provider", "ci_instance", "repository_id", "repository", "ci_run_id", "ci_run_attempt")
RETENTION_DAYS = 365
# The required assertions a statement names for an expected stage its record never reached: the vectors keep no record
# of that stage, and the contract has no rule that gives the assertions an activity requires of it, so they are the
# empty set.
NOT_REPORTED_STAGE_REQUIRED_ASSERTIONS = required_assertion_digest([])
CITATION = "The record retention rule of the organization that owns the conformance vectors' run"


def tracked_records() -> list[str]:
    """Every record of a tracked run, by its path from the records folder, but the packaged one."""
    names = (
        f"{folder.name}/{file.name}"
        for folder in RECORDS.iterdir()
        if folder.is_dir()
        for file in folder.iterdir()
        if file.name.startswith("tracked_run") and file.name.endswith(".json")
    )
    return sorted(name for name in names if name != PACKAGED_RECORD)


def run_statement_vector_keys() -> dict[str, SigningKey]:
    """The development keys of ``signing_keys/development.json`` and ``signing_keys/run_statements.json``, by key
    id."""
    return {
        **vector_signing_keys(),
        **parse_signing_keys(RUN_STATEMENT_KEYS_FILE.read_bytes(), development=True),
    }


def case_record(case: Mapping[str, Any]) -> CAR:
    """The record ``case["record"]`` names, with each JSON Pointer of ``case["record_set"]`` (when given) set first; a
    changed record is read without its integrity checks, which compare values the change does not touch."""
    document = json.loads((RECORDS / case["record"]).read_bytes())
    for pointer, value in case.get("record_set", {}).items():
        set_pointer(document, pointer, value)
    return CAR.model_validate(document, context={SKIP_INTEGRITY_CHECKS: True} if "record_set" in case else None)


def days_after(timestamp: str, days: int) -> str:
    """The ``Timestamp`` ``days`` whole days after ``timestamp``, its fraction of a second kept as written."""
    whole, dot, fraction = timestamp.removesuffix("Z").partition(".")
    later = parse_timestamp(f"{whole}Z")[0] + timedelta(days=days)
    return f"{later.strftime('%Y-%m-%dT%H:%M:%S')}{dot}{fraction}Z"


def earlier_record_digest(car: CAR, stage: str) -> str:
    """The stand-in digest of the record the upload of ``stage`` made, for a stage before the record's latest: the
    vectors keep only the final record of each run."""
    return digest_of({"run": car.run.id, "unit": car.unit, "stage": stage, "record": "uploaded at this stage"})


def _unavailable(value: Any) -> bool:
    """Whether ``value`` is the marker of facts the server could not supply."""
    try:
        ServerFactsUnavailable.model_validate(value)
    except ValidationError:
        return False
    return True


def served_facts(car: CAR, name: str, kept: Mapping[str, bytes]) -> dict[str, Any]:
    """The facts the server served the stage ``name`` of ``car``, as the evaluation inputs it kept carry them, from
    the files ``kept`` (by the digest the register names each by): each part only the server holds
    (``profiles.stage.SERVER_FACTS``) an input carries, other than the marker of facts the server could not supply
    (``ServerFactsUnavailable``). Raises ``ValueError`` when an evaluation names an input
    the files do not hold, or when two inputs of the stage carry different values for one part."""
    found: dict[str, Any] = {}
    for event in car.events:
        named = event.provenance.input_digest
        if event.evaluation.stage.value != name or event.provenance.facts_source != "server" or named is None:
            continue
        if named not in kept:
            raise ValueError(f"the {name} stage names an evaluation input {named} its record did not keep")
        context = json.loads(kept[named])
        for part in sorted(SERVER_FACTS):
            value = context.get(part)
            if value is None or _unavailable(value):
                continue
            if part in found and found[part] != value:
                raise ValueError(f"two evaluation inputs of the {name} stage carry different values for {part}")
            found[part] = value
    return found


def _stage(car: CAR, record_digest: str, name: str, kept: Mapping[str, bytes], *, latest: bool) -> dict[str, Any]:
    """What the server signs of the stage ``name`` of ``car``: the CI job and commit its served verified source names
    (the record's commit where none was served), a facts document when it read the server's time or was served facts
    (``served_facts``), and the record counting at its latest stage, a stand-in earlier record at every other."""
    stage = next(record for key, record in car.stages.items() if key.value == name)
    from_server = stage.reference_time.source == "server"
    issued_at = stage.reference_time.value if from_server else stage.observed_at
    served = served_facts(car, name, kept)
    verified = served.get("verified_source") or {}
    ci_job = {**CI_JOB, **{field: verified[field] for field in VERIFIED_CI_FIELDS if field in verified}}
    return {
        "stage": name,
        "ci_job": {**ci_job, "commit": verified.get("commit", car.subject.source.commit.sha)},
        "facts": {"digest": digest_of({"run": car.run.id, "stage": name}), "issued_at": issued_at}
        if from_server or served
        else None,
        "token_issued_at": issued_at,
        "served_parts": kept_served_parts(stage).model_dump(mode="json"),
        "accepted_records": [
            {
                "digest": record_digest if latest else earlier_record_digest(car, name),
                "counts": True,
                "contract_version": stage.compiler.contract_version,
            }
        ],
        "conflicting_uploads": [],
    }


def served_scan_settings(car: CAR) -> dict[str, Any]:
    """What the server that opened the run of ``car`` held its scanners to, as a run statement's settings name it: what
    the first stage of ``car`` that says what it was held to for its scanners says (``Activity.stated_scan_settings``),
    each database as the server served it, sorted by scanner and role, seen at the first of its publisher's locations
    and declared by Iltero when downloaded from it, by the organization otherwise, and the scanner pin, only for a run
    that downloads its databases, and the age limit as the server's default; no groups and no database for a record none
    of whose stages says it."""
    activity = ACTIVITIES[car.change.activity]
    found = (activity.stated_scan_settings(car, stage) for stage in car.stages)
    stated = next((each for each in found if each is not None), None)
    scans = stated.vulnerability_scans if stated is not None else None
    # A run that downloads no database names none and no scanner pin of its own: an image deploy's are its build's.
    downloads = activity.vulnerability_database_settings == "databases_and_age_limit"
    databases = [
        {
            "tool": each.tool,
            "database": each.database.database,
            "declared_by": "iltero"
            if from_the_publisher(
                DATABASE_PUBLISHERS[each.tool][each.database.database][0], each.database.registry or ""
            )
            else "organization",
            "registry": each.database.registry,
            "published_at": DATABASE_PUBLISHERS[each.tool][each.database.database][0].published_at,
            "digest": each.database.digest,
            "size_bytes": each.database.size_bytes,
            "schema_version": each.database.schema_version,
            "built": each.database.built,
        }
        for each in (scans.databases if scans is not None and downloads else ())
    ]
    return {
        "scanner_requirements": [r.model_dump(mode="json") for r in (stated.scanner_requirements if stated else ())],
        "vulnerability_databases": sorted(databases, key=lambda database: (database["tool"], database["database"])),
        "vulnerability_database_age_limit": {
            "days": scans.vulnerability_database_age_limit_days,
            "source": "server_default",
            "policy_version": None,
        }
        if scans is not None and scans.vulnerability_database_age_limit_days is not None
        else None,
        "scanner_pin_digest": scans.scanner_pin_digest if scans and downloads else None,
    }


def vector_run_statement_predicate(car: CAR, record_digest: str, kept: Mapping[str, bytes]) -> dict[str, Any]:
    """The predicate of the vector statement of ``car``, whose digest is ``record_digest``, with the files it kept,
    ``kept`` by the digest its register names each by: the run holds the one unit of ``car``, each stage the record
    holds accepted a record, ``car`` at the latest; the server is the development server, and the records are kept
    ``RETENTION_DAYS`` days after the run ended, with no extension."""
    names = [name for name in RUN_STAGES if name in {stage.value for stage in car.stages}]
    first = car.stages[next(stage for stage in car.stages if stage.value == names[0])]
    times = [stage.observed_at for stage in car.stages.values()]
    ended_at = max(times, key=parse_timestamp)
    expected = [stage.value for stage in car.expected_stages]
    bundle = first.execution.bundle
    # A record of a run the tool opened names no bundle the server served: its statement names a stand-in.
    content = bundle.content_digest if bundle is not None else None
    tarball = bundle.tarball_digest if bundle is not None else None
    scanners = [stage.scanners for stage in car.stages.values() if stage.scanners is not None]
    descriptors = [used.descriptor_digest for found in scanners for used in found.scanner_check_mappings]
    scan_settings = served_scan_settings(car)
    pin = scan_settings.pop("scanner_pin_digest")
    settings = {
        "bundle_content_digest": content or digest_of("a bundle the server served"),
        "bundle_tarball_digest": tarball or digest_of("its tarball"),
        "scanner_check_mapping_descriptor_digest": next((d for d in descriptors if d is not None), None),
        "scanner_pin_digest": pin
        or (digest_of("the scanner pin of the conformance vectors' run") if scanners else None),
        "required_assertion_digests": {
            stage: next(
                (
                    held.coverage.assertions_required.required_assertion_digest
                    for name, held in car.stages.items()
                    if name.value == stage
                ),
                NOT_REPORTED_STAGE_REQUIRED_ASSERTIONS,
            )
            for stage in expected
        },
        "excluded_assertions": [],
        "expected_stages": expected,
        **scan_settings,
        "enforcement_mode": first.enforcement_mode,
        "policy_digest": digest_of("the environment policy of the conformance vectors' run"),
    }
    ends = days_after(ended_at, RETENTION_DAYS)
    closed = car.all_expected_stages_reported
    opened_at = min([*times, *(stage.reference_time.value for stage in car.stages.values())], key=parse_timestamp)
    return {
        "run": {
            "id": car.run.id,
            "server": DEVELOPMENT_SERVER,
            "activity": car.change.activity,
            "environment": car.subject.environment_name,
            "units": [car.unit],
            "opened_at": opened_at,
            "ended_at": ended_at,
            "ending": "closed" if closed else "abandoned",
            "ending_reason": "closed_by_the_pipeline" if closed else "no_upload_before_the_idle_limit",
        },
        "settings": settings,
        "settings_digest": digest_of(settings),
        "retention": {
            "floor_days": RETENTION_DAYS,
            "citation": CITATION,
            "extension_days": 0,
            "extension_citation": None,
            "ends_at": ends,
        },
        "units": [
            {
                "unit": car.unit,
                "stages": [_stage(car, record_digest, name, kept, latest=name == names[-1]) for name in names],
                "accepted_build": car.change.build.model_dump(mode="json")
                if isinstance(car.change, ImageDeploy) and car.change.build is not None
                else None,
            }
        ],
        "gaps": {
            "unanswered_results": [],
            "stages_never_accepted": [{"unit": car.unit, "stage": name} for name in expected if name not in names],
            "documents_never_accepted": [],
            "refused_records": [],
            "refused_uploads": [],
        },
    }
