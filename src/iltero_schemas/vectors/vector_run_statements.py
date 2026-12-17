"""The run statements of the conformance vectors: which records they are of and what each states.

``RUN_STATEMENT_KEY_ID`` is the development key that signs them, and ``OPERATOR_RUN_STATEMENT_KEY_ID`` one of the sample
operator's server (``OPERATOR_SERVER``), for the cases of a statement another server signed.
``SUCCESSOR_RUN_STATEMENT_KEY_ID`` and ``SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID`` are later development keys of the
development server, whose status began after the vectors' runs ended, for the cases of re-issued statements.
``AUDIT_PACKAGE_KEY_ID`` is a development key of the audit package purpose, which signs the audit package vectors and
the cases of a document signed with a key of that purpose that every other checker refuses, and
``SUCCESSOR_AUDIT_PACKAGE_KEY_ID`` a later one that re-issues them. All six are listed in a development trust
file of their own, ``signing_keys/run_statements.json`` (``RUN_STATEMENT_KEYS_FILE``), not in
``signing_keys/development.json``: the records name the digest of that file, and the statements name the digests of
the records, so signing the statements again never changes the records. ``run_statement_vector_keys`` reads the
keys of ``signing_keys/development.json`` and of that file, by key id.
``tracked_records`` names every record of a tracked run a statement is made of.
``vector_scan_settings.served_scan_settings`` gives what the server held a record's scanners to, as its stages say
it.
``vector_run_statement_predicate`` gives the predicate of the statement of a record, as the server that opened its run
would sign it: the CI job the served verified source names and a server reply for each stage served reply
(``server_reply``), with stand-ins for what only that server knows: the rest of its CI job, its environment policy, the
reply it issued, its retention rule, and the records each stage before the record's latest accepted
(``earlier_record_digest``), since the vectors keep only each run's final record. The settings name the required
assertions of each expected stage the record never reached as those its served bundle holds that the run's activity
evaluates at that stage, less the ones its first stage excludes, or the empty set
(``NOT_REPORTED_STAGE_REQUIRED_ASSERTIONS``) where the record names no served bundle or its run was opened by the tool;
a sample run may also sign other CI jobs for its stages, an earlier opening and a later ending than its record dates
(see ``vector_sample_runs``). The settings name the pipeline definitions the record's environment allows, none when it
holds the unknown marker, and that the server records an exception approved by the run's starter (none for a run whose
activity applies no served exception), the assertions its record's first stage lists as outside the activity as excluded
for that reason, and the image a scan of an external image was opened for, the record's; for a runtime check, the cloud
accounts its record's reading covered as the accounts expected and the applied identities documents and the unresolved
resources document the record names. Each accepted record names the contract version its stage was compiled with.
The trust sets their cases name are defined in ``run_statements_valid/trust_sets.json``
(``vector_trust_sets.RUN_STATEMENT_TRUST_SETS``).
``case_record`` reads the record a case names, changed by the JSON Pointers of its ``record_set``; a case may also
change the copy of the exceptions the server served that the record kept, by the JSON Pointers of its
``served_exceptions_set`` (the record then names the changed copy's digest). ``case_inputs`` gives the files the changed
record kept by digest, and ``case_kept_files`` the files a reader gives the checks of it.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

from pydantic import ValidationError

from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.canonical.common.encoding import canonical_bytes, digest, digest_of
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.change_types.image.deploy import ImageDeploy
from iltero_schemas.change_types.image.scan import ExternalImageScan
from iltero_schemas.models.common.car import CAR, SKIP_INTEGRITY_CHECKS
from iltero_schemas.models.common.change_type import CHANGE_TYPE_OF
from iltero_schemas.models.common.evaluation_batches import is_decided_again, policy_results_when_decided_again
from iltero_schemas.models.common.fields import RUN_STAGES, parse_timestamp
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.unknown_markers import NotSuppliedByTheServer
from iltero_schemas.profiles.stage import SERVER_HELD_PARTS
from iltero_schemas.scanners.common.pin_digest import SCANNER_PIN_DIGEST
from iltero_schemas.statement.differences import kept_served_parts
from iltero_schemas.trust import SigningKey, parse_signing_keys
from iltero_schemas.vectors.kept_files import kept_files_of
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import set_pointer
from iltero_schemas.vectors.reader_files import reader_kept_files
from iltero_schemas.vectors.vector_sample_runs import (
    CI_JOB_IDS_BY_RUN,
    CI_JOB_REPOSITORIES,
    RUN_ENDED_SECONDS_AFTER_LAST_OBSERVATION,
    RUN_OPENED_AT,
    RUNS_CLOSED_BEFORE_EVERY_EXPECTED_STAGE_REPORTED,
    seconds_after,
    unreached_stage_required_assertions,
)
from iltero_schemas.vectors.vector_scan_settings import served_scan_settings
from iltero_schemas.vectors.vector_signing_keys import DEVELOPMENT_SERVER, vector_signing_keys

# The organization every vector run belongs to, and another one, for the cases of a run or a package of another
# organization.
VECTOR_ORGANIZATION_ID = "c4b2a9e1-3f58-4d6a-b7c0-1e8d5a2f9c46"
ANOTHER_ORGANIZATION_ID = "d5c3b0f2-4a69-4e7b-8c11-2f9e6b3a0d57"
RUN_STATEMENT_KEY_ID = "dev-run-statements"
# A development key of the run statement purpose that belongs to another server, the sample operator's: a statement it
# signs names that server.
OPERATOR_RUN_STATEMENT_KEY_ID = "dev-operator-run-statements"
OPERATOR_SERVER = "iltero.operator.example"
# Development keys of the run statement purpose and the development server that followed ``RUN_STATEMENT_KEY_ID``, one
# after the other, and re-issue its statements once it, and then the first of them, is revoked.
SUCCESSOR_RUN_STATEMENT_KEY_ID = "dev-run-statements-successor"
SECOND_SUCCESSOR_RUN_STATEMENT_KEY_ID = "dev-run-statements-second-successor"
# A development key of the audit package purpose, of the development server, and a later one that re-issues what the
# first signed once it is revoked.
AUDIT_PACKAGE_KEY_ID = "dev-audit-packages"
SUCCESSOR_AUDIT_PACKAGE_KEY_ID = "dev-audit-packages-successor"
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
    "ci_job_id": "28471930012",
}
# Who started the CI run's attempt, as every stand-in CI job names it: a person none of the vectors' approvers is.
ATTEMPT_STARTER = {
    "outcome": "named",
    "account": {"provider": "github", "id": "4410001", "account_kind": "user"},
}
# Who started the CI run, as the identity token the server read names it: the account that started its first attempt.
RUN_STARTER = ATTEMPT_STARTER
# The organization's list of machine users when the vectors' runs opened; a statement signs only its digest.
MACHINE_USERS = [{"provider": "github", "id": "5500001"}]
# The pipeline definition the stand-in CI job ran from, read at its Git reference; its commit is the job's.
CI_JOB_DEFINITION = {"path": ".github/workflows/deploy.yml", "ref": "refs/heads/main"}
# The fields of the CI job a statement names that the verified source of the served reply names too.
VERIFIED_CI_FIELDS = (
    "ci_provider",
    "ci_instance",
    "repository_id",
    "repository",
    "ci_run_id",
    "ci_run_attempt",
    "pipeline_definition",
    "job_definition",
    "job_definition_admitted_by_protected_tag",
)
RETENTION_DAYS = 365
# The required assertions a statement names for an expected stage its record never reached, when the record names no
# served bundle or its run was opened by the tool (its bundle is its own, not kept), so its assertions cannot be
# listed: the empty set. Any other run names those the bundle requires (``unreached_stage_required_assertions``).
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


def _case_record_and_files(case: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, bytes]]:
    """The document of the record ``case["record"]`` names, with each JSON Pointer of ``case["record_set"]`` and, in the
    copy of the exceptions the server served that the record kept, of ``case["served_exceptions_set"]`` (when given)
    set, and the files the changed record kept, by path. Only the first stage that names served exceptions changes its
    copy; ``ValueError`` when no stage names any."""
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
    return document, files


def case_record(case: Mapping[str, Any]) -> CAR:
    """The record ``case["record"]`` names, with each JSON Pointer of ``case["record_set"]`` (when given) set first, and
    its served exceptions changed by ``case["served_exceptions_set"]`` (which the record's own checks accept); a record
    changed by ``record_set`` is read without its integrity checks, which compare values the change does not touch, and
    so is the packaged record, which cites the package's
    paths."""
    document, _files = _case_record_and_files(case)
    changed = "record_set" in case
    return CAR.model_validate(
        document, context={SKIP_INTEGRITY_CHECKS: True} if changed or case["record"] == PACKAGED_RECORD else None
    )


def case_inputs(case: Mapping[str, Any]) -> dict[str, bytes]:
    """The files the record ``case["record"]`` names kept, as the case changes them, by the digest its register names
    each by: what a statement is made from."""
    document, files = _case_record_and_files(case)
    return {ref["digest"]: files[ref["path"]] for ref in document["evidence_refs"] if ref["path"] in files}


def case_kept_files(case: Mapping[str, Any]) -> KeptFiles:
    """The files a reader gives the checks of the record ``case["record"]`` names, as the case changes them: what
    ``compare_record`` reads the stages' inputs and served exceptions from."""
    document, files = _case_record_and_files(case)
    return reader_kept_files(document, files)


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
    """Whether ``value`` is the marker for a reply the server could not supply."""
    try:
        NotSuppliedByTheServer.model_validate(value)
    except ValidationError:
        return False
    return True


def server_reply(car: CAR, name: str, kept: Mapping[str, bytes]) -> dict[str, Any]:
    """The reply the server served the stage ``name`` of ``car``, as the evaluation inputs it kept carry them, from
    the files ``kept`` (by the digest the register names each by): each part only the server holds
    (``profiles.stage.SERVER_HELD_PARTS``) an input carries, other than the marker for a reply the server could not
    supply (``NotSuppliedByTheServer``). Raises ``ValueError`` when an evaluation names an input
    the files do not hold, or when two inputs of the stage carry different values for one part."""
    found: dict[str, Any] = {}
    for event in car.events_if_listed:
        named = event.provenance.input_digest
        if event.evaluation.stage.value != name or event.provenance.served_by != "server" or named is None:
            continue
        if named not in kept:
            raise ValueError(f"the {name} stage names an evaluation input {named} its record did not keep")
        context = json.loads(kept[named])
        for part in sorted(SERVER_HELD_PARTS):
            value = context.get(part)
            if value is None or _unavailable(value):
                continue
            if part in found and found[part] != value:
                raise ValueError(f"two evaluation inputs of the {name} stage carry different values for {part}")
            found[part] = value
    return found


def _decided_again(car: CAR, name: str, *, latest: bool) -> str:
    """What the server states of the policy results of the record it accepted at ``name`` (``car`` at its latest stage;
    at an earlier one, a stand-in that holds the evaluations of the stages up to it), when it decided again every
    evaluation it selects and got the same results."""
    if latest:
        return policy_results_when_decided_again(car)
    held = RUN_STAGES[: RUN_STAGES.index(name) + 1]
    again = any(is_decided_again(event) and event.evaluation.stage in held for event in car.events_if_listed)
    return "same_results" if again else "no_result_to_decide_again"


def _stage(car: CAR, record_digest: str, name: str, kept: Mapping[str, bytes], *, latest: bool) -> dict[str, Any]:
    """What the server signs of the stage ``name`` of ``car``: the CI job and commit its served verified source names
    (the record's commit where none was served, and a sample repository of the record's change type, never the
    record's own), a server reply when it read the server's time or was served reply (``server_reply``), and the record
    counting at its latest stage, a stand-in earlier record at every other."""
    stage = next(record for key, record in car.stages.items() if key.value == name)
    from_server = stage.reference_time.source == "server"
    issued_at = stage.reference_time.value if from_server else stage.observed_at
    served = server_reply(car, name, kept)
    verified = served.get("verified_source") or {}
    commit = verified.get("commit", car.subject.source.commit.sha)
    # A sample repository of the record's change type, unless a served verified source names the job's own.
    sample = CI_JOB_REPOSITORIES[CHANGE_TYPE_OF[car.change.activity]]
    definition = {"repository": sample["repository"], **CI_JOB_DEFINITION, "commit": commit}
    ci_job = {
        **CI_JOB,
        **sample,
        **({"ci_job_id": job_id} if (job_id := CI_JOB_IDS_BY_RUN.get(car.run.id, {}).get(name)) else {}),
        "attempt_started_by": ATTEMPT_STARTER,
        "pipeline_definition": definition,
        "job_definition": definition,
        "job_definition_admitted_by_protected_tag": None,
        **{field: verified[field] for field in VERIFIED_CI_FIELDS if field in verified},
    }
    return {
        "stage": name,
        "ci_job": {**ci_job, "commit": commit},
        "reply": {"digest": digest_of({"run": car.run.id, "stage": name}), "issued_at": issued_at}
        if from_server or served
        else None,
        "token_issued_at": issued_at,
        "served_parts": kept_served_parts(stage).model_dump(mode="json"),
        "accepted_records": [
            {
                "digest": record_digest if latest else earlier_record_digest(car, name),
                "counts": True,
                "contract_version": stage.compiler.contract_version,
                "policy_results_decided_again": _decided_again(car, name, latest=latest),
            }
        ],
        "conflicting_uploads": [],
    }


def _production(car: CAR) -> bool | None:
    """Whether the record's environment is production, as the server served it; None for a record of no environment. A
    record of a run the tool opened holds the unknown marker: the statement made of it, a stand-in, says production
    exactly when the environment is called ``production``, a value no check reads."""
    environment = car.subject.environment
    if environment is None:
        return None
    return environment.production if isinstance(environment.production, bool) else environment.name == "production"


def _allowed_pipeline_definitions(car: CAR) -> list[dict[str, Any]]:
    """The pipeline definitions the run's environment allows, as the record's environment names them: none for a
    record of no environment, or whose environment holds the unknown marker."""
    environment = car.subject.environment
    if environment is None or isinstance(environment.allowed_pipeline_definitions, NotSuppliedByTheServer):
        return []
    return [allowed.model_dump(mode="json") for allowed in environment.allowed_pipeline_definitions]


def _run_units(car: CAR) -> list[str]:
    """The units of the vector statement's run: the record's unit and, for a runtime check, every unit the server
    served an applied identities document, sorted."""
    served = [entry.unit for entry in car.change.applied_identities] if isinstance(car.change, IacRuntimeCheck) else []
    return sorted({car.unit, *served})


def _unit_statement(car: CAR, unit: str, stages: list[dict[str, Any]]) -> dict[str, Any]:
    """The unit ``unit`` of the vector statement: ``stages`` and the accepted images for the record's unit, and no
    stage for a unit that only has an applied identities document."""
    own = unit == car.unit
    return {
        "unit": unit,
        "stages": stages if own else [],
        "accepted_build": car.change.build.model_dump(mode="json")
        if own and isinstance(car.change, ImageDeploy) and car.change.build is not None
        else None,
        "accepted_external_image": car.change.accepted_external_image.model_dump(mode="json")
        if own and isinstance(car.change, ImageDeploy) and car.change.accepted_external_image is not None
        else None,
    }


def vector_run_statement_predicate(car: CAR, record_digest: str, kept: Mapping[str, bytes]) -> dict[str, Any]:
    """The predicate of the vector statement of ``car``, whose digest is ``record_digest``, with the files it kept,
    ``kept`` by the digest its register names each by: the run holds the unit of ``car`` (a runtime run holds every unit
    served a document), each stage the record holds accepted a record, ``car`` at the latest; the server is the
    development server, and the records are kept ``RETENTION_DAYS`` days after the run ended, with no extension."""
    names = [name for name in RUN_STAGES if name in {stage.value for stage in car.stages}]
    first = car.stages[next(stage for stage in car.stages if stage.value == names[0])]
    times = [stage.observed_at for stage in car.stages.values()]
    ended_at = max(times, key=parse_timestamp)
    if car.run.id in RUN_ENDED_SECONDS_AFTER_LAST_OBSERVATION:
        ended_at = seconds_after(ended_at, RUN_ENDED_SECONDS_AFTER_LAST_OBSERVATION[car.run.id])
    expected = [stage.value for stage in car.expected_stages]
    bundle = first.execution.bundle
    # A record of a run the tool opened names no bundle the server served: its statement names a stand-in.
    content = bundle.content_digest if bundle is not None else None
    tarball = bundle.tarball_digest if bundle is not None else None
    scanners = [stage.scanners for stage in car.stages.values() if stage.scanners is not None]
    descriptors = [used.descriptor_digest for found in scanners for used in found.scanner_check_mappings]
    excluded_ids = {each.id for each in first.excluded_assertions}
    scan_settings = served_scan_settings(car)
    pin = scan_settings.pop("scanner_pin_digest")
    settings = {
        "bundle_content_digest": content or digest_of("a bundle the server served"),
        "bundle_tarball_digest": tarball or digest_of("its tarball"),
        "scanner_check_mapping_descriptor_digest": next((d for d in descriptors if d is not None), None),
        "scanner_pin_digest": pin or (SCANNER_PIN_DIGEST if scanners else None),
        "required_assertion_digests": {
            stage: next(
                (
                    held.coverage.assertions_required.required_assertion_digest
                    for name, held in car.stages.items()
                    if name.value == stage
                ),
                unreached_stage_required_assertions(car, stage, tarball, excluded_ids, kept)
                or NOT_REPORTED_STAGE_REQUIRED_ASSERTIONS,
            )
            for stage in expected
        },
        # The assertions of the served bundle the run's activity does not evaluate, which its first stage lists.
        "excluded_assertions": [
            {"id": each.id, "reason": each.reason, "reason_text_digest": None, "ends_at": None}
            for each in first.excluded_assertions
        ],
        "expected_stages": expected,
        **scan_settings,
        "enforcement_mode": first.enforcement_mode,
        "checks_enforced_in_advisory_mode": sorted(ACTIVITIES[car.change.activity].enforced_in_advisory_mode),
        "allowed_pipeline_definitions": _allowed_pipeline_definitions(car),
        "exceptions_approved_by_the_run_starter": None
        if ACTIVITIES[car.change.activity].stage_that_applies_served_exceptions is None
        else "recorded",
        "scanned_image": car.change.image.model_dump(mode="json")
        if isinstance(car.change, ExternalImageScan)
        else None,
        # The environment of a runtime check expects the accounts its record's reading covered.
        "expected_cloud_accounts": [
            {"provider": covered.provider, "accounts": covered.accounts} for covered in car.change.reading_covers
        ]
        if isinstance(car.change, IacRuntimeCheck)
        else [],
        "applied_identities": [entry.model_dump(mode="json") for entry in car.change.applied_identities]
        if isinstance(car.change, IacRuntimeCheck)
        else [],
        # No units file decided the units current when the run opened, so only the units it served a document are known.
        "current_units_record_digest": None,
        "units_no_longer_current": [],
        "policy_digest": digest_of("the environment policy of the conformance vectors' run"),
        "machine_users_digest": digest_of(MACHINE_USERS),
    }
    ends = days_after(ended_at, RETENTION_DAYS)
    closed = car.all_expected_stages_reported or car.run.id in RUNS_CLOSED_BEFORE_EVERY_EXPECTED_STAGE_REPORTED
    stages = [_stage(car, record_digest, name, kept, latest=name == names[-1]) for name in names]
    # The server read the abandoned run's CI run as it ended the run, and found its latest attempt failed.
    reading = (
        None
        if closed
        else {
            "state": "failed",
            "not_read_because": None,
            "attempt": max(stage["ci_job"]["ci_run_attempt"] for stage in stages),
            "read_at": ended_at,
        }
    )
    units = _run_units(car)
    opened_at = RUN_OPENED_AT.get(car.run.id) or min(
        [*times, *(stage.reference_time.value for stage in car.stages.values())], key=parse_timestamp
    )
    return {
        "run": {
            "id": car.run.id,
            "server": DEVELOPMENT_SERVER,
            "organization_id": VECTOR_ORGANIZATION_ID,
            "activity": car.change.activity,
            "environment": car.subject.environment_name,
            "production": _production(car),
            "units": units,
            "opened_at": opened_at,
            "ended_at": ended_at,
            "ending": "closed" if closed else "abandoned",
            "ending_reason": "completed" if closed else "idle",
            "run_started_by": RUN_STARTER if stages else None,
            "latest_attempt_as_read": reading,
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
        "units": [_unit_statement(car, unit, stages) for unit in units],
        "unresolved_resources_digest": car.change.unresolved_resources_digest
        if isinstance(car.change, IacRuntimeCheck)
        else None,
        "gaps": {
            "unanswered_results": [],
            "stages_never_accepted": [
                {"unit": unit, "stage": name}
                for unit in units
                for name in expected
                if unit != car.unit or name not in names
            ],
            "documents_never_accepted": [],
            "refused_records": [],
            "refused_uploads": [],
            "records_not_checked": [],
            "upload_budget_exceeded": None,
        },
        "latest_run_list": None,
        "replaces": None,
        "reissued_at": None,
    }
