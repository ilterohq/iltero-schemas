"""What the statements of the sample runs of the conformance vectors say that their records do not date: the runs closed
before every expected stage reported, the CI job each of their stages ran in, when the server opened and ended them, and
the assertions the served bundle requires of each stage a run never reached."""

from __future__ import annotations

import json
from collections.abc import Collection, Mapping
from datetime import timedelta

from iltero_schemas.assertions import SHIPPED_ASSERTIONS
from iltero_schemas.ast import parse_document
from iltero_schemas.ast.document import DocumentError, load_document
from iltero_schemas.ast.nodes import Assertion
from iltero_schemas.bundle.check import read_tarball
from iltero_schemas.canonical.common.assertion_set import required_assertion_digest
from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.change_types.common.applicability import evaluates_assertion_at
from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.fields import parse_timestamp

__all__ = [
    "APPROVED_CI_JOB_ID",
    "CI_JOB_IDS_BY_RUN",
    "CI_JOB_REPOSITORIES",
    "RUNS_CLOSED_BEFORE_EVERY_EXPECTED_STAGE_REPORTED",
    "RUN_ENDED_SECONDS_AFTER_LAST_OBSERVATION",
    "RUN_OPENED_AT",
    "seconds_after",
    "unreached_stage_required_assertions",
]

# The run of a sample whose pipeline plans a change and closes the run without deploying it: its stages after the plan
# never reported, and its statement says the run ended closed and lists each of them as never accepted. Every other run
# is closed exactly when every stage it expects reported.
RUNS_CLOSED_BEFORE_EVERY_EXPECTED_STAGE_REPORTED = frozenset({"7d2a64c1-3b9e-4f58-a1d6-9c0e5b8f2a37"})
# The CI job each stage of a sample run ran in, where a stage ran in another job than the stand-in ``CI_JOB``: the job
# the deployment review approved, for the stages that apply or deploy the change.
APPROVED_CI_JOB_ID = "51234567890"
# The sample repository the stand-in CI job ran in, for each change type: the stand-in's own, never the record's.
CI_JOB_REPOSITORIES: Mapping[str, Mapping[str, str]] = {
    "iac_change": {"repository_id": "7001", "repository": "example/payments"},
    "image_release": {"repository_id": "7003", "repository": "acme/app"},
}
CI_JOB_IDS_BY_RUN: Mapping[str, Mapping[str, str]] = {
    # The sample of a change planned in one job and applied, with its deployment approved, in a later one.
    "a3c8e5d2-1f47-4b09-9e6a-5d2b7c01f48e": {
        "pre_deploy": APPROVED_CI_JOB_ID,
        "post_deploy": APPROVED_CI_JOB_ID,
        "post_verify": APPROVED_CI_JOB_ID,
    },
    # The sample of an image deployed in the job its deployment review approved.
    "e41b7a09-5d3c-4c86-b2f1-8a6d0c93e514": {
        "pre_deploy": APPROVED_CI_JOB_ID,
        "post_deploy": APPROVED_CI_JOB_ID,
        "post_verify": APPROVED_CI_JOB_ID,
    },
}
# When the server opened a sample run, where that is before anything its record dates: the job asked for its run token
# before the deployment was approved and before the server answered the first stage.
RUN_OPENED_AT = {"e41b7a09-5d3c-4c86-b2f1-8a6d0c93e514": "2026-12-08T15:06:30.000Z"}
# The seconds between a sample run's last observation and the server ending it.
RUN_ENDED_SECONDS_AFTER_LAST_OBSERVATION = {
    "a3c8e5d2-1f47-4b09-9e6a-5d2b7c01f48e": 4,
    "7d2a64c1-3b9e-4f58-a1d6-9c0e5b8f2a37": 3,
    "e41b7a09-5d3c-4c86-b2f1-8a6d0c93e514": 5,
}


def _kept_assertion(document_digest: str, kept: Mapping[str, bytes]) -> Assertion:
    """The assertion among the kept files whose document has the digest ``document_digest``."""
    for data in kept.values():
        try:
            document = load_document(data.decode("utf-8"))
        except (UnicodeDecodeError, DocumentError):
            continue
        if digest_of(document) == document_digest:
            return parse_document(document)
    raise KeyError(f"no kept file holds the assertion document {document_digest}")


def unreached_stage_required_assertions(
    car: CAR, stage: str, tarball_digest: str | None, excluded: Collection[str], kept: Mapping[str, bytes]
) -> str | None:
    """The digest of the assertions the served bundle holds that the activity of ``car`` evaluates at ``stage``, a stage
    its record never reached, less the ids in ``excluded``, those its first stage lists; ``None`` where the record names
    no served bundle or its run was opened by the tool, whose bundle is its own and not kept. A server-opened record
    whose named tarball is not among ``kept`` is a ``KeyError``."""
    if tarball_digest is None or car.run.opened_by != "server":
        return None
    if tarball_digest not in kept:
        raise KeyError(f"the record names the served bundle tarball {tarball_digest} but kept no copy of it")
    held = json.loads(read_tarball(kept[tarball_digest])[".manifest"])["metadata"]["iltero"]["assertions"]
    required = []
    for each in held:
        if each["id"] in excluded:
            continue
        shipped = SHIPPED_ASSERTIONS.get(each["id"])
        assertion = (
            shipped.assertion
            if shipped is not None and shipped.digest == each["digest"]
            else _kept_assertion(each["digest"], kept)
        )
        if evaluates_assertion_at(car.change.activity, assertion, Stage(stage)):
            required.append((each["id"], each["version"], each["digest"]))
    return required_assertion_digest(required)


def seconds_after(timestamp: str, seconds: int) -> str:
    """The ``Timestamp`` ``seconds`` whole seconds after ``timestamp``, its fraction of a second kept as written."""
    whole, dot, fraction = timestamp.removesuffix("Z").partition(".")
    later = parse_timestamp(f"{whole}Z")[0] + timedelta(seconds=seconds)
    return f"{later.strftime('%Y-%m-%dT%H:%M:%S')}{dot}{fraction}Z"
