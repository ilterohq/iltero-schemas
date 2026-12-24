"""The assertions shipped with the package.

``SHIPPED_DOCUMENTS`` holds the document of each by its id; read one through it, never by its folder. Thirteen of them
are built in, and a runner checks each at every stage of its kind, whatever a project's own
assertions are. At an infrastructure change's pre-deploy stage in a run the
server opened, five read the apply job's details: ``PLAN_AGE_WITHIN_LIMIT``, that
the plan was no older than its plan age limit when the server issued the apply
job's details; ``APPROVED_AFTER_PLAN_CHECK``, that the apply job was
approved after ``plan_stage_record_accepted_at``, and not before, where an
approval of the apply job is required;
``PLAN_FILE_MATCHES``, that the apply job reported
the saved plan file the plan stage checked, by its digest;
``RENDERED_PLAN_MATCHES``, that the plan the apply job reports it
rendered from its saved plan file is the plan the plan stage checked; and
``CHECKED_PLAN_IS_RUN_PLAN``, that the checked plan is the plan Iltero recorded
for the run; and a sixth, ``REPLAN_MATCHES``, reads the re-plan check: that a re-plan the
apply job made acts on the same resources with the same actions as the checked plan.
``APPLIED_PLAN_MATCHES`` is checked at post-deploy, which checks that the plan a
pipeline applied is the plan that was checked; ``NO_DRIFT`` at
post-verify, which checks that no deployed resource drifted after the apply;
``BUILT_FROM_RUN_COMMIT`` at a build's plan stage, which checks that the
commit the build tool's provenance names is the commit the server verified
for the run;
``BUILT_IN_A_TRACKED_RUN`` at an image deploy's pre-deploy stage, which checks that the server
recorded a build of the image for the environment, or ``EXTERNAL_IMAGE_ALLOWED``, which checks that
it allowed an image whose build Iltero did not record, by its repository and digest (one applies in a run the server
opened, the other is not applicable);
``DEPLOYED_IMAGE_MATCHES`` at its post-deploy stage, which checks that the
deployed image is the one the deploy checked; and ``RUNNING_IMAGE_MATCHES`` at
its post-verify stage, which checks that the workload runs that image.
``SIGNED_FOR_RUN_ID`` and ``COMMITS_REVIEWED_ID`` name starters a project
adds, which record rules also name: a build record's, and every record of a run the tool opened.
``ALLOWED_PIPELINE_ID`` names a starter that reads the pipeline definition the server
verified for the job and the definitions the environment allows.
``NOT_DECIDED_BY_SCANNERS`` names the assertions no scanner's result may decide.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from importlib import resources
from importlib.resources.abc import Traversable
from types import MappingProxyType

__all__ = [
    "ACCESS_CHANGE_APPROVED_ID",
    "ALLOWED_PIPELINE_ID",
    "APPLIED_PLAN_MATCHES",
    "APPLIED_PLAN_MATCHES_ID",
    "APPROVED_AFTER_PLAN_CHECK",
    "APPROVED_AFTER_PLAN_CHECK_ID",
    "BOT_COMMITS_REVIEWED_ID",
    "BUILT_FROM_RUN_COMMIT",
    "BUILT_FROM_RUN_COMMIT_ID",
    "BUILT_IN_A_TRACKED_RUN",
    "BUILT_IN_A_TRACKED_RUN_ID",
    "BUILT_IN_DOCUMENTS",
    "BUILT_IN_IDS",
    "CHECKED_PLAN_IS_RUN_PLAN",
    "CHECKED_PLAN_IS_RUN_PLAN_ID",
    "COMMITS_REVIEWED_ID",
    "DEPLOYED_IMAGE_MATCHES",
    "DEPLOYED_IMAGE_MATCHES_ID",
    "EXTERNAL_IMAGE_ALLOWED",
    "EXTERNAL_IMAGE_ALLOWED_ID",
    "NOT_DECIDED_BY_SCANNERS",
    "NO_DRIFT",
    "NO_DRIFT_ID",
    "PLAN_AGE_WITHIN_LIMIT",
    "PLAN_AGE_WITHIN_LIMIT_ID",
    "PLAN_FILE_MATCHES",
    "PLAN_FILE_MATCHES_ID",
    "PRODUCTION_APPROVED_ID",
    "RENDERED_PLAN_MATCHES",
    "RENDERED_PLAN_MATCHES_ID",
    "REPLAN_MATCHES",
    "REPLAN_MATCHES_ID",
    "RUNNING_IMAGE_MATCHES",
    "RUNNING_IMAGE_MATCHES_ID",
    "SHIPPED_DOCUMENTS",
    "SHIPPED_IDS",
    "SIGNED_FOR_RUN_ID",
]


def _documents(folder: Traversable) -> Iterator[Traversable]:
    """Every assertion document in ``folder`` and the folders inside it."""
    for entry in folder.iterdir():
        if entry.is_dir():
            yield from _documents(entry)
        elif entry.name.endswith(".yaml"):
            yield entry


# The document of every assertion this package ships, starters and built-ins alike, by its id, in file name order. Each
# is in the folder its id names: ``iac/resource/aws/s3/`` holds every ``ILT.IAC.RESOURCE.AWS.S3.`` assertion.
SHIPPED_DOCUMENTS: Mapping[str, Traversable] = MappingProxyType(
    {
        path.name.removesuffix(".yaml"): path
        for path in sorted(_documents(resources.files("iltero_schemas.assertions")), key=lambda path: path.name)
    }
)
APPLIED_PLAN_MATCHES_ID = "ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES"
APPLIED_PLAN_MATCHES: Traversable = SHIPPED_DOCUMENTS[APPLIED_PLAN_MATCHES_ID]
NO_DRIFT_ID = "ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT"
NO_DRIFT: Traversable = SHIPPED_DOCUMENTS[NO_DRIFT_ID]
BUILT_FROM_RUN_COMMIT_ID = "ILT.IMAGE.ARTIFACT.SOURCE.BUILT_FROM_RUN_COMMIT"
BUILT_FROM_RUN_COMMIT: Traversable = SHIPPED_DOCUMENTS[BUILT_FROM_RUN_COMMIT_ID]
BUILT_IN_A_TRACKED_RUN_ID = "ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN"
BUILT_IN_A_TRACKED_RUN: Traversable = SHIPPED_DOCUMENTS[BUILT_IN_A_TRACKED_RUN_ID]
EXTERNAL_IMAGE_ALLOWED_ID = "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ALLOWED"
EXTERNAL_IMAGE_ALLOWED: Traversable = SHIPPED_DOCUMENTS[EXTERNAL_IMAGE_ALLOWED_ID]
DEPLOYED_IMAGE_MATCHES_ID = "ILT.IMAGE.DEPLOYMENT.CONTENT.DEPLOYED_IMAGE_MATCHES"
DEPLOYED_IMAGE_MATCHES: Traversable = SHIPPED_DOCUMENTS[DEPLOYED_IMAGE_MATCHES_ID]
RUNNING_IMAGE_MATCHES_ID = "ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES"
RUNNING_IMAGE_MATCHES: Traversable = SHIPPED_DOCUMENTS[RUNNING_IMAGE_MATCHES_ID]
PLAN_AGE_WITHIN_LIMIT_ID = "ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT"
PLAN_AGE_WITHIN_LIMIT: Traversable = SHIPPED_DOCUMENTS[PLAN_AGE_WITHIN_LIMIT_ID]
APPROVED_AFTER_PLAN_CHECK_ID = "ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_CHECK"
APPROVED_AFTER_PLAN_CHECK: Traversable = SHIPPED_DOCUMENTS[APPROVED_AFTER_PLAN_CHECK_ID]
PLAN_FILE_MATCHES_ID = "ILT.IAC.CHANGE.CONTENT.PLAN_FILE_MATCHES"
PLAN_FILE_MATCHES: Traversable = SHIPPED_DOCUMENTS[PLAN_FILE_MATCHES_ID]
RENDERED_PLAN_MATCHES_ID = "ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES"
RENDERED_PLAN_MATCHES: Traversable = SHIPPED_DOCUMENTS[RENDERED_PLAN_MATCHES_ID]
REPLAN_MATCHES_ID = "ILT.IAC.CHANGE.CONTENT.REPLAN_MATCHES"
REPLAN_MATCHES: Traversable = SHIPPED_DOCUMENTS[REPLAN_MATCHES_ID]
CHECKED_PLAN_IS_RUN_PLAN_ID = "ILT.IAC.CHANGE.CONTENT.CHECKED_PLAN_IS_RUN_PLAN"
CHECKED_PLAN_IS_RUN_PLAN: Traversable = SHIPPED_DOCUMENTS[CHECKED_PLAN_IS_RUN_PLAN_ID]
SIGNED_FOR_RUN_ID = "ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_FOR_RUN"
COMMITS_REVIEWED_ID = "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED"
ALLOWED_PIPELINE_ID = "ILT.COMMON.CHANGE.SOURCE.ALLOWED_PIPELINE"
PRODUCTION_APPROVED_ID = "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED"
ACCESS_CHANGE_APPROVED_ID = "ILT.IAC.CHANGE.APPROVAL.ACCESS_CHANGE_APPROVED"
BOT_COMMITS_REVIEWED_ID = "ILT.COMMON.CHANGE.APPROVAL.BOT_COMMITS_REVIEWED"
# Each built-in assertion's document, by its id.
BUILT_IN_DOCUMENTS: Mapping[str, Traversable] = MappingProxyType(
    {
        APPLIED_PLAN_MATCHES_ID: APPLIED_PLAN_MATCHES,
        NO_DRIFT_ID: NO_DRIFT,
        BUILT_FROM_RUN_COMMIT_ID: BUILT_FROM_RUN_COMMIT,
        BUILT_IN_A_TRACKED_RUN_ID: BUILT_IN_A_TRACKED_RUN,
        EXTERNAL_IMAGE_ALLOWED_ID: EXTERNAL_IMAGE_ALLOWED,
        DEPLOYED_IMAGE_MATCHES_ID: DEPLOYED_IMAGE_MATCHES,
        RUNNING_IMAGE_MATCHES_ID: RUNNING_IMAGE_MATCHES,
        PLAN_AGE_WITHIN_LIMIT_ID: PLAN_AGE_WITHIN_LIMIT,
        APPROVED_AFTER_PLAN_CHECK_ID: APPROVED_AFTER_PLAN_CHECK,
        PLAN_FILE_MATCHES_ID: PLAN_FILE_MATCHES,
        RENDERED_PLAN_MATCHES_ID: RENDERED_PLAN_MATCHES,
        REPLAN_MATCHES_ID: REPLAN_MATCHES,
        CHECKED_PLAN_IS_RUN_PLAN_ID: CHECKED_PLAN_IS_RUN_PLAN,
    }
)
# The id of every built-in assertion.
BUILT_IN_IDS = frozenset(BUILT_IN_DOCUMENTS)
# The id of every assertion this package ships, starters and built-ins alike.
SHIPPED_IDS = frozenset(SHIPPED_DOCUMENTS)
# The assertions a scanner's result never decides: the built-ins, which are checked as shipped, and every starter
# that reads a value only the server holds, which no scanner sees.
NOT_DECIDED_BY_SCANNERS = BUILT_IN_IDS | {
    COMMITS_REVIEWED_ID,
    ALLOWED_PIPELINE_ID,
    PRODUCTION_APPROVED_ID,
    ACCESS_CHANGE_APPROVED_ID,
    SIGNED_FOR_RUN_ID,
    BOT_COMMITS_REVIEWED_ID,
}
