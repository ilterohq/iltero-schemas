"""Which parts an evaluation input carries, per activity, stage and target.

An evaluation input is a projection, not an accumulation: it carries only
the parts the stage can know. A profile names the parts that must be
present (``required``), the parts that may be (``optional``) and the parts an
assertion may name without the input ever carrying them (``never_carried``); a
part outside the profile is never present. Each activity has a profile for every
stage and target its change type's assertions may declare, and ``resource``
is added for a resource target. The path roots the parser accepts for an
assertion are its profile's parts, or for an assertion about any change, the
parts every activity's profile there shares; an activity evaluates the assertion
only when its input carries every root the assertion reads
(``change_types.common.applicability``).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

from iltero_schemas.models.common.assertion import COMBINATIONS, Stage, TargetKind
from iltero_schemas.models.common.change_type import (
    CHANGE_TYPE_OF,
    CHECKED_CONTENT_KIND_OF,
    EXTERNAL_IMAGE_SCAN_ACTIVITY,
    IAC_CHANGE_ACTIVITY,
    IAC_CHANGE_TYPE,
    IAC_RUNTIME_CHECK_ACTIVITY,
    IMAGE_BUILD_ACTIVITY,
    IMAGE_DEPLOY_ACTIVITY,
    ActivityName,
    ChangeTypeName,
)

__all__ = [
    "ALWAYS_REQUIRED_PARTS",
    "CHECKED_CONTENT_PARTS",
    "IMAGE_POST_DEPLOY",
    "IMAGE_POST_VERIFY",
    "IMAGE_PRE_DEPLOY",
    "NO_PARTS",
    "PARTS_A_STAGE_IS_GIVEN",
    "PLAN_ARTIFACT",
    "PLAN_RESOURCE",
    "PLAN_SCANNED_IMAGE",
    "POST_DEPLOY",
    "POST_VERIFY",
    "POST_VERIFY_RESOURCE",
    "PRE_DEPLOY_CHANGE",
    "PROFILES",
    "Profile",
    "RUNTIME",
    "SERVER_HELD_PARTS",
    "evaluated_profile",
    "pre_deploy_given_parts",
    "profile_for",
    "reads_checked_content",
    "reads_part",
    "reads_server_held_parts",
    "roots_for",
]

# Present at every stage: what is being evaluated, for which organization,
# workspace and environment, and the trusted time.
ALWAYS_REQUIRED_PARTS = frozenset({"evaluation", "organization_scope", "reference_time"})
_SOURCE = frozenset({"source"})
_CHANGE = frozenset({"change", "plan", "subject"})
# The parts only the server holds about a change before it is deployed: earlier evaluations, approvals and whether its
# commits were reviewed. Exceptions are never part of an input: no assertion reads one.
_SERVER_HELD_CHANGE_PARTS = frozenset({"evaluations", "approvals", "commit_review"})
# The parts only the server holds. An input that may carry one reads server-held parts. A value the server supplies
# inside another part (the environment's production flag, an image deploy's accepted build) is not one: it holds the
# unknown marker in a run the tool opened, and follows who opened the run.
SERVER_HELD_PARTS = _SERVER_HELD_CHANGE_PARTS | {"verified_source", "attestation_outcome", "apply_job_details"}
# The parts that name the content the change checked: the plan, the built image, or the deployed image's change.
CHECKED_CONTENT_PARTS = frozenset({"plan", "artifact", "change"})


# No part: the value of ``never_carried`` for a profile whose input may carry every part an assertion may name.
NO_PARTS: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Profile:
    """The parts an input carries: ``required`` are always there, ``optional`` may be, and ``never_carried`` never are:
    they are in ``roots`` so that an assertion about a change type reads the same names for each of its activities."""

    name: str
    required: frozenset[str]
    optional: frozenset[str]
    never_carried: frozenset[str] = NO_PARTS

    @property
    def carried(self) -> frozenset[str]:
        """The parts an input may carry."""
        return self.required | self.optional

    @property
    def roots(self) -> frozenset[str]:
        """The parts an assertion may name."""
        return self.carried | self.never_carried

    def with_resource(self) -> Profile:
        """The same profile for a resource target: ``resource`` is required too."""
        return Profile(self.name, self.required | {"resource"}, self.optional, self.never_carried)


PLAN_RESOURCE = Profile("plan_resource", ALWAYS_REQUIRED_PARTS | _SOURCE | _CHANGE, frozenset())
# The details of the job that applies an infrastructure change, and the timing worked out from them.
_APPLY_JOB = frozenset({"apply_job_details", "apply_job_timing"})
# The parts of an input the stage is given: the server's, and the apply job's timing, which the contract works
# out from the server's details of the apply job.
PARTS_A_STAGE_IS_GIVEN = SERVER_HELD_PARTS | _APPLY_JOB
# A pre-deploy input names the run it belongs to, which an approval of a run names, and the commit and pipeline
# definitions the server verified from the job's identity. It carries the re-plan check the apply job made exactly when
# its apply job's details are of a later job, and may when they are the unknown marker
# (``models.iac.replan_check.check_replan_presence``).
PRE_DEPLOY_CHANGE = Profile(
    "pre_deploy_change",
    ALWAYS_REQUIRED_PARTS | _SOURCE | _CHANGE | _SERVER_HELD_CHANGE_PARTS | {"run", "verified_source"} | _APPLY_JOB,
    frozenset({"replan_check"}),
)
POST_DEPLOY = Profile("post_deploy", ALWAYS_REQUIRED_PARTS | _SOURCE | _CHANGE | {"deployment"}, frozenset())
# A post-verify input carries the drift check: what reading the deployed resources back found.
POST_VERIFY = Profile(
    "post_verify", ALWAYS_REQUIRED_PARTS | {"subject", "deployment", "drift_check"}, _SOURCE | {"assurance"}
)
# A check postponed until after the deployment, settled at post-verify: the resource's values after the apply, in the
# shape of the plan's resource, and the plan it was postponed from.
POST_VERIFY_RESOURCE = Profile(
    "post_verify_resource", ALWAYS_REQUIRED_PARTS | {"subject", "resource", "plan", "deployment"}, _SOURCE
)
# What an assertion may read at the runtime stage. ``deployment`` and ``assurance`` are here so that an assertion about
# one can be declared; a runtime check evaluates none (``evaluated_profile``). It runs no policy engine either, so an
# assertion about a resource that no scanner check decides is recorded as not evaluated.
RUNTIME = Profile("runtime", ALWAYS_REQUIRED_PARTS | {"subject"}, _SOURCE | {"deployment", "assurance"})
# A build's input: the image it built, the test reports it was given, what the vulnerability scans of each of its
# platform images found, the commit the server verified from the build job's identity, and what the server found when
# it checked the build's attestation.
PLAN_ARTIFACT = Profile(
    "plan_artifact",
    ALWAYS_REQUIRED_PARTS
    | _SOURCE
    | {"subject", "artifact", "tests", "vulnerability_findings", "verified_source", "attestation_outcome"},
    frozenset(),
)

# A deploy of a built image: the change names the image and the build the server accepted; no plan. Before the
# deployment it reads the server's details of the change, the commit and pipeline definitions the server verified from
# the job's identity, and what the scans of the accepted build found, or the marker of why no scan can be read; after
# it the image the pipeline deployed, and at post-verify the reading of the workload.
IMAGE_PRE_DEPLOY = Profile(
    "image_pre_deploy_change",
    ALWAYS_REQUIRED_PARTS
    | _SOURCE
    | {"change", "subject", "vulnerability_findings", "verified_source"}
    | _SERVER_HELD_CHANGE_PARTS
    | {"run"},
    frozenset(),
)
IMAGE_POST_DEPLOY = Profile(
    "image_post_deploy", ALWAYS_REQUIRED_PARTS | _SOURCE | {"change", "subject", "deployment"}, frozenset()
)
IMAGE_POST_VERIFY = Profile(
    "image_post_verify", ALWAYS_REQUIRED_PARTS | {"change", "subject", "deployment", "drift_check"}, _SOURCE
)

# The input of a scan of an image another party built: the image, what the vulnerability scans of each of its platform
# images found, and the commit and pipeline the server verified from the scan job's identity. A scan has no test report
# and no attestation, which only a build has; the profile still lets an assertion name those two parts, so an assertion
# about the image release change type reads the same names at this stage for both activities, but a scan does not
# evaluate such an assertion (``change_types.common.applicability``).
PLAN_SCANNED_IMAGE = Profile(
    name="plan_scanned_image",
    required=ALWAYS_REQUIRED_PARTS | _SOURCE | {"subject", "artifact", "vulnerability_findings", "verified_source"},
    optional=NO_PARTS,
    never_carried=frozenset({"tests", "attestation_outcome"}),
)

_IAC_BY_STAGE: dict[Stage, Profile] = {
    Stage.PLAN: PLAN_RESOURCE,
    Stage.PRE_DEPLOY: PRE_DEPLOY_CHANGE,
    Stage.POST_DEPLOY: POST_DEPLOY,
    Stage.POST_VERIFY: POST_VERIFY,
    Stage.RUNTIME: RUNTIME,
}

# The activity of the IaC change type that is evaluated at each stage: a change at every stage but runtime, which
# belongs to the runtime check.
_IAC_ACTIVITY_OF_STAGE: dict[Stage, ActivityName] = {
    Stage.PLAN: IAC_CHANGE_ACTIVITY,
    Stage.PRE_DEPLOY: IAC_CHANGE_ACTIVITY,
    Stage.POST_DEPLOY: IAC_CHANGE_ACTIVITY,
    Stage.POST_VERIFY: IAC_CHANGE_ACTIVITY,
    Stage.RUNTIME: IAC_RUNTIME_CHECK_ACTIVITY,
}

# The profile of each activity at each stage and target its change type's assertions may declare. Holding a profile does
# not mean the activity evaluates such an assertion: ``evaluated_profile`` says that.
PROFILES: Mapping[tuple[ActivityName, Stage, TargetKind], Profile] = MappingProxyType(
    {
        **{
            (_IAC_ACTIVITY_OF_STAGE[stage], stage, kind): (
                _IAC_BY_STAGE[stage].with_resource() if kind is TargetKind.RESOURCE else _IAC_BY_STAGE[stage]
            )
            for _type, stage, kind in COMBINATIONS[IAC_CHANGE_TYPE]
        },
        # No assertion declares it: an assertion about a resource at plan is evaluated here for a postponed check.
        (IAC_CHANGE_ACTIVITY, Stage.POST_VERIFY, TargetKind.RESOURCE): POST_VERIFY_RESOURCE,
        (IMAGE_BUILD_ACTIVITY, Stage.PLAN, TargetKind.ARTIFACT): PLAN_ARTIFACT,
        (EXTERNAL_IMAGE_SCAN_ACTIVITY, Stage.PLAN, TargetKind.ARTIFACT): PLAN_SCANNED_IMAGE,
        (IMAGE_DEPLOY_ACTIVITY, Stage.PRE_DEPLOY, TargetKind.CHANGE): IMAGE_PRE_DEPLOY,
        (IMAGE_DEPLOY_ACTIVITY, Stage.POST_DEPLOY, TargetKind.DEPLOYMENT): IMAGE_POST_DEPLOY,
        (IMAGE_DEPLOY_ACTIVITY, Stage.POST_VERIFY, TargetKind.DEPLOYMENT): IMAGE_POST_VERIFY,
    }
)

# The targets an assertion may declare at a stage that the stage's activity never evaluates: a runtime check reads the
# deployed resources alone, so it evaluates no assertion about a deployment or the assurance history.
_NEVER_EVALUATED: frozenset[tuple[ActivityName, Stage, TargetKind]] = frozenset(
    {
        (IAC_RUNTIME_CHECK_ACTIVITY, Stage.RUNTIME, TargetKind.DEPLOYMENT),
        (IAC_RUNTIME_CHECK_ACTIVITY, Stage.RUNTIME, TargetKind.ASSURANCE),
    }
)


def evaluated_profile(activity: ActivityName, stage: Stage, target_kind: TargetKind) -> Profile | None:
    """The profile by which ``activity`` evaluates assertions about ``target_kind`` at ``stage``, or None when it
    evaluates none."""
    key = (activity, stage, target_kind)
    return None if key in _NEVER_EVALUATED else PROFILES.get(key)


def reads_server_held_parts(activity: ActivityName, stage: Stage) -> bool:
    """Whether an input of ``activity`` at ``stage`` may carry parts only the server holds."""
    return any(
        profile.carried & SERVER_HELD_PARTS
        for (of, at, _kind), profile in PROFILES.items()
        if (of, at) == (activity, stage)
    )


def pre_deploy_given_parts(activity: ActivityName) -> frozenset[str]:
    """The parts of an input of ``activity`` at its pre-deploy stage that are given to the stage."""
    return frozenset().union(
        *(
            profile.carried & PARTS_A_STAGE_IS_GIVEN
            for (of, at, _kind), profile in PROFILES.items()
            if (of, at) == (activity, Stage.PRE_DEPLOY)
        )
    )


def reads_part(activity: ActivityName, stage: Stage, part: str) -> bool:
    """Whether an input of ``activity`` at ``stage`` carries ``part``, such as approvals."""
    return any(
        part in profile.carried for (of, at, _kind), profile in PROFILES.items() if (of, at) == (activity, stage)
    )


def reads_checked_content(stage: Stage) -> frozenset[str | None]:
    """The kinds of checked content the inputs at ``stage`` carry, one per activity evaluated there, such as ``plan``
    or ``container_image``; ``None`` for an activity whose input there carries none."""
    return frozenset(
        CHECKED_CONTENT_KIND_OF[activity] if profile.carried & CHECKED_CONTENT_PARTS else None
        for (activity, at, _kind), profile in PROFILES.items()
        if at is stage
    )


def profile_for(activity: ActivityName, stage: Stage, target_kind: TargetKind) -> Profile:
    """The profile of ``activity`` at ``stage`` about ``target_kind``; an invalid combination has none."""
    try:
        return PROFILES[(activity, stage, target_kind)]
    except KeyError:
        raise ValueError(
            f"stage {stage.value!r} is not valid for target kind {target_kind.value!r} in an {activity} input"
        ) from None


def roots_for(change_type: ChangeTypeName | None, stage: Stage, target_kind: TargetKind) -> frozenset[str]:
    """The parts an assertion about ``change_type``, or about any change when None, at ``stage`` and ``target_kind``
    may read: those the profile of every activity it is evaluated for holds."""
    profiles = [
        profile
        for (activity, at, kind), profile in PROFILES.items()
        if (at, kind) == (stage, target_kind) and change_type in (None, CHANGE_TYPE_OF[activity])
    ]
    if not profiles:
        raise ValueError(f"stage {stage.value!r} is not valid for target kind {target_kind.value!r}")
    return frozenset.intersection(*(profile.roots for profile in profiles))
