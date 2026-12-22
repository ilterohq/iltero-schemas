"""The parts of an image stage's evaluation input that only the pipeline vouches for.

The server serves none of them, and no kept file of the server's checks them: a verifier relies on the pipeline's word
for each. One fixed table names them by activity and stage, as paths into the input (a dot goes into an object). A path
the input holds no value for, such as the build commit of an image whose provenance names none, is returned with the
value null: the pipeline's word is that there is none. A path the input has no place for is left out.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any, Final

from iltero_schemas.models.common.assertion import Stage
from iltero_schemas.models.common.change_type import (
    EXTERNAL_IMAGE_SCAN_ACTIVITY,
    IMAGE_BUILD_ACTIVITY,
    IMAGE_DEPLOY_ACTIVITY,
)

__all__ = ["PIPELINES_WORD", "pipelines_word", "pipelines_word_in_words"]

# What every image stage takes from the pipeline: when the evaluation happened, the code's branch or tag and pull
# request, and which unit it is about.
_EVERY_STAGE = ("evaluation.timestamp", "source.ref", "source.pull_request", "subject")
# The image a build or a scan of an external image describes, as the pipeline states it, and the scanner reports (with
# the Trivy database each names) behind the findings.
_IMAGE = ("artifact.repository", "artifact.digest", "artifact.build_commit", "vulnerability_findings")
# The time a stage that deploys or checks a deployment read from the runner's clock.
_RUNNER_TIME = ("reference_time",)

PIPELINES_WORD: Final[dict[tuple[str, Stage], tuple[str, ...]]] = {
    (IMAGE_BUILD_ACTIVITY, Stage.PLAN): (*_EVERY_STAGE, *_IMAGE, "tests"),
    (EXTERNAL_IMAGE_SCAN_ACTIVITY, Stage.PLAN): (*_EVERY_STAGE, *_IMAGE),
    (IMAGE_DEPLOY_ACTIVITY, Stage.PRE_DEPLOY): (*_EVERY_STAGE, "change.image", "vulnerability_findings"),
    (IMAGE_DEPLOY_ACTIVITY, Stage.POST_DEPLOY): (*_EVERY_STAGE, *_RUNNER_TIME, "change.image", "deployment"),
    (IMAGE_DEPLOY_ACTIVITY, Stage.POST_VERIFY): (
        *_EVERY_STAGE,
        *_RUNNER_TIME,
        "change.image",
        "deployment",
        "drift_check",
    ),
}


# The paths whose plain name says more than the path: the time a post-deploy or post-verify stage read from the runner's
# clock, and the counts the tests reported.
_IN_WORDS: Final = {
    "reference_time": ("reference", "time", "of", "post-deploy", "and", "post-verify"),
    "tests": ("test", "counts"),
}
_MISSING: Final = object()


def _value_at(document: dict[str, Any], path: str) -> Any:
    value: Any = document
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return _MISSING
        value = value[key]
    return value


def pipelines_word(activity: str, stage: Stage, document: dict[str, Any]) -> dict[str, Any]:
    """The parts of ``document``, the input of ``activity`` at ``stage``, that only the pipeline vouches for, by path;
    a path the input has no place for is left out, one it holds null for is returned as null."""
    found = {path: _value_at(document, path) for path in PIPELINES_WORD.get((activity, stage), ())}
    return {path: value for path, value in found.items() if value is not _MISSING}


def pipelines_word_in_words(activity: str, stages: Iterable[Stage]) -> str:
    """What the pipeline alone vouches for in the inputs of ``activity`` at ``stages``, each part once, in words."""
    paths = dict.fromkeys(path for stage in stages for path in PIPELINES_WORD.get((activity, stage), ()))
    return ", ".join(
        " ".join(_IN_WORDS[path]) if path in _IN_WORDS else path.replace(".", " ").replace("_", " ") for path in paths
    )
