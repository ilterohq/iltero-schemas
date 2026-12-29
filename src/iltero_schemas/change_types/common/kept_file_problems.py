"""The checks a reader makes of a record and the files its stages kept, in one call, except two.

A record's model checks its structure. What it claims beyond that, a reader works out again: the values it can recompute
from the record (``stages.integrity_problems``), what it says of the scanner reports its stages kept, from those files,
as its activity checks them (``Activity.kept_scanner_report_problems``: the scanner evaluations of a change made with an
IaC tool, the vulnerability scans of an image build), the project's exceptions
(``exception_evidence.local_exception_problems``), the failed results the exceptions the server served cover
(``served_exception_problems``), the checks the plan stage postponed (``postponed_checks.postponed_check_problems``),
each evaluation input against the record's environment, change, source and reference time
(``kept_inputs.kept_input_problems``), in a run the tool opened each plan digest against the redacted plan the record
keeps (``plan_digests.kept_plan_digest_problems``), the resources the plan stage evaluated or left out, and the settings
it matched by inference, against the plan it kept and its reading of that plan
(``plan_stage_recount.plan_stage_recount_problems``), the resource identities document the post-verify stage kept
against the run and its drift check (``post_verify_identities.post_verify_identities_problems``), the cloud resources a
runtime check read against the applied identities documents it was resolved against
(``runtime_file_checks.runtime_file_problems``, which also checks the runtime check's evaluations, each file read once),
the evaluated side of the re-plan check against the redacted plan the plan stage kept
(``replan_recount.replan_recount_problems``), the served bundle each stage kept against the trust set, its signature,
the stage and its events (``kept_bundles.served_bundle_problems``), the build tool's metadata file an image build kept
against its image, tag and commit (``kept_build_metadata.kept_build_metadata_problems``), the attestation an image build
kept against its image and its list of secrets (``kept_attestation.kept_attestation_problems``), each assertion a stage
evaluated against its activity (``kept_assertion_applicability.kept_assertion_applicability_problems``), and each
document a stage sends with its record against the record's redaction policy
(``redaction.iac.sent_documents.kept_document_redaction_problems``).
``kept_file_problems`` makes all of these, so no reader trusts a verdict the record states, such as one whose every
failure is excepted, without working it out again. A problem is a (where, what) pair; the one problem that has a type of
its own is a file of a runtime check (an evaluation or a resolution file) the record lists that is not given, whose
``what`` is a ``numbered_files.FileNotGiven`` (``only_runtime_files_not_given``), so a report says a file is not given,
never that a digest does not match. One other problem is no failure either: a served bundle whose signing key the
reader does not hold (``kept_bundles.KEY_NOT_IN_THE_TRUST_SET``, ``only_keys_or_runtime_files_not_given``). Every other
problem is a failure.
It does not make two checks, which a reader makes with their own functions: whether an evaluation input is about the
assertion and the subject of the evaluation that names it (``input_event_ties.input_event_problem``), and whether the
record's redaction policy would still hide a value in an input of an IaC change
(``redaction.iac.evaluation_inputs.evaluation_input_redaction_problems``).
The reader supplies the function that verifies a signature; this package holds no cryptography.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from iltero_schemas.change_types.common.kept_assertion_applicability import kept_assertion_applicability_problems
from iltero_schemas.change_types.common.registry import ACTIVITIES
from iltero_schemas.change_types.iac.change import IacChange
from iltero_schemas.change_types.iac.runtime_check import IacRuntimeCheck
from iltero_schemas.change_types.image.build import ImageBuild
from iltero_schemas.change_types.image.kept_attestation import kept_attestation_problems
from iltero_schemas.change_types.image.kept_build_metadata import kept_build_metadata_problems
from iltero_schemas.models.common.kept_bundles import KEY_NOT_IN_THE_TRUST_SET, served_bundle_problems
from iltero_schemas.models.common.kept_inputs import kept_input_problems
from iltero_schemas.models.common.numbered_files import FileNotGiven
from iltero_schemas.models.common.served_exception_problems import served_exception_problems
from iltero_schemas.models.common.stages import integrity_problems
from iltero_schemas.models.iac.exception_evidence import local_exception_problems
from iltero_schemas.models.iac.plan_digests import kept_plan_digest_problems
from iltero_schemas.models.iac.plan_stage_recount import plan_stage_recount_problems
from iltero_schemas.models.iac.post_verify_identities import post_verify_identities_problems
from iltero_schemas.models.iac.postponed_checks import postponed_check_problems
from iltero_schemas.models.iac.replan_recount import replan_recount_problems
from iltero_schemas.models.iac.runtime_file_checks import RuntimeFileProblems, runtime_file_problems
from iltero_schemas.redaction.iac.sent_documents import kept_document_redaction_problems

if TYPE_CHECKING:
    from collections.abc import Mapping

    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles
    from iltero_schemas.models.iac.runtime_evaluation_reading import EvaluationObserver
    from iltero_schemas.trust import SignatureCheck, SigningKey

__all__ = [
    "KeptFileFindings",
    "first_runtime_file_not_given",
    "kept_file_findings",
    "kept_file_problems",
    "only_keys_or_runtime_files_not_given",
    "only_runtime_files_not_given",
]


@dataclass(frozen=True)
class KeptFileFindings:
    """What the checks of ``kept_file_problems`` found: all of them (``problems``), the part the record's activity found
    in the scanner reports its stages kept (``scanner_report_problems``, which its ``scanner_reports`` result rests on),
    and for a runtime check what reading its files gave (``runtime``; None for any other record)."""

    problems: list[tuple[str, str]]
    scanner_report_problems: list[tuple[str, str]]
    runtime: RuntimeFileProblems | None


def kept_file_problems(
    car: CAR, files: KeptFiles, keys: Mapping[str, SigningKey], verify: SignatureCheck
) -> list[tuple[str, str]]:
    """Every value of ``car`` that is not what a reader works out again from the record, the ``files`` its stages kept,
    the trust set ``keys`` its served bundles are read back under (those of the server's signing keys file) and the
    reader's signature check ``verify``, as (where, what) pairs: empty exactly when every check it makes
    holds. It does not make the two checks the module leaves to the reader. What only the server can check, such
    as whether a kept copy is what it served, stays unchecked. A runtime check's drift check is not read here either:
    whether it agrees with the unit's applied identities document is the ``check_after_deployment`` result's
    (``runtime_drift_check_problems``), so a record whose drift check does not reconcile still lists no problem.

    Call on a record whose structure holds (``check_structure``), read with or without ``SKIP_INTEGRITY_CHECKS``.
    """
    return kept_file_findings(car, files, keys, verify).problems


def kept_file_findings(
    car: CAR,
    files: KeptFiles,
    keys: Mapping[str, SigningKey],
    verify: SignatureCheck,
    observer: EvaluationObserver | None = None,
) -> KeptFileFindings:
    """What ``kept_file_problems`` lists, with the parts a caller that goes on to use them needs, so no file is read
    again. Each file a runtime check lists is asked for once, and each evaluation of each evaluation file that is read
    is given to ``observer`` once when there is one; what the observer keeps holds for the record only when
    ``runtime.evaluations_read`` is ``complete`` and there is no problem
    (``runtime_file_checks.runtime_file_problems``)."""
    # Only a change made with an IaC tool names a plan digest or keeps resource identities.
    change = car.change if isinstance(car.change, IacChange) else None
    plan_digests = [] if change is None else kept_plan_digest_problems(car, change, files)
    plan_stage = [] if change is None else plan_stage_recount_problems(car, change, files)
    identities = [] if change is None else post_verify_identities_problems(car, change, files)
    recount = [] if change is None else replan_recount_problems(car, change, files)
    # Only an image build keeps the build tool's metadata file and an attestation.
    build = car.change if isinstance(car.change, ImageBuild) else None
    metadata = [] if build is None else kept_build_metadata_problems(car, build, files)
    attestation = [] if build is None else kept_attestation_problems(car, build, files)
    # Only a runtime check resolves what it read against applied identities documents, and its report and evaluations.
    runtime = (
        runtime_file_problems(car, car.change, files, observer) if isinstance(car.change, IacRuntimeCheck) else None
    )
    resolutions = [] if runtime is None else runtime.resolution_problems
    scanner_reports = (
        ACTIVITIES[car.change.activity].kept_scanner_report_problems(car, files)
        if runtime is None
        else runtime.scanner_problems
    )
    found = [
        *integrity_problems(car),
        *kept_assertion_applicability_problems(car, files),
        *scanner_reports,
        *local_exception_problems(car, files),
        *served_exception_problems(car, files),
        *postponed_check_problems(car, files),
        *kept_input_problems(car, files.inputs),
        *plan_digests,
        *plan_stage,
        *identities,
        *resolutions,
        *recount,
        *served_bundle_problems(car, files.served_bundles, keys, verify),
        *metadata,
        *attestation,
        *kept_document_redaction_problems(car, files),
    ]
    # Several checks list an event whose assertion document is not given; each pair is listed once.
    return KeptFileFindings(list(dict.fromkeys(found)), scanner_reports, runtime)


def only_runtime_files_not_given(problems: Sequence[tuple[str, str]]) -> bool:
    """Whether ``problems``, as ``kept_file_problems`` gives them, are all about files of a runtime check (evaluation or
    resolution files) the record lists that are not given, and there is at least one: then nothing the files given are
    changed or wrong, and what could not be checked is what the missing files hold."""
    return bool(problems) and all(isinstance(what, FileNotGiven) for _, what in problems)


def only_keys_or_runtime_files_not_given(problems: Sequence[tuple[str, str]]) -> bool:
    """Whether ``problems`` are all about runtime files not given (``only_runtime_files_not_given``) or served bundles
    whose signing key the reader does not hold, and there is at least one: every check that needs neither found no
    problem."""
    return bool(problems) and all(
        isinstance(what, FileNotGiven) or what == KEY_NOT_IN_THE_TRUST_SET for _, what in problems
    )


def first_runtime_file_not_given(problems: Sequence[tuple[str, str]]) -> tuple[str, FileNotGiven] | None:
    """The place and the message, with the digest and the register name, of the first runtime file not given among
    ``problems``."""
    return next(((where, what) for where, what in problems if isinstance(what, FileNotGiven)), None)
