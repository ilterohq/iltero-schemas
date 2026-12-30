"""The run statement is read strictly, and each rule of its shape refuses a statement that breaks it."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import ValidationError

from iltero_schemas.canonical import canonical_bytes, digest, digest_of, required_assertion_digest
from iltero_schemas.models.common.fields import RUN_STAGES
from iltero_schemas.models.common.run_statement import RunStatement
from iltero_schemas.models.common.run_statement_gaps import in_lifecycle_order
from iltero_schemas.models.image.served_databases import VulnerabilityDatabaseAgeLimit
from iltero_schemas.vectors.vector_accepted_records import CONTRACT_VERSION
from iltero_schemas.vectors.vector_run_statements import days_after
from tests.statements import DEPLOYED, IMAGE_DEPLOY, accepted_record, statement_document, statement_parts

Edit = Callable[[list[dict[str, Any]], dict[str, Any]], None]
OTHER = "sha256:" + "0" * 63 + "1"


def _read(edit: Edit, name: str = DEPLOYED) -> RunStatement:
    subjects, predicate = statement_parts(name)
    subjects, predicate = copy.deepcopy(subjects), copy.deepcopy(predicate)
    edit(subjects, predicate)
    return RunStatement.model_validate(statement_document(subjects, predicate))


def _refused(edit: Edit, message: str, name: str = DEPLOYED) -> None:
    with pytest.raises(ValidationError, match=message):
        _read(edit, name)


def test_the_statement_of_a_record_vector_is_read() -> None:
    statement = _read(lambda _s, _p: None)
    assert statement.type == "https://in-toto.io/Statement/v1"
    assert statement.predicate_type == "https://iltero.com/statements/run-close/v1"


def test_a_statement_of_another_type_or_predicate_type_is_refused() -> None:
    subjects, predicate = statement_parts()
    for field, value in (("_type", "https://in-toto.io/Statement/v0.1"), ("predicateType", "https://example.com/x")):
        with pytest.raises(ValidationError):
            RunStatement.model_validate({**statement_document(subjects, predicate), field: value})


def test_a_statement_with_a_field_it_does_not_define_is_refused() -> None:
    _refused(lambda _s, p: p["run"].update(row_id="17"), "Extra inputs are not permitted")


def test_a_statement_missing_a_field_is_refused() -> None:
    _refused(lambda _s, p: p["retention"].pop("citation"), "Field required")


def test_a_settings_digest_that_is_not_the_settings_digest_is_refused() -> None:
    subjects, predicate = statement_parts()
    document = statement_document(subjects, predicate)
    document["predicate"]["settings_digest"] = "sha256:" + "0" * 64
    with pytest.raises(ValidationError, match="settings_digest is the digest of the run's settings"):
        RunStatement.model_validate(document)


def test_settings_name_the_machine_users_digest() -> None:
    statement = _read(lambda _s, _p: None)
    assert statement.predicate.settings.machine_users_digest.startswith("sha256:")
    _refused(lambda _s, p: p["settings"].pop("machine_users_digest"), "machine_users_digest")
    _refused(lambda _s, p: p["settings"].update(machine_users_digest="not a digest"), "machine_users_digest")


@pytest.mark.parametrize("refused_list", ["refused_records", "refused_uploads"])
def test_an_upload_the_server_refused_is_never_a_record_it_accepted_or_one_that_conflicted(refused_list: str) -> None:
    def refuse(digest_of_stage: Callable[[dict[str, Any]], str]) -> Edit:
        def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
            digest = digest_of_stage(predicate["units"][0]["stages"][0])
            refused = {"unit": "root", "stage": "plan", "digest": digest, "reason": "record_not_accepted"}
            if refused_list == "refused_records":
                refused["contract_version"] = CONTRACT_VERSION
            predicate["gaps"][refused_list] = [refused]

        return edit

    def conflicting(stage: dict[str, Any]) -> str:
        stage["conflicting_uploads"] = [OTHER]
        return OTHER

    rule = "an upload the server refused is never a record it accepted or one that conflicted"
    _refused(refuse(lambda stage: stage["accepted_records"][0]["digest"]), rule)
    _refused(refuse(conflicting), rule)


def test_the_subjects_are_each_units_final_record_and_no_other() -> None:
    final = "the record that counts at each unit's latest stage that accepted one"
    _refused(lambda s, _p: s[0].update(name="network"), final)
    _refused(lambda s, _p: s[0]["digest"].update(sha256=OTHER.removeprefix("sha256:")), final)
    _refused(lambda s, _p: s.clear(), final)
    _refused(lambda s, _p: s.append(copy.deepcopy(s[0])), "names each subject once, sorted by unit")


def test_a_unit_that_accepted_no_record_has_no_subject() -> None:
    def nothing_accepted(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        for stage in predicate["units"][0]["stages"]:
            stage["accepted_records"] = []
        expected = predicate["settings"]["expected_stages"]
        predicate["gaps"]["stages_never_accepted"] = [{"unit": "root", "stage": stage} for stage in expected]

    def nothing_accepted_and_no_subject(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        nothing_accepted(subjects, predicate)
        subjects.clear()

    _refused(nothing_accepted, "and no other")
    _read(nothing_accepted_and_no_subject)


def test_a_run_names_the_server_that_opened_it_by_a_host_name() -> None:
    _refused(lambda _s, p: p["run"].update(server="Not A Host"), "String should match pattern")
    _refused(lambda _s, p: p["run"].pop("server"), "Field required")


def test_every_gap_and_unit_stage_is_an_expected_stage() -> None:
    def fewer(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"]["expected_stages"] = ["plan", "pre_deploy", "post_deploy"]
        predicate["settings"]["required_assertion_digests"].pop("post_verify")

    _refused(fewer, "gaps name units of the run and stages it expects only")

    def unexpected_stage(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"]["expected_stages"] = ["plan", "pre_deploy", "post_verify"]
        predicate["settings"]["required_assertion_digests"].pop("post_deploy")

    _refused(unexpected_stage, "a unit's stages are stages the run expects")


GAPS: dict[str, dict[str, Any]] = {
    "unanswered_results": {"unit": "root", "stage": "pre_deploy", "assertion": "ILT.IAC.X.Y"},
    "stages_never_accepted": {"unit": "root", "stage": "post_verify"},
    "documents_never_accepted": {
        "unit": "root",
        "stage": "post_deploy",
        "document": "resource_identities",
        "evidence_ref": None,
        "reason": "not_received",
        "received_digest": None,
    },
    "refused_records": {
        "unit": "root",
        "stage": "pre_deploy",
        "digest": OTHER,
        "reason": "record_not_accepted",
        "contract_version": CONTRACT_VERSION,
    },
    "refused_uploads": {"unit": "root", "stage": "pre_deploy", "digest": OTHER, "reason": "too_large"},
    "records_not_checked": {
        "unit": "root",
        "stage": "pre_deploy",
        "digest": OTHER,
        "reason": "run_ended_before_check",
    },
}


@pytest.mark.parametrize("field", list(GAPS))
def test_each_gap_list_names_each_entry_once_sorted_by_unit_stage_and_assertion_document_or_digest(field: str) -> None:
    entry = GAPS[field]
    # An entry of an earlier stage; a document of the plan stage is one that stage sends.
    named = {"document": "redacted_plan", "evidence_ref": "plan/redacted-plan.json"}
    earlier = {**entry, "stage": "plan", **(named if "document" in entry else {})}
    _read(lambda _s, p: p["gaps"].update({field: [earlier, entry]}) if field != "stages_never_accepted" else None)
    _refused(lambda _s, p: p["gaps"].update({field: [entry, earlier]}), f"{field} names each entry once, sorted")
    _refused(lambda _s, p: p["gaps"].update({field: [entry, entry]}), f"{field} names each entry once, sorted")


def test_a_stage_names_its_conflicting_uploads_sorted_each_once() -> None:
    rule = "conflicting uploads sorted, each once"
    later = "sha256:" + "f" * 64
    _read(lambda _s, p: p["units"][0]["stages"][0].update(conflicting_uploads=[OTHER, later]))
    _refused(lambda _s, p: p["units"][0]["stages"][0].update(conflicting_uploads=[later, OTHER]), rule)
    _refused(lambda _s, p: p["units"][0]["stages"][0].update(conflicting_uploads=[OTHER, OTHER]), rule)


def test_a_run_names_its_units_sorted_each_once() -> None:
    _refused(lambda _s, p: p["run"].update(units=["root", "root"]), "units sorted, each once")


def test_a_run_ends_no_earlier_than_it_opened() -> None:
    _refused(lambda _s, p: p["run"].update(opened_at="2027-01-01T00:00:00Z"), "ends no earlier than it opened")


def test_the_predicate_names_every_unit_of_the_run_in_order() -> None:
    _refused(lambda _s, p: p["units"][0].update(unit="network"), "names every unit of the run once")


def test_a_unit_names_an_accepted_build_only_when_the_run_is_an_image_deploy() -> None:
    build = statement_parts(IMAGE_DEPLOY)[1]["units"][0]["accepted_build"]
    _refused(lambda _s, p: p["units"][0].update(accepted_build=build), "names an accepted build only when")


def test_an_image_deploy_unit_the_server_accepted_no_build_for_names_none() -> None:
    statement = _read(lambda _s, p: p["units"][0].update(accepted_build=None), IMAGE_DEPLOY)
    assert statement.predicate.units[0].accepted_build is None


EXTERNAL_IMAGE = "image/tracked_run_deploy_accepted_by_its_digest.json"


def test_a_unit_names_an_accepted_external_image_only_when_the_run_is_an_image_deploy() -> None:
    acceptance = statement_parts(EXTERNAL_IMAGE)[1]["units"][0]["accepted_external_image"]
    _refused(
        lambda _s, p: p["units"][0].update(accepted_external_image=acceptance),
        "names an accepted external image only when",
    )


def test_a_unit_names_an_accepted_build_or_an_accepted_external_image_never_both() -> None:
    build = statement_parts(IMAGE_DEPLOY)[1]["units"][0]["accepted_build"]
    _refused(
        lambda _s, p: p["units"][0].update(accepted_build=build),
        "an accepted build or an accepted external image, never both",
        EXTERNAL_IMAGE,
    )


def test_a_unit_names_the_accepted_external_image_the_run_opened_between_its_approval_and_its_expiry() -> None:
    def hold(approved_at: str, expires_at: str) -> Edit:
        def edit(_s: list[dict[str, Any]], p: dict[str, Any]) -> None:
            p["units"][0]["accepted_external_image"].update(approved_at=approved_at, expires_at=expires_at)

        return edit

    opened = statement_parts(EXTERNAL_IMAGE)[1]["run"]["opened_at"]
    assert _read(hold(opened, days_after(opened, 1)), EXTERNAL_IMAGE).predicate.run.opened_at == opened
    rule = "approved no later than the run opened, and expires after it"
    _refused(hold(days_after(opened, 1), days_after(opened, 2)), rule, EXTERNAL_IMAGE)
    _refused(hold(days_after(opened, -2), days_after(opened, -1)), rule, EXTERNAL_IMAGE)
    # The acceptance expires after the run opened, not at the moment it opened.
    _refused(hold(days_after(opened, -1), opened), rule, EXTERNAL_IMAGE)


SCANNED_EXTERNAL_IMAGE = "image/tracked_run_deploy_accepted_by_its_digest_with_a_scan.json"


def test_a_unit_names_a_scan_run_scanned_no_later_than_the_run_opened_and_a_scan_made_when_it_opened_counts() -> None:
    def scanned(at: str) -> Edit:
        def edit(_s: list[dict[str, Any]], p: dict[str, Any]) -> None:
            p["units"][0]["accepted_external_image"]["scan"]["scanned_at"] = at

        return edit

    opened = statement_parts(SCANNED_EXTERNAL_IMAGE)[1]["run"]["opened_at"]
    assert _read(scanned(opened), SCANNED_EXTERNAL_IMAGE).predicate.run.opened_at == opened
    assert _read(scanned(days_after(opened, -1)), SCANNED_EXTERNAL_IMAGE).predicate.run.opened_at == opened
    _refused(
        scanned(days_after(opened, 1)),
        "names a scan run scanned no later than the run opened",
        SCANNED_EXTERNAL_IMAGE,
    )


@pytest.mark.parametrize("finding", ["same_user", "could_not_tell"])
def test_settings_that_refuse_an_approval_by_the_run_starter_hold_no_acceptance_the_run_starter_approved(
    finding: str,
) -> None:
    def edit(_s: list[dict[str, Any]], p: dict[str, Any]) -> None:
        p["settings"]["exceptions_approved_by_the_run_starter"] = "refused"
        p["units"][0]["accepted_external_image"]["approver_and_run_starter"] = finding

    _refused(edit, "refuse an approval by the run's starter", EXTERNAL_IMAGE)


@pytest.mark.parametrize("name", [DEPLOYED, IMAGE_DEPLOY])
def test_the_settings_of_a_run_with_a_pre_deploy_approval_say_what_to_do_with_an_approval_by_an_author(
    name: str,
) -> None:
    for value in ("not_counted", "counted_by_policy"):

        def named(_s: list[dict[str, Any]], p: dict[str, Any], value: str = value) -> None:
            p["settings"]["change_author_approvals"] = value

        assert _read(named, name).predicate.settings.change_author_approvals == value
    _refused(
        lambda _s, p: p["settings"].update(change_author_approvals=None),
        "say whether an approval by an author of the change counts",
        name,
    )


def test_settings_name_a_served_scanner_check_mapping_and_pin_when_the_run_requires_no_scanner() -> None:
    def served(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"].update(
            scanner_requirements=[], scanner_check_mapping_descriptor_digest=OTHER, scanner_pin_digest=OTHER
        )

    settings = _read(served).predicate.settings
    assert (settings.scanner_check_mapping_descriptor_digest, settings.scanner_pin_digest) == (OTHER, OTHER)


RUNTIME_CHECK = "iac/tracked_run_runtime_check.json"
IMAGE_SCAN = "image/tracked_run_external_scan.json"


def test_a_run_names_an_environment_exactly_when_its_activity_changes_or_reads_one() -> None:
    _refused(lambda _s, p: p["run"].update(environment=None, production=None), "names an environment exactly when")
    _refused(
        lambda _s, p: p["run"].update(environment=None, production=None),
        "names an environment exactly when",
        RUNTIME_CHECK,
    )
    _refused(
        lambda _s, p: p["run"].update(environment="production", production=True),
        "names an environment exactly when",
        IMAGE_SCAN,
    )


def test_the_statement_of_a_runtime_check_signs_its_one_runtime_stage_and_no_scanned_image() -> None:
    statement = _read(lambda _s, _p: None, RUNTIME_CHECK)
    predicate = statement.predicate
    assert (predicate.run.activity, predicate.run.environment) == ("iac_runtime_check", "staging")
    assert predicate.settings.expected_stages == ["runtime"]
    assert [stage.stage for stage in predicate.units[0].stages] == ["runtime"]
    assert predicate.settings.scanned_image is None


def test_the_settings_of_a_run_expect_only_the_stages_of_its_activity() -> None:
    def expecting(stage: str) -> Edit:
        def edit(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
            predicate["settings"]["expected_stages"] = [stage]
            predicate["settings"]["required_assertion_digests"] = {stage: OTHER}

        return edit

    _refused(expecting("plan"), "run expect only its stages", RUNTIME_CHECK)
    _refused(lambda s, p: expecting("runtime")(s, p), "run expect only its stages")


def test_the_settings_of_a_runtime_check_name_no_scanned_image() -> None:
    image = {"repository": "127.0.0.1:5000/acme/api", "digest": OTHER}
    _refused(
        lambda _s, p: p["settings"].update(scanned_image=image),
        "name no scanned image: the run scans no image",
        RUNTIME_CHECK,
    )


def test_the_runtime_stage_comes_last_in_the_lifecycle() -> None:
    assert in_lifecycle_order(["plan", "post_verify", "runtime"])
    assert not in_lifecycle_order(["runtime", "plan"])
    assert RUN_STAGES[-1] == "runtime"


def test_the_gaps_name_units_of_the_run_only() -> None:
    _refused(lambda _s, p: p["gaps"]["stages_never_accepted"][0].update(unit="network"), "gaps name units of the run")


def test_settings_name_expected_stages_once_in_lifecycle_order() -> None:
    _refused(
        lambda _s, p: p["settings"].update(expected_stages=["pre_deploy", "plan", "post_deploy", "post_verify"]),
        "each expected stage once, in the order of the lifecycle",
    )


def test_settings_name_the_required_assertions_of_every_expected_stage_and_of_no_other() -> None:
    rule = "required assertions of every expected stage, and of no other"

    def unexpected(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"]["expected_stages"] = ["plan", "pre_deploy", "post_deploy"]
        predicate["gaps"]["stages_never_accepted"] = []

    _refused(unexpected, rule)
    _refused(lambda _s, p: p["settings"]["required_assertion_digests"].pop("post_verify"), rule)


def test_settings_name_an_expected_stage_with_no_required_assertion_by_the_digest_of_the_empty_set() -> None:
    statement = _read(lambda _s, _p: None, "iac/tracked_run.json")
    assert statement.predicate.settings.required_assertion_digests["post_verify"] == required_assertion_digest([])


def test_settings_name_each_excluded_assertion_once_sorted() -> None:
    excluded = {
        "id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
        "reason": "excluded_by_policy",
        "reason_text_digest": None,
        "ends_at": None,
    }
    _refused(
        lambda _s, p: p["settings"].update(excluded_assertions=[excluded, excluded]), "each excluded assertion once"
    )


def test_a_unit_names_its_stages_once_in_lifecycle_order() -> None:
    _refused(lambda _s, p: p["units"][0]["stages"].reverse(), "each of its stages once, in the order of the lifecycle")


def test_of_the_records_a_stage_accepted_exactly_one_counts() -> None:
    def two_count(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        other = accepted_record("sha256:" + "1" * 64, counts=True)
        predicate["units"][0]["stages"][0]["accepted_records"].append(other)

    _refused(two_count, "exactly one counts")


def test_an_accepted_record_says_whether_the_server_decided_its_policy_results_again() -> None:
    def without_it(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        del predicate["units"][0]["stages"][0]["accepted_records"][0]["policy_results_decided_again"]

    _refused(without_it, "policy_results_decided_again")


def test_an_accepted_record_names_one_of_the_three_things_the_server_says_of_its_policy_results() -> None:
    def another(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["units"][0]["stages"][0]["accepted_records"][0]["policy_results_decided_again"] = "partly"

    _refused(another, "same_results")
    for held in ("same_results", "no_result_to_decide_again", "server_could_not_evaluate"):
        subjects, predicate = statement_parts(DEPLOYED)
        predicate["units"][0]["stages"][0]["accepted_records"][0]["policy_results_decided_again"] = held
        assert RunStatement.model_validate(statement_document(subjects, predicate))


def test_a_stage_names_each_accepted_record_once() -> None:
    def twice(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        accepted = predicate["units"][0]["stages"][0]["accepted_records"]
        accepted.append({**accepted[0], "counts": False})

    _refused(twice, "each accepted record once")


def test_a_stage_names_no_accepted_record_among_its_conflicting_uploads() -> None:
    def conflicting(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        stage = predicate["units"][0]["stages"][0]
        stage["conflicting_uploads"] = [stage["accepted_records"][0]["digest"]]

    _refused(conflicting, "none it accepted")


def test_a_subject_digest_is_lowercase_sha256_hex() -> None:
    _refused(lambda s, _p: s[0]["digest"].update(sha256="A" * 64), "String should match pattern")
    _refused(lambda s, _p: s[0]["digest"].update(sha512="a" * 128), "Extra inputs are not permitted")


def test_a_ci_job_whose_identity_names_no_job_is_read_with_no_job_id() -> None:
    def no_job(_s: list[dict[str, Any]], p: dict[str, Any]) -> None:
        for unit in p["units"]:
            for stage in unit["stages"]:
                stage["ci_job"]["ci_job_id"] = None

    statement = _read(no_job)
    assert all(stage.ci_job.ci_job_id is None for unit in statement.predicate.units for stage in unit.stages)


def test_a_ci_job_with_an_empty_job_id_is_refused() -> None:
    def empty_job(_s: list[dict[str, Any]], p: dict[str, Any]) -> None:
        p["units"][0]["stages"][0]["ci_job"]["ci_job_id"] = ""

    with pytest.raises(ValidationError):
        _read(empty_job)


def test_a_run_statements_settings_name_only_scanners_of_its_activity() -> None:
    _refused(
        lambda _s, p: p["settings"].update(scanner_requirements=[{"any_of": ["grype"]}]),
        "the scanner requirements of the settings of a run statement of an iac_change run may name only scanners of "
        "its activity: checkov, trivy",
    )
    _refused(
        lambda _s, p: p["settings"].update(scanner_requirements=[{"any_of": ["checkov"]}]),
        "the scanner requirements of the settings of a run statement of an image_deploy run may name only scanners of "
        "its activity: grype, trivy",
        IMAGE_DEPLOY,
    )


def test_a_run_statements_settings_name_each_group_of_scanners_once_sorted() -> None:
    _refused(
        lambda _s, p: p["settings"].update(scanner_requirements=[{"any_of": ["trivy"]}, {"any_of": ["checkov"]}]),
        "the scanner requirements are sorted by their members",
    )
    _refused(
        lambda _s, p: p["settings"].update(scanner_requirements=[{"any_of": ["checkov"]}, {"any_of": ["checkov"]}]),
        "the scanner requirements name each group once",
    )


def test_a_run_statements_settings_may_name_a_scanner_in_several_groups() -> None:
    statement = _read(
        lambda _s, p: p["settings"].update(
            scanner_requirements=[{"any_of": ["checkov"]}, {"any_of": ["checkov", "trivy"]}, {"any_of": ["trivy"]}]
        )
    )
    assert [group.any_of for group in statement.predicate.settings.scanner_requirements] == [
        ["checkov"],
        ["checkov", "trivy"],
        ["trivy"],
    ]


def _admitting_by_a_protected_tag(entry_ref: str) -> Edit:
    """Every stage's CI job names no admission by a protected tag, but the first stage's, which names the entry of the
    run's repository and file at ``entry_ref``."""

    def edit(_s: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        for unit in predicate["units"]:
            for stage in unit["stages"]:
                stage["ci_job"]["job_definition_admitted_by_protected_tag"] = None
        job = predicate["units"][0]["stages"][0]["ci_job"]
        job["job_definition"]["ref"] = "refs/tags/v1.2.0"
        job["job_definition_admitted_by_protected_tag"] = {
            "repository": job["job_definition"]["repository"],
            "path": job["job_definition"]["path"],
            "ref": entry_ref,
            "commit": None,
        }

    return edit


def test_a_stages_ci_job_is_admitted_by_a_protected_tag_only_by_an_entry_of_the_runs_allowed_definitions() -> None:
    message = (
        "a stage's CI job is admitted by a protected tag only by an entry of the run's allowed pipeline definitions"
    )
    _, predicate = statement_parts(DEPLOYED)
    listed = predicate["settings"]["allowed_pipeline_definitions"][0]["ref"]
    _read(_admitting_by_a_protected_tag(listed))
    _refused(_admitting_by_a_protected_tag("refs/heads/release"), message)
    _refused(_admitting_by_a_protected_tag("refs/heads/main"), message, BUILD)


def _no_unit(ending: str, stages_never_accepted: list[str | None] | None = None) -> Edit:
    """The run holds no unit and ends as ``ending``; each expected stage is never accepted, by default with no unit."""

    def edit(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        subjects.clear()
        reading = (
            None
            if ending == "closed"
            else {"state": "not_read", "not_read_because": "ci_system_not_asked", "attempt": None, "read_at": None}
        )
        reason = "completed" if ending == "closed" else "idle"
        predicate["run"].update(
            units=[], run_started_by=None, ending=ending, ending_reason=reason, latest_attempt_as_read=reading
        )
        predicate["units"] = []
        units = stages_never_accepted if stages_never_accepted is not None else [None]
        predicate["gaps"]["stages_never_accepted"] = [
            {"unit": unit, "stage": stage} for unit in units for stage in predicate["settings"]["expected_stages"]
        ]

    return edit


@pytest.mark.parametrize("ending", ["closed", "abandoned"])
def test_a_run_however_it_ended_may_hold_no_unit(ending: str) -> None:
    statement = _read(_no_unit(ending))
    assert statement.predicate.run.units == [] and statement.subject == []
    assert {gap.unit for gap in statement.predicate.gaps.stages_never_accepted} == {None}


def test_a_run_that_holds_no_unit_names_each_expected_stage_never_accepted_once_with_no_unit() -> None:
    rule = "stages_never_accepted names exactly the expected stages of each unit that accepted no record, and for a run"
    _refused(_no_unit("closed", []), rule)
    _refused(_no_unit("closed", ["root"]), "gaps name units of the run")

    def one_left_out(subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        _no_unit("closed")(subjects, predicate)
        predicate["gaps"]["stages_never_accepted"].pop()

    _refused(one_left_out, rule)


def test_a_stage_never_accepted_names_no_unit_only_when_the_run_holds_none() -> None:
    def no_unit_beside_a_unit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["gaps"]["stages_never_accepted"].insert(0, {"unit": None, "stage": "post_verify"})

    _refused(no_unit_beside_a_unit, "stages_never_accepted names exactly the expected stages")


def test_a_refused_record_names_a_unit_in_a_run_whose_upload_tokens_name_one() -> None:
    refused = {
        "unit": None,
        "stage": "plan",
        "digest": OTHER,
        "reason": "record_not_accepted",
        "contract_version": CONTRACT_VERSION,
    }
    _refused(
        lambda _s, p: p["gaps"].update(refused_records=[refused]),
        "every upload token of an iac_change run names a unit, so every record the server refused names one",
    )
    _read(lambda _s, p: p["gaps"].update(refused_records=[{**refused, "stage": "pre_deploy"}]), IMAGE_DEPLOY)


def test_a_run_names_no_contract_version_of_its_own_and_each_accepted_record_names_one() -> None:
    _refused(lambda _s, p: p["run"].update(contract_version=CONTRACT_VERSION), "Extra inputs are not permitted")
    _refused(lambda _s, p: p["units"][0]["stages"][0]["accepted_records"][0].pop("contract_version"), "Field required")
    statement = _read(lambda _s, _p: None)
    assert {
        record.contract_version
        for unit in statement.predicate.units
        for stage in unit.stages
        for record in (stage.accepted_records)
    } == {CONTRACT_VERSION}


def _excluded(reason: str, text_digest: str | None) -> Edit:
    excluded = {"id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "reason": reason, "reason_text_digest": text_digest}
    return lambda _s, p: p["settings"].update(excluded_assertions=[{**excluded, "ends_at": None}])


def test_an_excluded_assertion_names_the_policy_as_its_reason_and_the_digest_of_its_words() -> None:
    words = "Not used in this environment until the database moves."
    statement = _read(_excluded("excluded_by_policy", digest_of(words)))
    assert statement.predicate.settings.excluded_assertions[0].reason_text_digest == digest(canonical_bytes(words))
    _read(_excluded("excluded_by_policy", None))
    _refused(_excluded("not_in_scope", None), "Input should be 'excluded_by_policy' or 'outside_the_activity'")


def test_an_assertion_outside_the_activity_is_excluded_with_no_reason_text_and_no_end() -> None:
    _read(_excluded("outside_the_activity", None))
    message = "an assertion excluded because it is outside the run's activity has no reason text and no end date"
    _refused(_excluded("outside_the_activity", digest_of("words")), message)
    excluded = {"id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC", "reason": "outside_the_activity"}
    with_an_end: Edit = lambda _s, p: p["settings"].update(  # noqa: E731
        excluded_assertions=[{**excluded, "reason_text_digest": None, "ends_at": "2026-12-01T00:00:00Z"}]
    )
    _refused(with_an_end, message)


def _retention(days: int, citation: str | None, extra_days: int = 0) -> Edit:
    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        retention = predicate["retention"]
        ends_at = days_after(predicate["run"]["ended_at"], retention["floor_days"] + days + extra_days)
        retention.update(extension_days=days, extension_citation=citation, ends_at=ends_at)

    return edit


def test_a_runs_records_are_kept_floor_days_and_extension_days_whole_days_after_it_ended() -> None:
    rule = "a run's records are kept until floor_days and extension_days whole days after the run ended"
    _read(_retention(30, "The longer retention of a production environment"))
    _read(_retention(0, None))
    _refused(_retention(0, None, extra_days=1), rule)
    _refused(_retention(30, "The longer retention of a production environment", extra_days=-30), rule)

    def a_millisecond_late(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["retention"]["ends_at"] = days_after(predicate["run"]["ended_at"], 365).replace(".000Z", ".001Z")

    _refused(a_millisecond_late, rule)


def test_a_retention_names_the_rule_that_extends_it_exactly_when_it_is_extended() -> None:
    rule = "a retention names the rule that extends it exactly when extension_days is not 0"
    _refused(_retention(30, None), rule)
    _refused(_retention(0, "The longer retention of a production environment"), rule)
    _refused(_retention(-1, None), "Input should be greater than or equal to 0")


GRYPE_DATABASE = {
    "tool": "grype",
    "database": "vulnerability_database",
    "declared_by": "iltero",
    "registry": "https://grype.anchore.io/databases/v6/latest.json",
    "published_at": "https://grype.anchore.io/databases/v6/latest.json",
    "digest": "sha256:" + "2" * 64,
    "size_bytes": 1024,
    "manifest_digest": None,
    "schema_version": "v6.1.4",
    "built": "2026-11-25T04:12:31Z",
}
TRIVY_DATABASE = {
    **GRYPE_DATABASE,
    "tool": "trivy",
    "declared_by": "organization",
    "registry": "mirror.gcr.io/aquasec/trivy-db",
    "published_at": "ghcr.io/aquasecurity/trivy-db",
    "manifest_digest": "sha256:a1aef27236264230c723d42427b7a39adc70525fe5d2e69aabe6349309b1fdb7",
}


def _limit(days: int, source: str = "server_default", version: str | None = None) -> dict[str, Any]:
    return {"days": days, "source": source, "policy_version": version}


def _vulnerability_settings(
    databases: list[dict[str, Any]], days: int | dict[str, Any] | None, pin: str | None = OTHER
) -> Edit:
    limit = _limit(days) if isinstance(days, int) else days

    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["settings"].update(
            vulnerability_databases=databases, vulnerability_database_age_limit=limit, scanner_pin_digest=pin
        )

    return edit


BUILD = "image/tracked_run_build.json"


@pytest.mark.parametrize("name", [IMAGE_SCAN, RUNTIME_CHECK, BUILD])
def test_the_settings_of_a_run_with_no_pre_deploy_approval_say_nothing_of_an_approval_by_an_author(name: str) -> None:
    assert _read(lambda _s, _p: None, name).predicate.settings.change_author_approvals is None
    _refused(
        lambda _s, p: p["settings"].update(change_author_approvals="not_counted"),
        "say nothing of approvals by an author of the change",
        name,
    )


def test_a_build_runs_settings_name_vulnerability_databases_with_their_age_limit_and_the_scanner_pin() -> None:
    settings = _read(_vulnerability_settings([GRYPE_DATABASE, TRIVY_DATABASE], 7), BUILD).predicate.settings
    assert [database.tool for database in settings.vulnerability_databases] == ["grype", "trivy"]
    assert settings.vulnerability_database_age_limit == VulnerabilityDatabaseAgeLimit.model_validate(_limit(7))


@pytest.mark.parametrize(("databases", "days"), [([GRYPE_DATABASE], None), ([], 7)], ids=["no limit", "no database"])
def test_a_build_runs_settings_name_vulnerability_databases_exactly_when_they_name_an_age_limit(
    databases: list[dict[str, Any]], days: int | None
) -> None:
    _refused(
        _vulnerability_settings(databases, days),
        "name the vulnerability databases its scans are measured against exactly when they name the age limit",
        BUILD,
    )


def test_a_build_runs_settings_that_name_vulnerability_databases_name_the_scanner_pin() -> None:
    _refused(_vulnerability_settings([GRYPE_DATABASE], 7, None), "name the scanner pin too", BUILD)


def test_an_image_deploys_settings_name_the_age_limit_alone() -> None:
    settings = _read(_vulnerability_settings([], 7, None), IMAGE_DEPLOY).predicate.settings
    limit = settings.vulnerability_database_age_limit
    assert settings.vulnerability_databases == [] and limit is not None and limit.days == 7
    _refused(
        _vulnerability_settings([GRYPE_DATABASE], 7),
        "an image_deploy run name no vulnerability database: the run downloads none",
        IMAGE_DEPLOY,
    )


def test_an_iac_runs_settings_name_no_vulnerability_database_and_no_age_limit() -> None:
    _refused(_vulnerability_settings([GRYPE_DATABASE], 7), "name no vulnerability database: the run downloads none")
    _refused(_vulnerability_settings([], 7), "name no vulnerability database age limit")


def test_settings_name_each_scanners_database_of_each_role_once_sorted() -> None:
    message = "name each scanner's database of each role once, sorted by scanner and role"
    _refused(_vulnerability_settings([TRIVY_DATABASE, GRYPE_DATABASE], 7), message, BUILD)
    _refused(_vulnerability_settings([GRYPE_DATABASE, GRYPE_DATABASE], 7), message, BUILD)


def test_a_served_database_is_one_its_scanner_matches_against() -> None:
    _refused(
        _vulnerability_settings([{**GRYPE_DATABASE, "database": "java_database"}], 7),
        "Grype has no Java database",
        BUILD,
    )


def test_an_age_limit_names_its_policy_version_exactly_when_a_policy_set_it() -> None:
    message = "names its policy version exactly when a policy set it"
    databases = [GRYPE_DATABASE, TRIVY_DATABASE]
    _refused(_vulnerability_settings(databases, _limit(7, version="v3")), message, BUILD)
    _refused(_vulnerability_settings(databases, _limit(7, "build_policy")), message, BUILD)
    assert _read(_vulnerability_settings(databases, _limit(7, "build_policy", "v3")), BUILD)


def test_an_age_limit_is_set_by_the_build_policy_only_for_a_build_and_the_environments_only_for_a_deploy() -> None:
    message = "by the build policy for a run of no environment, or by the environment's policy"
    databases = [GRYPE_DATABASE, TRIVY_DATABASE]
    _refused(_vulnerability_settings(databases, _limit(7, "environment_policy", "v3")), message, BUILD)
    _refused(_vulnerability_settings([], _limit(7, "build_policy", "v3"), None), message, IMAGE_DEPLOY)
    assert _read(_vulnerability_settings([], _limit(7, "environment_policy", "v3"), None), IMAGE_DEPLOY)


def test_an_age_limit_is_at_most_30_days() -> None:
    _refused(_vulnerability_settings([GRYPE_DATABASE, TRIVY_DATABASE], 31), "less than or equal to 30", BUILD)


def test_a_served_database_was_published_at_one_of_its_publishers_locations() -> None:
    elsewhere = {**GRYPE_DATABASE, "published_at": "https://mirror.example/db"}
    _refused(_vulnerability_settings([elsewhere], 7), "one of the publisher locations this contract lists", BUILD)


REPLACES = {"digest": OTHER, "key_id": "dev-server-signing-key", "reason": "signing_key_revoked"}


def test_a_statement_that_replaces_another_names_when_it_was_reissued() -> None:
    statement = _read(lambda _s, p: p.update(replaces=REPLACES, reissued_at="2026-11-27T12:00:00Z"))
    replaces = statement.predicate.replaces
    assert replaces is not None and (replaces.digest, replaces.reason) == (OTHER, "signing_key_revoked")
    assert statement.predicate.reissued_at == "2026-11-27T12:00:00Z"


@pytest.mark.parametrize(
    ("replaces", "reissued_at"),
    [(REPLACES, None), (None, "2026-11-27T12:00:00Z")],
    ids=["replaces with no re-issue time", "a re-issue time with nothing replaced"],
)
def test_a_statement_names_its_reissue_time_exactly_when_it_replaces_another(
    replaces: dict[str, str] | None, reissued_at: str | None
) -> None:
    _refused(
        lambda _s, p: p.update(replaces=replaces, reissued_at=reissued_at),
        "a run statement names its re-issue time exactly when it replaces another",
    )


def test_a_run_statement_is_reissued_only_because_its_signing_key_was_revoked() -> None:
    _refused(
        lambda _s, p: p.update(replaces={**REPLACES, "reason": "rebuilt"}, reissued_at="2026-11-27T12:00:00Z"),
        "Input should be 'signing_key_revoked'",
    )


@pytest.mark.parametrize(("field", "value"), [("digest", "sha256:short"), ("key_id", "Not A Key")])
def test_the_statement_a_reissue_replaces_is_named_by_a_digest_and_a_key_id(field: str, value: str) -> None:
    replaces = {**REPLACES, field: value}
    _refused(
        lambda _s, p: p.update(replaces=replaces, reissued_at="2026-11-27T12:00:00Z"), "String should match pattern"
    )


SETTING = "exceptions_approved_by_the_run_starter"


def _setting(value: str | None) -> Edit:
    return lambda _s, p: p["settings"].update({SETTING: value})


@pytest.mark.parametrize("value", ["recorded", "refused"])
def test_a_run_that_applies_served_exceptions_says_whether_it_records_or_refuses_those_the_run_starter_approved(
    value: str,
) -> None:
    for name in (DEPLOYED, IMAGE_DEPLOY):
        assert getattr(_read(_setting(value), name).predicate.settings, SETTING) == value


@pytest.mark.parametrize("name", [DEPLOYED, IMAGE_DEPLOY])
def test_a_run_that_applies_served_exceptions_cannot_leave_out_what_to_do_with_the_run_starters_approvals(
    name: str,
) -> None:
    _refused(_setting(None), "say whether exceptions approved by the run's starter are recorded or refused", name)


def test_a_run_that_applies_no_served_exception_names_nothing_of_the_run_starters_approvals() -> None:
    assert getattr(_read(_setting(None), BUILD).predicate.settings, SETTING) is None
    _refused(_setting("recorded"), "say nothing of exceptions approved by the run's starter", BUILD)


def test_a_setting_for_the_run_starters_approvals_other_than_recorded_or_refused_is_refused() -> None:
    _refused(_setting("served"), "Input should be 'recorded' or 'refused'")


ADVISORY = "checks_enforced_in_advisory_mode"
ACCEPTANCE_CHECKS = [
    "ILT.IMAGE.CHANGE.BUILD.BUILT_IN_A_TRACKED_RUN",
    "ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ALLOWED",
]


def _lists(checks: list[str], *, excluding: list[str] | None = None) -> Edit:
    def edit(_s: list[dict[str, Any]], p: dict[str, Any]) -> None:
        p["settings"][ADVISORY] = checks
        p["settings"]["excluded_assertions"] = [
            {"id": each, "reason": "excluded_by_policy", "reason_text_digest": None, "ends_at": None}
            for each in excluding or []
        ]

    return edit


def test_settings_list_every_check_the_activity_always_enforces_in_advisory_mode() -> None:
    always = statement_parts(DEPLOYED)[1]["settings"][ADVISORY]
    assert len(always) > 1
    _refused(_lists(always[1:]), f"list every check the activity always enforces in advisory mode, and {always[0]}")
    _refused(_lists([]), "list every check the activity always enforces in advisory mode")


def test_settings_list_the_checks_enforced_in_advisory_mode_sorted_and_each_once() -> None:
    always = statement_parts(DEPLOYED)[1]["settings"][ADVISORY]
    _refused(_lists(always[::-1]), "each check enforced in advisory mode once, sorted by id")
    _refused(_lists([always[0], *always]), "each check enforced in advisory mode once, sorted by id")
    _refused(_lists(ACCEPTANCE_CHECKS[::-1]), "each check enforced in advisory mode once, sorted by id", IMAGE_DEPLOY)


def test_settings_list_no_check_they_exclude_from_the_run() -> None:
    always = statement_parts(DEPLOYED)[1]["settings"][ADVISORY]
    chosen = "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"
    _refused(
        _lists(sorted([*always, chosen]), excluding=[chosen]), f"only checks the run requires, and {chosen} is excluded"
    )
    assert _read(_lists(sorted([*always, chosen]))).predicate.settings.checks_enforced_in_advisory_mode == sorted(
        [*always, chosen]
    )


def test_an_administrator_enforces_the_acceptance_checks_of_an_image_deploy_in_advisory_mode() -> None:
    assert statement_parts(IMAGE_DEPLOY)[1]["settings"][ADVISORY] == []
    settings = _read(_lists(ACCEPTANCE_CHECKS), IMAGE_DEPLOY).predicate.settings
    assert settings.checks_enforced_in_advisory_mode == ACCEPTANCE_CHECKS


def test_a_run_names_whether_its_environment_is_production_exactly_when_it_names_an_environment() -> None:
    message = "names whether its environment is production exactly when it names an environment"
    _refused(lambda _s, p: p["run"].update(production=None), message)
    _refused(lambda _s, p: p["run"].update(environment=None), message, RUNTIME_CHECK)
    _refused(lambda _s, p: p["run"].update(production=True), message, IMAGE_SCAN)
    assert _read(lambda _s, _p: None).predicate.run.production is True
    assert _read(lambda _s, _p: None, IMAGE_SCAN).predicate.run.production is None


def test_a_run_statement_may_name_the_run_list_the_server_had_cut() -> None:
    reference = {"period_start": "2026-10-01T00:00:00Z", "content_digest": OTHER}
    assert _read(lambda _s, p: p.update(latest_run_list=reference)).predicate.latest_run_list is not None
    assert _read(lambda _s, _p: None).predicate.latest_run_list is None


def _naming(reference: dict[str, Any]) -> Edit:
    def edit(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        predicate["latest_run_list"] = reference

    return edit


def test_the_run_list_a_statement_names_is_a_month_and_a_digest() -> None:
    for reference in (
        {"period_start": "2026-10-02T00:00:00Z", "content_digest": OTHER},
        {"period_start": "2026-10-01T00:00:00.5Z", "content_digest": OTHER},
        {"period_start": "2026-10-01T00:00:00Z", "content_digest": "x"},
        {"period_start": "2026-10-01T00:00:00Z"},
    ):
        with pytest.raises(ValidationError):
            _read(_naming(reference))


def test_an_attempt_starter_outside_its_ci_systems_namespace_is_refused() -> None:
    iltero_user = {"provider": "iltero_user_id", "id": "3f2a1b4c-5d6e-4f70-8a9b-1c2d3e4f5a6b", "account_kind": "user"}
    iltero_user_starter = {"outcome": "named", "account": iltero_user}

    def outside(_subjects: list[dict[str, Any]], predicate: dict[str, Any]) -> None:
        for stage in predicate["units"][0]["stages"]:
            stage["ci_job"]["attempt_started_by"] = iltero_user_starter

    _refused(
        outside, "a CI job names who started its attempt by an account of its CI system: github for github_actions"
    )
