"""The rules the display words follow: the server is "the server", Iltero is named only as the holder of a signing key,
a local run says the CLI opened it, no sentence offers a paid feature, the compliance sentence is always shown, and
``policy_enforced`` says the server accepted the record, never that the change passed."""

from __future__ import annotations

import re
from collections.abc import Iterator
from typing import Any, get_args

import pytest

from iltero_schemas.display import DISPLAY_WORDS, render
from iltero_schemas.models.common.display_text import Word
from iltero_schemas.models.common.kept_file_storage import KeptFileStorageProblem

COMPLIANCE = "A record says what was checked and how it came out; it never establishes compliance with a framework."
LOCAL_RUN = "opened by the CLI, not by a server"


def _texts(node: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Every sentence, word and label of the file, by its path."""
    if isinstance(node, dict):
        if set(node) == {"text", "placeholders"}:
            yield path, node["text"]
            return
        for key, value in node.items():
            if key not in {"apiVersion", "kind", "tone", "icon", "placeholders", "state", "reason", "group"}:
                yield from _texts(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _texts(value, f"{path}/{index}")
    elif isinstance(node, str):
        yield path, node


DUMPED = DISPLAY_WORDS.model_dump(mode="json", by_alias=True)
TEXTS = dict(_texts(DUMPED))


def _sentence_paths(node: Any, path: str = "") -> Iterator[str]:
    """The path of every sentence of the file: each entry with its text and placeholders."""
    if isinstance(node, dict):
        if set(node) == {"text", "placeholders"}:
            yield path
            return
        for key, value in node.items():
            yield from _sentence_paths(value, f"{path}/{key}")
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _sentence_paths(value, f"{path}/{index}")


SENTENCE_PATHS = list(_sentence_paths(DUMPED))
# The two lines of an audit package report printed after a name or a path, which are phrases and not sentences.
REPORT_LINES = {"/audit_package/no_run", "/audit_package/server_file"}


def test_the_file_holds_text() -> None:
    assert len(TEXTS) > 200


@pytest.mark.parametrize("path", sorted(TEXTS))
def test_no_text_names_the_server_by_the_product_name(path: str) -> None:
    assert "Iltero Platform" not in TEXTS[path], path
    assert "the platform" not in TEXTS[path].lower(), path


# The program that ran a scan is named, which does not vouch for its report.
PROGRAM_NAME = "the Iltero CLI"
# The notes of kept files not proven that name Iltero: one for no storage and one for each problem of a storage not
# attested.
KEPT_RUN_OPENED_NOTES = (
    "no_storage",
    *(f"not_attested/{problem}" for problem in get_args(KeptFileStorageProblem)),
)


def test_iltero_is_named_only_as_a_key_holder_the_program_that_ran_a_scan_or_the_owner_of_a_namespace() -> None:
    named = sorted(path for path, text in TEXTS.items() if "Iltero" in text.replace(PROGRAM_NAME, ""))
    assert named == sorted(
        [
            # What Iltero cannot show of a run's kept files when their storage is not attested or none is connected.
            *(f"/notes/kept_file_storage_not_attested/{name}" for name in KEPT_RUN_OPENED_NOTES),
            # The two origins that name Iltero's own namespace: whose an assertion is, not who vouches for it.
            "/assertion_origins/iltero/label",
            "/assertion_origins/iltero/sentence",
            "/assertion_origins/iltero_namespace_served/label",
            "/assertion_origins/iltero_namespace_served/sentence",
            "/audit_package/signed_by/iltero",
            "/audit_package/signed_by/operator",
            "/run_list/signed_by/iltero",
            "/run_list/signed_by/operator",
            "/signed_by/iltero",
            "/signed_by/operator",
        ]
    )


def test_a_run_statement_an_operator_signed_names_the_operators_server_and_says_iltero_did_not_sign_it() -> None:
    text = render(
        DISPLAY_WORDS.signed_by["operator"],
        {"operator": "Example Corp", "key_id": "example-1", "operator_file": "trust.json", "trust_data_digest": "d"},
    )
    assert text.startswith("The run statement is signed by Example Corp's server")
    assert text.endswith("Iltero did not sign it.")


def test_a_signer_signs_the_run_statement_never_the_record() -> None:
    for sentence in DISPLAY_WORDS.signed_by.values():
        assert sentence.text.startswith("The run statement is signed by")
        assert "sign this record" not in sentence.text


def test_a_signer_of_an_audit_package_signs_the_package_and_an_operators_key_is_not_iltero_signing() -> None:
    for sentence in DISPLAY_WORDS.audit_package.signed_by.values():
        assert sentence.text.startswith("The audit package is signed by")
    assert DISPLAY_WORDS.audit_package.signed_by["operator"].text.endswith("Iltero did not sign it.")


def test_the_signers_of_an_audit_package_and_of_a_run_statement_take_the_same_placeholders() -> None:
    for listed_in, sentence in DISPLAY_WORDS.signed_by.items():
        assert DISPLAY_WORDS.audit_package.signed_by[listed_in].placeholders == sentence.placeholders


# Whose word a result the record claims rests on.
WHOSE_WORD = re.compile(
    r"\b(only (the record|the pipeline|the project|the job|that server)|[Tt]he record says|[Tt]he pipeline said"
    r"|the record's own word)\b"
)


def test_every_result_the_record_claims_says_whose_word_it_is() -> None:
    claimed = [
        (name, result.reason, result.sentence.text)
        for name, entry in DISPLAY_WORDS.verification_properties.items()
        for result in entry.results
        if result.state == "claimed_by_record"
    ]
    assert len(claimed) > 20
    assert [found for found in claimed if not WHOSE_WORD.search(found[2])] == []


def test_every_sentence_about_a_local_run_says_the_cli_opened_it_not_a_server() -> None:
    local = [DISPLAY_WORDS.trust_levels["self_attested"].reasons["run_opened_locally"]] + [
        result.sentence
        for entry in DISPLAY_WORDS.verification_properties.values()
        for result in entry.results
        if result.reason == "run_opened_locally"
    ]
    assert len(local) > 1
    assert all(LOCAL_RUN in sentence.text for sentence in local)


# Words that would offer a feature of a paid plan.
PAID_FEATURE = re.compile(
    r"\b(paid|subscription|upgrade|control mapping|framework mapping|requirement assessment|period package)",
    re.IGNORECASE,
)


@pytest.mark.parametrize("path", sorted(TEXTS))
def test_no_text_mentions_a_paid_feature(path: str) -> None:
    assert not PAID_FEATURE.search(TEXTS[path]), path


@pytest.mark.parametrize("path", sorted(TEXTS))
def test_no_text_says_owe_or_waiver(path: str) -> None:
    assert not re.search(r"\b(owe|owed|owes|owing|waiver|waivers|waive|waived)\b", TEXTS[path], re.IGNORECASE), path


def test_the_compliance_sentence_is_one_the_report_always_shows() -> None:
    assert DISPLAY_WORDS.always_shown.compliance.text == COMPLIANCE
    assert [path for path, text in TEXTS.items() if text == COMPLIANCE] == ["/always_shown/compliance"]


def test_policy_enforced_says_the_server_accepted_the_record_and_signed_for_it_never_that_the_change_passed() -> None:
    for text in (
        DISPLAY_WORDS.trust_levels["policy_enforced"].reasons["run_statement"].text,
        next(
            result.sentence.text
            for result in DISPLAY_WORDS.verification_properties["integrity"].results
            if (result.state, result.reason) == ("verified", "run_statement")
        ),
    ):
        assert "accepted this record and signed for it" in text
        assert "passed" not in text


def test_the_verdict_words_are_kept_apart_from_the_result_words() -> None:
    results = {entry.word for entry in DISPLAY_WORDS.result_statuses.values()}
    verdicts = {entry.word for entry in DISPLAY_WORDS.verdicts.values()}
    assert DISPLAY_WORDS.verdicts["met"].word == "Checks met"
    assert DISPLAY_WORDS.result_statuses["pass"].word == "Met"
    assert not results & verdicts


def test_a_process_outcome_is_never_a_verdict_or_a_result_status() -> None:
    assert not set(DISPLAY_WORDS.process_outcomes) & (set(DISPLAY_WORDS.verdicts) | set(DISPLAY_WORDS.result_statuses))


def _words() -> Iterator[Word]:
    for section in (
        DISPLAY_WORDS.result_statuses,
        DISPLAY_WORDS.verdicts,
        DISPLAY_WORDS.verification_states,
        DISPLAY_WORDS.process_outcomes,
    ):
        yield from section.values()


def test_one_icon_has_one_plain_mark_everywhere() -> None:
    marks: dict[str, set[str]] = {}
    for word in _words():
        marks.setdefault(word.icon, set()).add(word.plain.removesuffix(f" {word.word}"))
    assert all(len(found) == 1 for found in marks.values()), marks


def test_every_sentence_is_a_full_sentence() -> None:
    assert len(SENTENCE_PATHS) > 200
    for path in set(SENTENCE_PATHS) - REPORT_LINES:
        text = TEXTS[path]
        assert text[0].isupper() and text.endswith("."), path


def test_no_word_or_label_ends_like_a_sentence() -> None:
    labels = [text for path, text in TEXTS.items() if path not in SENTENCE_PATHS]
    assert labels
    assert not [text for text in labels if text.endswith(".")]


VULNERABILITY_NOTES = DISPLAY_WORDS.notes.model_dump(
    include={
        "vulnerability_finding_not_excepted",
        "vulnerability_finding_excepted",
        "vulnerability_database_age",
        "scan_names_another_image",
        "scanner_settings_not_checked",
    }
)
VULNERABILITY_NOTE_TEXTS = dict(_texts(VULNERABILITY_NOTES))
# Words that would judge a database or a limit rather than state it.
JUDGEMENT = re.compile(r"\b(lax|strict|fresh|stale|up to date|current|outdated)\b", re.IGNORECASE)


@pytest.mark.parametrize("path", sorted(VULNERABILITY_NOTE_TEXTS))
def test_no_vulnerability_note_judges_a_database_or_a_limit(path: str) -> None:
    assert not JUDGEMENT.search(VULNERABILITY_NOTE_TEXTS[path]), path


def test_a_finding_line_names_the_finding_its_platform_and_whether_an_exception_covers_it() -> None:
    notes = DISPLAY_WORDS.notes
    key = {"vulnerability_id", "package_name", "installed_version", "platform"}
    assert set(notes.vulnerability_finding_not_excepted.placeholders) == key
    assert set(notes.vulnerability_finding_excepted.placeholders) == key | {"exception", "until"}
    assert notes.vulnerability_finding_not_excepted.text.endswith("not met, no exception covers it.")


def test_the_age_note_names_where_each_limit_came_from_and_the_policy_version_of_a_policy() -> None:
    limits = DISPLAY_WORDS.notes.vulnerability_database_age.limit
    for source in ("build_policy", "environment_policy"):
        assert set(limits[source].placeholders) == {"limit_days", "policy_version"}, source
    for source in ("server_default", "this_run", "source_not_shown"):
        assert limits[source].placeholders == ["limit_days"], source
    assert all(sentence.text.startswith("The age limit, in days, was {limit_days}") for sentence in limits.values())
    assert "no verified run statement that names who set it" in limits["source_not_shown"].text
    assert "the server's default" in limits["server_default"].text
    assert "this run's own setting" in limits["this_run"].text


def test_a_database_from_a_mirror_is_what_the_server_states_not_what_was_shown() -> None:
    mirror = DISPLAY_WORDS.notes.vulnerability_database_age.downloaded_from_a_mirror
    assert "the server states it is the database the publisher published at {published_at}" in mirror.text
    assert "verified" not in mirror.text


def test_the_age_sentence_names_the_oldest_database_and_reads_right_for_one_day() -> None:
    age = DISPLAY_WORDS.notes.vulnerability_database_age.age
    assert set(age.placeholders) == {"age_days", "database"}
    assert "days old" not in render(age, {"database": "Grype vulnerability database", "age_days": "1"})


def test_a_scan_of_another_image_shows_both_digests_and_leaves_the_next_step_to_its_reason() -> None:
    notes = DISPLAY_WORDS.notes.scan_names_another_image
    assert {"scanned_digest", "platform_digest", "platform"} <= set(notes.manifest.placeholders)
    assert {"scanned_configuration_digest", "platform_configuration_digest", "platform"} <= set(
        notes.configuration.placeholders
    )
    reason = DISPLAY_WORDS.status_reasons["unknown"]["scan_names_another_image"].sentence.text
    assert "scan that platform image by its digest" in reason
    assert all("by its digest" not in text for text in (notes.manifest.text, notes.configuration.text))


EXTERNAL_IMAGE_NOTES = (
    "/notes/external_image_not_scanned",
    "/notes/external_image_scanned",
    "/notes/external_image_scan/scan_run",
    "/notes/external_image_scan/scan_age",
    "/notes/external_image_scan/database",
)


@pytest.mark.parametrize("path", EXTERNAL_IMAGE_NOTES)
def test_no_note_of_an_external_image_speaks_of_a_build_policy(path: str) -> None:
    assert "build policy" not in TEXTS[path].lower()


def test_an_acceptance_that_names_no_scan_run_leads_with_the_external_image_and_tells_the_remedy() -> None:
    text = TEXTS["/notes/external_image_not_scanned"]
    assert text.startswith("The deployed image was accepted by its digest in place of an accepted build")
    assert "no scan of it can be read" in text and text.endswith("Run a scan of the accepted image.")
    assert "Deploy an image built by a run the server recorded" not in text


def test_a_scan_shows_what_the_scanners_found_and_never_says_iltero_scanned_or_vouches_for_it() -> None:
    text = TEXTS["/notes/external_image_scanned"]
    assert "A scan shows what the scanners found in that digest on that day, not who built it or from what." in text
    assert "the most recent scan run of this digest that read every platform image without an undecided result" in text
    assert "or the most recent one when none did" in text
    assert "vouch" not in text.lower() and "Iltero scanned" not in text
