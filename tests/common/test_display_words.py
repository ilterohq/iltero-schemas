"""The display words file ships with the package under its digest, is read as strict JSON, and gives the sentence of
each verification result."""

from __future__ import annotations

import base64
import hashlib
from typing import get_args

import pytest

from iltero_schemas.audit_package.period_report_gaps import NOT_ASSIGNED, PERIOD_REPORT_GAPS
from iltero_schemas.canonical import digest
from iltero_schemas.display import (
    DISPLAY_WORDS,
    DISPLAY_WORDS_BYTES,
    DISPLAY_WORDS_DIGEST,
    read_display_words,
    render,
    result_sentence,
)
from iltero_schemas.display.complete import completeness_problems
from iltero_schemas.distribution import record_digest
from iltero_schemas.models.common.assertion_origin import AssertionOrigin
from iltero_schemas.models.common.evidence_status import EvidenceStatus
from tests.conftest import ROOT

WORDS_FILE = ROOT / "src" / "iltero_schemas" / "display" / "words.json"


def test_the_shipped_words_are_the_file_in_the_package_under_its_digest() -> None:
    assert WORDS_FILE.read_bytes() == DISPLAY_WORDS_BYTES
    assert DISPLAY_WORDS_DIGEST == digest(DISPLAY_WORDS_BYTES)
    assert read_display_words(DISPLAY_WORDS_BYTES) == DISPLAY_WORDS


def test_the_words_file_is_one_of_the_package_files_the_contract_digest_covers() -> None:
    file_hash = base64.urlsafe_b64encode(hashlib.sha256(DISPLAY_WORDS_BYTES).digest()).rstrip(b"=").decode("ascii")
    listed = f"iltero_schemas/__init__.py,sha256=x,1\niltero_schemas/display/words.json,sha256={file_hash},1\n"
    assert record_digest(listed) != record_digest("iltero_schemas/__init__.py,sha256=x,1\n")


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b'{"kind": "DisplayWords", "kind": "DisplayWords"}', "the display words file names each key once"),
        (b"\xef\xbb\xbf{}", "the display words file is a JSON document in UTF-8, with no byte order mark"),
        (b'{"apiVersion": NaN}', "the display words file holds no NaN: it is plain JSON"),
    ],
    ids=["a_key_twice", "a_byte_order_mark", "a_constant"],
)
def test_the_words_file_is_read_as_strict_json(data: bytes, message: str) -> None:
    with pytest.raises(ValueError, match=f"^{message}$"):
        read_display_words(data)


def test_a_result_the_property_lists_reads_its_own_sentence() -> None:
    sentence = result_sentence(DISPLAY_WORDS, "integrity", "failed", "refused_by_server")
    assert sentence.text == "The run statement says the server refused this record."


def test_a_result_with_no_reason_reads_its_own_sentence() -> None:
    sentence = result_sentence(DISPLAY_WORDS, "deployment_coverage", "not_assessed", None)
    assert sentence.text.startswith("One record cannot show deployments")


def test_a_result_the_words_do_not_give_is_refused() -> None:
    with pytest.raises(
        ValueError, match="^the display words give integrity no result in state failed with reason stray$"
    ):
        result_sentence(DISPLAY_WORDS, "integrity", "failed", "stray")


def test_a_property_the_words_do_not_give_is_refused() -> None:
    with pytest.raises(ValueError, match="^the display words give no property named stray$"):
        result_sentence(DISPLAY_WORDS, "stray", "failed", None)


def test_the_audit_package_words_say_what_verifying_checks_and_what_it_does_not_show() -> None:
    words = DISPLAY_WORDS.audit_package
    assert "signed by a key trusted for audit packages" in words.checks.text
    assert (
        "A run or record holds only where its own lines report no problem and, for a record, its run holds."
        in words.checks.text
    )
    assert "its run statement names the package's server and organization" in words.checks.text
    assert any("is the server's word" in sentence.text for sentence in words.does_not_show)
    assert not any("name none" in sentence.text for sentence in words.does_not_show)
    assert any("never establishes compliance with a framework" in sentence.text for sentence in words.does_not_show)
    assert not any("organization's storage" in sentence.text for sentence in words.does_not_show)


def test_the_words_of_a_record_whose_cited_files_are_missing_name_the_files_and_say_nothing_of_where_they_are() -> None:
    words = DISPLAY_WORDS.audit_package.record_without_its_cited_files
    assert words.placeholders == ["files", "record_verify_command", "unit"]
    line = render(words, {"unit": "root", "files": "a sha256:ab 7", "record_verify_command": "verify"})
    assert "has no trust level and no properties" in line and "does not say where they are" in line
    assert not any(word in line.lower() for word in ("confirm", "verified"))


def test_the_words_of_a_record_that_differs_and_whose_cited_files_are_missing_follow_its_differences() -> None:
    words = DISPLAY_WORDS.audit_package.record_that_differs_without_its_cited_files
    assert words.placeholders == DISPLAY_WORDS.audit_package.record_without_its_cited_files.placeholders
    line = render(words, {"unit": "root", "files": "a sha256:ab 7", "record_verify_command": "verify"})
    assert "differs from its run statement in the ways listed before this sentence" in line
    assert "in nothing" not in line and "has no trust level and no properties" in line


def test_a_replaced_audit_package_is_the_servers_statement_and_is_said_not_to_have_been_compared() -> None:
    values = {"replaced_digest": "sha256:ab", "replaced_key_id": "key-1"}
    for reason, sentence in DISPLAY_WORDS.audit_package.replaced_package.items():
        line = render(sentence, values)
        assert "The server states that this audit package replaces" in line, reason
        assert "compare the two packages" in line and "sha256:ab" in line and "key-1" in line, reason


def test_the_audit_package_words_for_a_package_with_no_run_and_for_a_file_of_the_server() -> None:
    words = DISPLAY_WORDS.audit_package
    assert words.no_run.text == "the audit package holds no run"
    assert words.server_file.text == "a file the server added; verify checks its digest and size only"


def test_the_words_give_each_origin_an_assertion_may_have_a_label_and_a_sentence() -> None:
    assert set(DISPLAY_WORDS.assertion_origins) == set(get_args(AssertionOrigin))
    served = DISPLAY_WORDS.assertion_origins["iltero_namespace_served"].sentence.text
    assert "Iltero's namespace" in served and "served by the server that opened the run" in served
    assert "Iltero Platform" not in " ".join(word.sentence.text for word in DISPLAY_WORDS.assertion_origins.values())


def test_a_words_file_with_an_origin_missing_or_extra_is_not_complete() -> None:
    missing = DISPLAY_WORDS.model_copy(
        update={"assertion_origins": {k: v for k, v in DISPLAY_WORDS.assertion_origins.items() if k != "organization"}}
    )
    assert "assertion_origins has no entry for organization" in completeness_problems(missing)
    extra = DISPLAY_WORDS.model_copy(
        update={
            "assertion_origins": {**DISPLAY_WORDS.assertion_origins, "stray": DISPLAY_WORDS.assertion_origins["iltero"]}
        }
    )
    assert "assertion_origins has an entry for stray, which the contract does not define" in completeness_problems(
        extra
    )


def test_the_bundle_signature_sentence_says_the_signature_does_not_show_who_wrote_each_assertion() -> None:
    sentence = result_sentence(DISPLAY_WORDS, "bundle_signature", "verified", "bundle_signature_checked")
    assert "shows which key served the bundle, not who wrote each assertion" in sentence.text


def test_every_sentence_of_a_state_the_server_read_names_when_it_read_the_attempt() -> None:
    states = DISPLAY_WORDS.latest_attempt_states
    assert {state: entry.placeholders for state, entry in states.items() if state != "not_read"} == {
        state: ["read_at"] for state in states if state != "not_read"
    }
    assert states["not_read"].placeholders == []
    assert render(states["failed"], {"read_at": "2026-11-26T08:00:00.000Z"}).startswith(
        "At 2026-11-26T08:00:00.000Z, the server read that the latest attempt"
    )


def test_every_evidence_status_has_a_word() -> None:
    statuses = set(get_args(EvidenceStatus.model_fields["value"].annotation))
    assert statuses == {"whole", "has_gaps"}
    assert set(DISPLAY_WORDS.evidence_statuses) == statuses


def test_period_report_gaps_have_one_sentence_each() -> None:
    gaps = DISPLAY_WORDS.period_report.gaps
    assert list(gaps) == list(PERIOD_REPORT_GAPS)
    assert len(PERIOD_REPORT_GAPS) == 10
    assert all(sentence.placeholders == ["count"] for sentence in gaps.values())
    assert render(gaps["months_not_checked"], {"count": "2"}).endswith(": 2.")


def test_a_record_with_no_trust_level_reads_the_not_assigned_word() -> None:
    assert NOT_ASSIGNED == "not_assigned"
    assert DISPLAY_WORDS.period_report.not_assigned.word == "No trust level"
    assert NOT_ASSIGNED not in DISPLAY_WORDS.trust_levels


def test_the_period_report_names_its_placeholders_and_does_not_show_what_it_cannot() -> None:
    report = DISPLAY_WORDS.period_report
    assert report.heading.placeholders == ["period_end", "period_start", "server"]
    assert report.summary.placeholders == ["records_in_package", "records_read", "runs"]
    assert report.exceptions_used.placeholders == ["count"] == report.project_exceptions_files.placeholders
    assert len(report.does_not_show) == 7
    assert "never establishes compliance with a framework" in report.does_not_show[0].text
    assert "uploads that conflicted with a counted record, are not compared" in report.does_not_show[6].text
    assert "only the first reason that applies" in report.does_not_show[6].text


def test_files_given_beside_a_package_that_no_record_cites_are_named_and_given_files_count_as_held() -> None:
    package = DISPLAY_WORDS.audit_package
    assert package.given_files_not_used.placeholders == ["files"]
    assert package.given_files_not_used_count.placeholders == ["count"]
    assert "among the files given beside it" in package.record_with_its_cited_files.text
    for words in (package.record_without_its_cited_files, package.record_that_differs_without_its_cited_files):
        assert "not in the package or given beside it: {files}" in words.text
        assert "Give them beside the package" in words.text
    assert "neither in the package nor given beside it" in package.does_not_show[2].text


def test_the_words_of_the_unit_records_reasons_tell_the_reader_what_to_give_and_what_went_wrong() -> None:
    reasons = DISPLAY_WORDS.trust_levels["self_attested"].reasons
    assert "Give the verifier the records listed" in reasons["other_records_not_given"].text
    assert "its properties show what the record claims until those records are compared" in (
        reasons["other_records_not_given"].text
    )
    assert "so a record of such a unit stays self-attested" in reasons["other_records_not_given"].text
    assert "was not held in the package or given beside it, or was left unread" in (
        reasons["other_records_not_given"].text
    )
    assert "is not that record, so it was not compared" in reasons["other_record_wrong_file"].text
    for reason in ("other_records_not_given", "records_of_the_unit_disagree", "other_record_wrong_file"):
        assert "held in the package or given beside it" in reasons[reason].text


def test_the_audit_package_words_say_what_a_policy_enforced_record_needs_of_its_other_records() -> None:
    sentence = DISPLAY_WORDS.audit_package.does_not_show[6].text
    assert "A package holds each unit's subject record and may hold its other accepted records." in sentence
    assert "policy-enforced only when every one is in the package or given beside it" in sentence
    assert "no disagreement between it and another of them fails it" in sentence
    assert (
        "a disagreement between two other records, or a replaced record that differs, is listed without failing it"
        in (sentence)
    )
    assert "The files another accepted record cites are not checked" in sentence
    assert "a file in a run's folder that none cites is a problem of the run" in sentence


def test_the_words_for_a_record_without_its_cited_files_say_verifying_it_alone_does_not_compare_unit_records() -> None:
    for sentence in (
        DISPLAY_WORDS.audit_package.record_without_its_cited_files,
        DISPLAY_WORDS.audit_package.record_that_differs_without_its_cited_files,
    ):
        assert "Give them beside the package to finish the check." in sentence.text
        assert "but not the comparison with the unit's other records that the package requires" in sentence.text
        assert sorted(sentence.placeholders) == ["files", "record_verify_command", "unit"]
