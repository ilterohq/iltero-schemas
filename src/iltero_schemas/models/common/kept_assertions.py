"""The documents of the rules an event evaluated, among the files the stage kept: an assertion's document, or for a rule
written by hand in Rego, the policy entry that declares its assertion, stage and target."""

from __future__ import annotations

from pydantic import ValidationError

from iltero_schemas.models.common.assertion import Target, TechnicalAssertion
from iltero_schemas.models.common.event import AssuranceEvent
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.models.common.policy_source import PolicyEntry
from iltero_schemas.models.iac.scanner_report_evidence import digest_or_none

__all__ = ["ASSERTION_NOT_GIVEN", "kept_assertion", "kept_policy_entry", "kept_target"]

# What a reader lists for an event whose assertion document the stage's kept files do not give.
ASSERTION_NOT_GIVEN = "names an assertion document that is not given"


def kept_assertion(event: AssuranceEvent, files: KeptFiles) -> TechnicalAssertion | None:
    """The document ``event`` names, when it is given and is the assertion it names."""
    document = files.assertions.get(event.assertion.digest)
    try:
        assertion = TechnicalAssertion.model_validate(document)
    except ValidationError:
        return None
    if digest_or_none(document) != event.assertion.digest:
        return None
    if (assertion.metadata.id, assertion.metadata.version) != (event.assertion.id, event.assertion.version):
        return None
    return assertion


def kept_policy_entry(event: AssuranceEvent, files: KeptFiles) -> PolicyEntry | None:
    """The policy entry of the rule written by hand in Rego (``custom_rego``) that ``event`` evaluated, when it is
    given and is the entry of the same assertion, version and stage."""
    document = files.assertions.get(event.assertion.digest)
    try:
        entry = PolicyEntry.model_validate(document)
    except ValidationError:
        return None
    if digest_or_none(document) != event.assertion.digest:
        return None
    if (entry.assertion.id, entry.assertion.version, entry.stage) != (
        event.assertion.id,
        event.assertion.version,
        event.evaluation.stage,
    ):
        return None
    return entry


def kept_target(event: AssuranceEvent, files: KeptFiles) -> Target | None:
    """The target of the rule ``event`` evaluated, from the document it names when that is given and is the rule it
    names: an assertion's, or for a rule written by hand in Rego (``custom_rego``), the policy entry of the same
    assertion, version and stage."""
    if event.provenance.assertion_source != "custom_rego":
        assertion = kept_assertion(event, files)
        return assertion.spec.target if assertion is not None else None
    entry = kept_policy_entry(event, files)
    return entry.target if entry is not None else None
