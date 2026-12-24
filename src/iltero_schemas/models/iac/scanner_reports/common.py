"""What every scanner's reader shares: one result read from the report, and how the results become observations."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Literal

from pydantic import TypeAdapter, ValidationError

from iltero_schemas.models.common.fields import Address, Identifier
from iltero_schemas.models.common.redaction import is_redaction_marker
from iltero_schemas.models.common.scanners import ILTERO_CLI, RanBy
from iltero_schemas.models.iac.scanner_addresses import resolve
from iltero_schemas.models.iac.scanner_check_mapping import TOOL_DECISIONS, InputKind, RuleId
from iltero_schemas.models.iac.scanner_observations import (
    API_VERSION,
    KIND,
    MAX_EVALUATED_KEYS,
    MAX_RESULTS,
    TOOL_CONFIGURATION_WORDS,
    AccountOrRegionFailure,
    ScannerObservations,
    ScannerResult,
    UnresolvedReason,
    input_kind_of,
)

__all__ = [
    "HIDDEN_NULL_TYPE",
    "HIDDEN_TEXT_TYPE",
    "Read",
    "ReportError",
    "Source",
    "is_hidden_null",
    "kept_as_true_or_false",
    "kept_fields",
    "kept_list",
    "kept_names",
    "kept_number",
    "kept_object",
    "kept_value",
    "observations",
    "unhidden_value",
]


class ReportError(ValueError):
    """A report this reader cannot read as a whole; the message names what is wrong, never a value it holds."""


@dataclass(frozen=True)
class Read:
    """One result as the tool wrote it, before its address is resolved."""

    rule_id: object
    tool_status: object
    input_word: object
    scanner_address: object
    connected_scanner_address: object
    evaluated_keys: object
    suppressed: bool
    # The outcome word of the list the tool put the result in (Checkov's passed, failed and skipped lists), which the
    # result's own word must agree with; None for a tool that keeps no such lists.
    list_outcome: str | None


@dataclass(frozen=True)
class Source:
    """What the observations name besides the results: the report, the plan, and how the tool ran."""

    report_digest: str
    # The digest of the kept plan the report was read against; None for a scanner of the resources as deployed.
    kept_plan_digest: str | None
    rules_digest: str | None
    configuration_digest: str | None
    ran_by: RanBy
    # The input the Iltero CLI gave the tool, which the observations name even when the tool found nothing; None when
    # the pipeline ran it, and the observations name the input kinds their results cover.
    input_kind: InputKind | None

    def __post_init__(self) -> None:
        if (self.ran_by == ILTERO_CLI) != (self.input_kind is not None):
            raise ValueError("a reader is given the input the tool read exactly when the Iltero CLI ran it")


# The type a redaction marker names for a hidden null: the one hidden value a reader reads the same as the value.
HIDDEN_NULL_TYPE = "null"


# The type a redaction marker names for hidden text: the one hidden value a reader counts a result as redacted for.
HIDDEN_TEXT_TYPE = "string"


def is_hidden_null(value: object) -> bool:
    """Whether ``value`` is a hidden null: a redaction marker of type null that says no value was there."""
    return (
        is_redaction_marker(value)
        and isinstance(value, dict)
        and value.get("type") == HIDDEN_NULL_TYPE
        and value.get("present") is False
    )


def _is_hidden_text(value: object) -> bool:
    """Whether ``value`` is a redaction marker that hides text that was there: the only marker that can stand where the
    tool writes text without showing that the tool wrote something else."""
    return (
        is_redaction_marker(value)
        and isinstance(value, dict)
        and value.get("type") == HIDDEN_TEXT_TYPE
        and value.get("present") is True
    )


def unhidden_value(value: object, what: str, expected: str) -> object:
    """``value`` at a place the reader expects ``expected`` (an object, a list or a count): as written, or null for a
    hidden null. ``ReportError`` for any other redaction marker there, whatever its ``present`` says: a reader would
    otherwise read a hidden object, list or count as empty or absent, so a report that hides one is refused. Only a
    hidden null, one that says no value was there (``present`` false), reads as what it was."""
    if is_redaction_marker(value):
        # A hidden null says no value was there; one that claims a value was is refused like any other marker.
        if is_hidden_null(value):
            return None
        raise ReportError(f"the report hides {what}, where its reader expects {expected}")
    return value


def kept_value(value: object) -> object:
    """A value at a place the reader reads, as a kept report holds it: a string, null or a redaction marker (what the
    stage's redaction policy wrote where it hid a value) as written, and any other value as its truth (``True`` or
    ``False``), which the reader reads the same way and which holds none of the tool's text. A marker still makes its
    result redacted and any other wrong value still makes it malformed, so the kept report gives the same counts."""
    if value is None or isinstance(value, str) or is_redaction_marker(value):
        return value
    return bool(value)


def kept_as_true_or_false(value: object) -> object:
    """A value at a place the reader reads only for its shape (an object or a list): null as written, and any other
    value that is not of that shape, other than a redaction marker, as its truth, so none of its text is kept and the
    reader reads it as the same wrong value."""
    if value is None or is_redaction_marker(value):
        return value
    return bool(value)


def kept_number(value: object) -> object:
    """A count the reader reads, as a kept report holds it: an integer as written, any other value as ``kept_value``."""
    return value if isinstance(value, int) else kept_value(value)


def kept_names(value: object) -> object:
    """A list of names the reader reads, as a kept report holds it: a list of strings and redaction markers as
    written, any other value as ``kept_as_true_or_false``."""
    if isinstance(value, list) and all(isinstance(name, str) or is_redaction_marker(name) for name in value):
        return list(value)
    return kept_as_true_or_false(value)


def kept_object(value: object, keep: Callable[[dict[str, object]], object]) -> object:
    """An object the reader reads, as a kept report holds it: null or a redaction marker as written, an object as
    ``keep`` keeps it, and any other value as its truth, which the reader cannot read either and never reads as
    absent."""
    if value is None or is_redaction_marker(value):
        return value
    return keep(value) if isinstance(value, dict) else bool(value)


def kept_list(value: object, keep_item: Callable[[object], object]) -> object:
    """A list the reader reads, as a kept report holds it: a redaction marker as written, each item of a list as
    ``keep_item`` keeps it, and any other value as ``kept_as_true_or_false``."""
    if is_redaction_marker(value):
        return value
    return [keep_item(item) for item in value] if isinstance(value, list) else kept_as_true_or_false(value)


def kept_fields(entry: Mapping[str, object], fields: Mapping[str, Callable[[object], object]]) -> dict[str, object]:
    """The fields of ``entry`` a kept report holds, each kept by its rule; a field the entry leaves out stays out."""
    return {name: keep(entry[name]) for name, keep in fields.items() if name in entry}


# Why a result the reader does not read decides nothing, and so which count of the observations holds it: a value that
# is not what the tool writes there (``malformed_results``), text hidden by redaction markers and nothing else wrong
# (``redacted_results``), or a result about an input no scanner checks entry reads (``results_about_other_inputs``).
_NotRead = Literal["malformed", "redacted", "other_input"]
_MALFORMED: _NotRead = "malformed"
_REDACTED: _NotRead = "redacted"
_OTHER_INPUT: _NotRead = "other_input"

_RULE_ID: TypeAdapter[str] = TypeAdapter(RuleId)
_IDENTIFIER: TypeAdapter[str] = TypeAdapter(Identifier)
_ADDRESS: TypeAdapter[str] = TypeAdapter(Address)


def _marker(value: object) -> _NotRead | None:
    """For a redaction marker where the tool writes text: ``redacted`` when it hides text that was there, and
    ``malformed`` for any other marker, which shows the value was not text. None for a value that is not a marker."""
    if not is_redaction_marker(value):
        return None
    return _REDACTED if _is_hidden_text(value) else _MALFORMED


def _value(value: object, adapter: TypeAdapter[str]) -> _NotRead | None:
    """None when ``value`` is text ``adapter`` accepts; what ``_marker`` says of a redaction marker; ``malformed``
    otherwise."""
    if is_redaction_marker(value):
        return _marker(value)
    try:
        adapter.validate_python(value, strict=True)
    except ValidationError:
        return _MALFORMED
    return None


def _address_value(value: object) -> _NotRead | None:
    """As ``_value`` for an address, where null, a hidden null or empty text means the tool wrote no address."""
    if value is None or value == "" or is_hidden_null(value):
        return None
    return _value(value, _ADDRESS)


def _keys(value: object) -> list[str] | _NotRead:
    """The keys ``value`` lists, sorted, each once, or none for null. ``malformed`` for a value that is not a list of
    keys and markers of hidden text, a key the result's fields refuse, or more keys than ``MAX_EVALUATED_KEYS``, each
    marker counted as a key of its own since it may hide one the list does not repeat; the count stops as soon as it
    passes the limit. Otherwise ``redacted`` for a list that holds a marker."""
    if value is None:
        return []
    if not isinstance(value, list):
        return _MALFORMED
    keys: set[str] = set()
    hidden = 0
    for key in value:
        found = _value(key, _IDENTIFIER)
        if found == _MALFORMED:
            return _MALFORMED
        if isinstance(key, str):
            keys.add(key)
        else:
            hidden += 1
        if len(keys) + hidden > MAX_EVALUATED_KEYS:
            return _MALFORMED
    return _REDACTED if hidden else sorted(keys)


def _input_word(tool: str, value: object) -> _NotRead | None:
    """None for text that names an input kind a scanner checks entry reads; ``other_input`` for text that names another
    input; what ``_marker`` says of a redaction marker; ``malformed`` for any other value, or text the result's fields
    refuse."""
    if is_redaction_marker(value):
        return _marker(value)
    if not isinstance(value, str) or _value(value, _IDENTIFIER) is not None:
        return _MALFORMED
    return None if input_kind_of(tool, value) is not None else _OTHER_INPUT


def _address(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _result(tool: str, read: Read, index: Mapping[str, str | None]) -> ScannerResult | _NotRead:
    """The result ``read`` names, resolved under ``index``; or, for a result the reader does not read, the count it
    goes to. ``other_input`` for a result about an input no scanner checks entry reads, whatever else it holds: the
    reader reads nothing else of it, and a kept report keeps none of its text. Otherwise ``malformed`` when any value is
    not what the tool writes there: a wrong type, a redaction marker of anything but text, a status that disagrees
    with the list the result came from, too many evaluated keys, or a value the result's fields refuse. Otherwise
    ``redacted`` when a value is a marker of hidden text. A malformed value takes precedence over any redacted one, so
    a redaction never hides a defect."""
    word = _input_word(tool, read.input_word)
    if word == _OTHER_INPUT:
        return _OTHER_INPUT
    keys = _keys(read.evaluated_keys)
    found = [
        word,
        _value(read.rule_id, _RULE_ID),
        _value(read.tool_status, _IDENTIFIER),
        _address_value(read.scanner_address),
        _address_value(read.connected_scanner_address),
    ]
    if isinstance(keys, str):
        found.append(keys)
    status = read.tool_status if isinstance(read.tool_status, str) else None
    if status is not None and read.list_outcome is not None and status != read.list_outcome:
        found.append(_MALFORMED)
    if _MALFORMED in found:
        return _MALFORMED
    # With nothing malformed, a value still unread is a marker of hidden text.
    if _REDACTED in found or status is None or not isinstance(keys, list):
        return _REDACTED
    input_kind = input_kind_of(tool, read.input_word) if isinstance(read.input_word, str) else None
    address, connected = _address(read.scanner_address), _address(read.connected_scanner_address)
    plan_address: str | None
    reason: UnresolvedReason | None
    connected_plan: str | None
    if input_kind == "deployed_resources":
        plan_address, reason, connected_plan = None, None, None
    else:
        plan_address, reason = resolve(index, address)
        connected_plan = resolve(index, connected)[0] if connected is not None else None
    decision = None if read.suppressed else TOOL_DECISIONS[tool].get(status)
    try:
        return ScannerResult.model_validate(
            {
                "rule_id": read.rule_id,
                "tool_status": read.tool_status,
                "decision": decision,
                "suppressed": read.suppressed,
                "input_kind": input_kind,
                "scanner_address": address,
                "plan_address": plan_address,
                "unresolved_reason": reason,
                "connected_scanner_address": connected,
                "connected_plan_address": connected_plan,
                "evaluated_keys": keys,
            }
        )
    except ValidationError:
        return _MALFORMED


def _worse(kept: ScannerResult, other: ScannerResult) -> ScannerResult:
    """Of two results of one check about one address, the one a reader must not lose: a failure over anything else,
    then a suppressed result over a pass."""

    def rank(result: ScannerResult) -> int:
        return 0 if result.decision == "fail" else 1 if result.decision is None else 2

    return other if rank(other) < rank(kept) else kept


def observations(
    tool: str,
    tool_version: object,
    reads: Iterable[Read | None],
    index: Mapping[str, str | None],
    source: Source,
    tool_parsing_errors: int | None,
    results_not_listed: int | None,
    repeats_allowed: bool,
    results_about_an_account_or_region: int,
    failures_about_an_account_or_region: Iterable[tuple[str, str, str | None]],
    results_of_unmapped_checks: int,
) -> ScannerObservations:
    """The observations of ``reads``: each readable result once per check, input kind and address, and how many were
    not read: malformed, redacted or about other inputs (a None read is one the reader could not even take apart, so
    malformed). A
    tool that writes each resource once per check (``repeats_allowed`` false) and repeats one is reporting on more than
    one plan or reading, which is refused. The counts of results about an account or a
    region and of results of unmapped checks, and the failures among the first, are of results the reader left out
    before it gave them to this function (``ScannerObservations``); for a scanner of the plan they are 0 and the
    list is empty. The failures are (check, account, region or None) triples, kept sorted and once each."""
    if not isinstance(tool_version, str) or not tool_version:
        raise ReportError(f"the {tool} report names no version of the tool")
    kept: dict[tuple[str, str, str], ScannerResult] = {}
    not_read: dict[_NotRead, int] = {_MALFORMED: 0, _REDACTED: 0, _OTHER_INPUT: 0}
    configuration = 0
    for read in reads:
        if read is not None and isinstance(read.input_word, str) and read.input_word in TOOL_CONFIGURATION_WORDS[tool]:
            configuration += 1
            continue
        result = _MALFORMED if read is None else _result(tool, read, index)
        if isinstance(result, str):
            not_read[result] += 1
            continue
        key = result.key
        if key in kept and not repeats_allowed:
            raise ReportError(
                f"the {tool} report gives one check twice for one address: it covers more than one plan or reading"
            )
        kept[key] = _worse(kept[key], result) if key in kept else result
        if len(kept) > MAX_RESULTS:
            raise ReportError(f"the {tool} report holds more than {MAX_RESULTS} results")
    results = [kept[key] for key in sorted(kept)]
    try:
        return ScannerObservations.model_validate(
            {
                "apiVersion": API_VERSION,
                "kind": KIND,
                "tool": tool,
                "tool_version": tool_version,
                "ran_by": source.ran_by,
                "rules_digest": source.rules_digest,
                "configuration_digest": source.configuration_digest,
                "report_digest": source.report_digest,
                "kept_plan_digest": source.kept_plan_digest,
                "input_kinds": (
                    [source.input_kind]
                    if source.input_kind is not None
                    else sorted({result.input_kind for result in results})
                ),
                "malformed_results": not_read[_MALFORMED],
                "redacted_results": not_read[_REDACTED],
                "results_about_other_inputs": not_read[_OTHER_INPUT],
                "results_about_an_account_or_region": results_about_an_account_or_region,
                "failures_about_an_account_or_region": [
                    failure.model_dump(mode="json")
                    for failure in sorted(
                        {
                            AccountOrRegionFailure(rule_id=rule_id, account=account, region=region)
                            for rule_id, account, region in failures_about_an_account_or_region
                        },
                        key=lambda failure: failure.order,
                    )
                ],
                "results_of_unmapped_checks": results_of_unmapped_checks,
                "written_configuration_results": configuration,
                "tool_parsing_errors": tool_parsing_errors,
                "results_not_listed": results_not_listed,
                "results": [result.model_dump(mode="json") for result in results],
            }
        )
    except ValidationError as error:
        raise ReportError(f"the {tool} report does not make valid observations") from error
