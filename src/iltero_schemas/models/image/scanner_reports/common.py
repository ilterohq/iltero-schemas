"""What the readers of a container image scanner's report share: the limits, the finding a kept report holds, and how a
reader takes values out of a report it does not trust.

A reader is given a report as the scanner wrote it (its **given** report) and turns it into the form a stage keeps (its
**kept** report, an ``ImageScannerReport``), which holds only what Iltero's checks read. A report the reader cannot
read whole is refused with ``ReportError``: a reader never keeps part of a report. Every refusal is a fixed sentence
that names the field, never a value the report holds.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any

from pydantic import AfterValidator, Field, ValidationError, model_validator

from iltero_schemas.canonical.common.encoding import CanonicalizationError, canonical_bytes
from iltero_schemas.models.common.base import StrictModel, sorted_unique
from iltero_schemas.models.common.fields import IDENTIFIER_MAX_LENGTH, Identifier, plain_text
from iltero_schemas.models.common.sent_documents import SentDocumentError, read_json_within
from iltero_schemas.models.common.size_limits import ADDRESS_MAX_LENGTH

__all__ = [
    "ImagePlatform",
    "KIND",
    "KeptFinding",
    "LONG_TEXT_MAX_LENGTH",
    "LongText",
    "LongTextOrEmpty",
    "MAX_FINDINGS",
    "MAX_FIXED_VERSIONS",
    "MAX_LOCATIONS",
    "MAX_RELATED_IDS",
    "PACKAGE_URL_SCHEME",
    "QUALIFIERS_MARK",
    "ReportError",
    "SUBPATH_MARK",
    "Text",
    "TextOrEmpty",
    "VERSION_MARK",
    "check_findings_count",
    "closed_keys",
    "in_order",
    "kept_form",
    "optional_field",
    "ordered",
    "platform_of",
    "read_given",
    "refusal",
    "require_field",
    "require_list_or_empty",
    "require_object",
    "require_string",
    "sorted_unique_strings",
    "utc_time",
    "without_qualifiers",
]

KIND = "ImageScannerReport"
# More findings than any image holds: four times the 3,035 Trivy listed for a 2.5 GB data science image with about
# 3,100 packages, the largest captured. A report listing more, found and suppressed together, is refused whole.
MAX_FINDINGS = 15_000
# More ids than one finding names beside its own: captured findings name at most two.
MAX_RELATED_IDS = 32
# More versions than one finding is fixed in: captured findings name at most four.
MAX_FIXED_VERSIONS = 32
# More places than a scanner found one package at: Grype named at most 13 in the captured reports.
MAX_LOCATIONS = 256
# The longest package URL or path a kept report holds; the longest captured is 131 characters.
LONG_TEXT_MAX_LENGTH = ADDRESS_MAX_LENGTH
# Where a package URL's version starts, where its qualifiers start, where its subpath starts, and how every package
# URL starts.
VERSION_MARK = "@"
QUALIFIERS_MARK = "?"
SUBPATH_MARK = "#"
PACKAGE_URL_SCHEME = "pkg:"
# A time as a scanner writes it: RFC 3339, with a fraction of up to nine digits and ``Z`` or an offset from UTC.
_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})")


class ReportError(ValueError):
    """A report this reader cannot read whole; the message names what is wrong, never a value it holds."""


# A word or name a scanner wrote, such as a vulnerability id or a package name: never empty, with no control character.
Text = Identifier
# The same, where the scanner may write an empty string, such as a distribution it could not name.
TextOrEmpty = Annotated[str, Field(max_length=IDENTIFIER_MAX_LENGTH), AfterValidator(plain_text)]
# A package URL, or a path inside the image: longer than a word, with no control character.
LongText = Annotated[str, Field(min_length=1, max_length=LONG_TEXT_MAX_LENGTH), AfterValidator(plain_text)]
# The same, where the scanner may write an empty string, such as the text of a statement nobody wrote.
LongTextOrEmpty = Annotated[str, Field(max_length=LONG_TEXT_MAX_LENGTH), AfterValidator(plain_text)]


class ImagePlatform(StrictModel):
    """The platform an image's configuration names: its operating system and processor architecture, and the
    architecture's variant when it names one (``linux``, ``arm64``, ``v8``)."""

    os: Text
    """The operating system the image's configuration names, such as ``linux``."""
    architecture: Text
    """The processor architecture the image's configuration names, such as ``arm64``."""
    variant: Text | None
    """The architecture's variant, such as ``v8``; null when the configuration names none."""


class KeptFinding(StrictModel):
    """One vulnerability a scanner found in one package, as a kept report holds it."""

    vulnerability_id: Text
    """The scanner's own id for the vulnerability."""
    related_ids: Annotated[list[Text], Field(max_length=MAX_RELATED_IDS)]
    """The other ids the scanner gives the same vulnerability (Grype's related vulnerabilities, Trivy's vendor ids);
    sorted, each once, and empty when it names none."""
    package_type: Text
    """The scanner's word for the kind of package: Trivy's result type, such as ``alpine`` or ``jar``, or Grype's
    package type, such as ``apk`` or ``java-archive``."""
    package_name: Text
    """The name of the package the vulnerability was found in."""
    package_url: LongText | None
    """The package URL of the package without its qualifiers, which can name an internal registry, its subpath kept;
    null when the scanner wrote none."""
    installed_version: TextOrEmpty
    """The version of the package that is installed in the image; empty when the scanner wrote none."""
    fixed_versions: Annotated[list[Text], Field(max_length=MAX_FIXED_VERSIONS)]
    """The versions the scanner says fix the vulnerability; sorted, each once, and empty when it names none."""
    tool_status: TextOrEmpty
    """The scanner's own word for whether a fix exists; empty when the scanner wrote none."""
    tool_severity: TextOrEmpty
    """The severity as the scanner wrote it; empty when the scanner wrote none."""
    severity_source: Text | None
    """Where the scanner says the severity came from (Grype's vulnerability namespace, Trivy's severity source); null
    when it names no source."""
    locations: Annotated[list[LongText], Field(max_length=MAX_LOCATIONS)]
    """Where in the image the scanner found the package, sorted, each once: Grype's location paths; for Trivy, the
    package's path, or the result's target for a language's package with no path of its own. Empty when the scanner
    names no place of its own, as for a package of the operating system in a Trivy report."""

    @model_validator(mode="after")
    def _sorted(self) -> KeptFinding:
        if not all(sorted_unique(values) for values in (self.related_ids, self.fixed_versions, self.locations)):
            raise ValueError("a finding lists its related ids, fixed versions and locations sorted, each once")
        return self


def ordered(items: Sequence[StrictModel]) -> bool:
    """Whether ``items`` are in the order of their canonical JSON, the one order a kept report lists its entries in."""
    keys = [canonical_bytes(item.model_dump(mode="json")) for item in items]
    return keys == sorted(keys)


def in_order(entries: list[dict[str, Any]], tool: str) -> list[dict[str, Any]]:
    """``entries`` sorted by their canonical JSON."""
    try:
        return sorted(entries, key=canonical_bytes)
    except CanonicalizationError:
        raise ReportError(f"the {tool} report holds a number that has no canonical form") from None


def read_given(data: bytes, what: str, *, max_bytes: int, max_values: int) -> Any:
    """The JSON document in ``data``, a file a scanner wrote, named ``what`` in a refusal, read within its limits
    before it is parsed: at most ``max_bytes`` and ``max_values``, and one JSON value with nothing after it, such as a
    second report."""
    try:
        return read_json_within(data, max_bytes=max_bytes, max_values=max_values)
    except SentDocumentError as error:
        raise ReportError(f"{what} cannot be read: {error}") from None


def require_field(document: object, key: str, what: str) -> object:
    """The value at ``key`` of ``document``, which must be an object that holds it."""
    if not isinstance(document, dict):
        raise ReportError(f"{what} is not an object")
    if key not in document:
        raise ReportError(f"{what} has no {key}")
    return document[key]


def optional_field(document: object, key: str, what: str) -> object:
    """The value at ``key`` of the object ``document``, or None when it holds none."""
    if not isinstance(document, dict):
        raise ReportError(f"{what} is not an object")
    return document.get(key)


def require_object(value: object, what: str) -> dict[str, Any]:
    """``value``, which must be an object."""
    if not isinstance(value, dict):
        raise ReportError(f"{what} is not an object")
    return value


def require_list_or_empty(value: object, what: str) -> list[Any]:
    """``value``, which must be a list; null reads as an empty list, as both scanners write one."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ReportError(f"{what} is not a list")
    return value


def require_string(value: object, what: str) -> str:
    """``value``, which must be a string."""
    if not isinstance(value, str):
        raise ReportError(f"{what} is not a string")
    return value


def closed_keys(document: Mapping[str, object], known: frozenset[str], what: str) -> None:
    """Refuse ``document`` when it holds a key the reader does not know: a later release may have changed what the
    report means."""
    if set(document) - known:
        raise ReportError(f"{what} holds a key this reader does not know")


def utc_time(value: object, what: str) -> str:
    """``value``, a time a scanner wrote with ``Z`` or an offset from UTC, written in UTC with ``Z``, its fraction of a
    second kept as written."""
    written = require_string(value, what)
    match = _TIME.fullmatch(written)
    if match is None:
        raise ReportError(f"{what} is not a time with its offset from UTC")
    whole, fraction, offset = match.groups()
    try:
        moment = datetime.fromisoformat(whole + ("+00:00" if offset == "Z" else offset))
    except ValueError:
        raise ReportError(f"{what} is not a real date and time") from None
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S") + (fraction or "") + "Z"


def without_qualifiers(value: object, what: str) -> str | None:
    """A package URL without its qualifiers (``?arch=x86_64&distro=…``), its subpath kept; None for no package URL."""
    if value is None or value == "":
        return None
    purl = require_string(value, what)
    if not purl.startswith(PACKAGE_URL_SCHEME):
        raise ReportError(f"{what} is not a package URL")
    head, subpath_mark, subpath = purl.partition(SUBPATH_MARK)
    return head.partition(QUALIFIERS_MARK)[0] + subpath_mark + subpath


def sorted_unique_strings(values: object, what: str) -> list[str]:
    """A list of strings, sorted, each once."""
    return sorted({require_string(value, what) for value in require_list_or_empty(values, what)})


def check_findings_count(count: int, tool: str) -> None:
    """Refuse a report that lists more findings than ``MAX_FINDINGS``, found and suppressed together."""
    if count > MAX_FINDINGS:
        raise ReportError(f"the {tool} report lists more than {MAX_FINDINGS} findings")


# The words a refusal uses for the kinds of problem the kept report's model finds.
_PROBLEMS = {
    "string_too_long": "is longer than a kept report holds",
    "string_too_short": "is empty",
    "too_long": "lists more items than a kept report holds",
    "missing": "is missing",
    "extra_forbidden": "is not a field of a kept report",
    "literal_error": "is not a value a kept report holds",
    "string_type": "is not a string",
    "bool_type": "is not true or false",
    "int_type": "is not a whole number",
    "list_type": "is not a list",
    "string_pattern_mismatch": "is not in the form a kept report holds",
}


def platform_of(configuration: Mapping[str, Any], what: str) -> dict[str, Any]:
    """The platform an image's configuration names, for a kept report."""
    return {
        "os": require_field(configuration, "os", what),
        "architecture": require_field(configuration, "architecture", what),
        "variant": optional_field(configuration, "variant", what),
    }


def kept_form(model: type[StrictModel], what: str, kept: Mapping[str, Any]) -> dict[str, Any]:
    """``kept`` validated by ``model`` and written as the model dumps it, or the file named ``what`` refused."""
    try:
        return model.model_validate(kept).model_dump(mode="json", by_alias=True)
    except ValidationError as error:
        raise refusal(what, error) from None


def refusal(what: str, error: ValidationError) -> ReportError:
    """The refusal of the file named ``what`` whose kept form its model refuses: where, and what is wrong, never the
    value."""
    first = error.errors(include_input=False)[0]
    where = ".".join(str(part) for part in first["loc"]) or "the report"
    problem = _PROBLEMS.get(first["type"])
    if problem is None:
        problem = str(first["msg"]).removeprefix("Value error, ")
    return ReportError(f"{what} cannot be kept: {where} {problem}")
