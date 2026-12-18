"""``PackageCounts``: how many packages of each kind a scan found in one platform image, kept as a contract document.

Grype's own report lists the vulnerabilities it found, never the packages it read, so a report with no finding cannot
tell an image whose packages Grype read and found clean from one it read nothing of. The same Grype run writes a
CycloneDX file (a software bill of materials, the list of every package found) beside its report. That file names
package names and versions, so it is never sent; a stage keeps the counts it gives instead: for each package URL type
(such as ``deb`` or ``maven``), how many of its components carry a package URL of that type, with no name or version.
The counts also name the file's subject, the digest of the manifest Grype read, and the distribution the
``operating-system`` component names (its ``os-release`` id and version id), or none when the file holds no such
component. The counts are derived from a file Iltero does not keep, so they are the record's own claim.

A counts document is tied to the Grype report of the same run by its subject, which must be the report's manifest
digest, and every kind of package the report matched must be counted at least once (``check_counts_cover_report``).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping
from types import MappingProxyType
from typing import Annotated, Any, Literal

from pydantic import Field, ValidationError, model_validator

from iltero_schemas.models.common.base import API_VERSION, StrictModel
from iltero_schemas.models.common.fields import Digest, Identifier
from iltero_schemas.models.common.sent_documents import SentDocumentError, read_json_within, read_sent_document
from iltero_schemas.models.image.sent_document_limits import PACKAGE_COUNTS_LIMITS

__all__ = [
    "GRYPE_PACKAGE_URL_TYPES",
    "KIND",
    "LANGUAGE_PACKAGE_TYPES",
    "MAX_GIVEN_BYTES",
    "MAX_GIVEN_VALUES",
    "MAX_PACKAGE_URL_TYPES",
    "OperatingSystem",
    "PackageCount",
    "PackageCounts",
    "PackageCountsError",
    "check_counts_cover_report",
    "package_counts_of",
    "read_package_counts",
]

KIND = "PackageCounts"
# The largest CycloneDX file a reader reads, four times the 22.2 MB Grype wrote for the largest image captured, and the
# values it may hold, four times the 551,510 counted in that file.
MAX_GIVEN_BYTES = 96 * 1024 * 1024
MAX_GIVEN_VALUES = 2_300_000
# More package URL types than one image holds packages of.
MAX_PACKAGE_URL_TYPES = 256
# The format a CycloneDX file names, and the type of its component that names the image's distribution.
_BOM_FORMAT = "CycloneDX"
_OPERATING_SYSTEM = "operating-system"
# The properties of that component that hold the distribution's ``ID`` and ``VERSION_ID`` from ``os-release``.
_DISTRIBUTION_ID = "syft:distro:id"
_DISTRIBUTION_VERSION_ID = "syft:distro:versionID"
# A package URL's type, the part after ``pkg:`` and before the first ``/``.
_PACKAGE_URL_TYPE = re.compile(r"pkg:([a-z][a-z0-9.+-]*)/")
# The package URL types of a language's packages, as opposed to an operating system's. Any other type counts as a type
# of operating-system packages, so a type a later release adds is never read as a language's.
LANGUAGE_PACKAGE_TYPES = frozenset(
    {
        "cargo",
        "cocoapods",
        "composer",
        "conan",
        "conda",
        "cran",
        "gem",
        "golang",
        "hackage",
        "hex",
        "maven",
        "npm",
        "nuget",
        "pub",
        "pypi",
        "swift",
    }
)
# Grype's word for the kind of a package it matched, and the package URL type the CycloneDX file of the same run counts
# that package under. Captured on Grype 0.122.1: ``alpm``, ``apk``, ``binary``, ``deb``, ``go-module``,
# ``java-archive``, ``npm``, ``R-package`` and ``rpm``; the others are Syft's own package URL types for its package
# kinds. A Grype report matching a kind not listed is refused.
GRYPE_PACKAGE_URL_TYPES: Mapping[str, str] = MappingProxyType(
    {
        "R-package": "cran",
        "alpm": "alpm",
        "apk": "apk",
        "binary": "generic",
        "deb": "deb",
        "dotnet": "nuget",
        "gem": "gem",
        "go-module": "golang",
        "java-archive": "maven",
        "npm": "npm",
        "php-composer": "composer",
        "python": "pypi",
        "rpm": "rpm",
        "rust-crate": "cargo",
    }
)


class PackageCountsError(ValueError):
    """A CycloneDX file or a counts document this reader cannot read whole, or counts that do not cover a report; the
    message names what is wrong, never a value it holds."""


class PackageCount(StrictModel):
    """How many components of the CycloneDX file carry a package URL of one type."""

    package_url_type: Identifier
    """The package URL type the counted components carry, such as ``deb`` or ``maven``."""
    count: Annotated[int, Field(ge=1)]
    """How many components of the file carry a package URL of that type; at least 1."""


class OperatingSystem(StrictModel):
    """The distribution the CycloneDX file's ``operating-system`` component names: the values of ``ID`` and
    ``VERSION_ID`` in the image's ``os-release`` file, the version id null when the file names none."""

    id: Identifier
    """The distribution's ``ID`` from its os-release file, as the CycloneDX file's operating-system component names
    it."""
    version_id: Identifier | None
    """The distribution's ``VERSION_ID`` from its os-release file, as the operating-system component names it; null when
    the component names none."""


class PackageCounts(StrictModel):
    """The package counts of one platform image."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format; always ``iltero.com/v1``."""
    kind: Literal["PackageCounts"]
    """Always ``PackageCounts``, which names this kind of document."""
    subject: Digest
    """The digest of the manifest Grype read, which the CycloneDX file names as its subject
    (``metadata.component.version``)."""
    operating_system: OperatingSystem | None
    """The distribution the CycloneDX file's operating-system component names; null when the file holds no such
    component."""
    counts: Annotated[list[PackageCount], Field(max_length=MAX_PACKAGE_URL_TYPES)]
    """How many components carry a package URL of each type; sorted by type, each type once, and a type with no package
    is not listed."""

    @model_validator(mode="after")
    def _sorted(self) -> PackageCounts:
        types = [entry.package_url_type for entry in self.counts]
        if types != sorted(set(types)):
            raise ValueError("package counts are listed by type, sorted, each once")
        return self

    def count_of(self, package_url_type: str) -> int:
        """How many packages of ``package_url_type`` were counted."""
        return next((entry.count for entry in self.counts if entry.package_url_type == package_url_type), 0)


def _property(component: Mapping[str, Any], name: str) -> object:
    properties = component.get("properties") or []
    if not isinstance(properties, list):
        raise PackageCountsError("an operating-system component's properties are not a list")
    values = [entry.get("value") for entry in properties if isinstance(entry, dict) and entry.get("name") == name]
    if len(values) > 1:
        raise PackageCountsError("an operating-system component names one of its properties twice")
    return values[0] if values else None


def _operating_system(components: list[Mapping[str, Any]]) -> dict[str, Any] | None:
    systems = [component for component in components if component.get("type") == _OPERATING_SYSTEM]
    if len(systems) > 1:
        raise PackageCountsError("the CycloneDX file names more than one operating system")
    if not systems:
        return None
    identifier = _property(systems[0], _DISTRIBUTION_ID)
    if identifier is None:
        raise PackageCountsError("the CycloneDX file's operating-system component names no os-release id")
    return {"id": identifier, "version_id": _property(systems[0], _DISTRIBUTION_VERSION_ID)}


def package_counts_of(cyclonedx: bytes) -> dict[str, Any]:
    """The counts document of ``cyclonedx``, the CycloneDX JSON file a Grype run wrote. Raises ``PackageCountsError``
    for a file this reader cannot read whole."""
    try:
        document: Any = read_json_within(cyclonedx, max_bytes=MAX_GIVEN_BYTES, max_values=MAX_GIVEN_VALUES)
    except SentDocumentError as error:
        raise PackageCountsError(f"the CycloneDX file cannot be read: {error}") from None
    if not isinstance(document, dict) or document.get("bomFormat") != _BOM_FORMAT:
        raise PackageCountsError("the file is not a CycloneDX document")
    metadata = document.get("metadata")
    subject = metadata.get("component") if isinstance(metadata, dict) else None
    if not isinstance(subject, dict):
        raise PackageCountsError("the CycloneDX file names no subject")
    components = document.get("components") or []
    if not isinstance(components, list) or not all(isinstance(component, dict) for component in components):
        raise PackageCountsError("the CycloneDX file's components are not a list of objects")
    counted: Counter[str] = Counter()
    for component in components:
        if "components" in component:
            raise PackageCountsError("the CycloneDX file nests components inside a component")
        purl = component.get("purl")
        if purl is None:
            continue
        found = _PACKAGE_URL_TYPE.match(purl) if isinstance(purl, str) else None
        if found is None:
            raise PackageCountsError("a component of the CycloneDX file carries a package URL with no type")
        counted[found.group(1)] += 1
    kept = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "subject": subject.get("version"),
        "operating_system": _operating_system(components),
        "counts": [{"package_url_type": name, "count": counted[name]} for name in sorted(counted)],
    }
    try:
        return PackageCounts.model_validate(kept).model_dump(mode="json", by_alias=True)
    except ValidationError as error:
        where = ".".join(str(part) for part in error.errors(include_input=False)[0]["loc"])
        raise PackageCountsError(
            f"the CycloneDX file gives no counts document: {where} is not as one holds it"
        ) from None


def read_package_counts(data: bytes, *, size_bytes: int, named_digest: str) -> PackageCounts:
    """The counts document in ``data``, sent as the register entry of ``size_bytes`` and ``named_digest``, read within
    ``PACKAGE_COUNTS_LIMITS``. Raises ``PackageCountsError`` otherwise."""
    try:
        document = read_sent_document(
            data, size_bytes=size_bytes, named_digest=named_digest, limits=PACKAGE_COUNTS_LIMITS
        )
        return PackageCounts.model_validate(document)
    except SentDocumentError as error:
        raise PackageCountsError(str(error)) from None
    except ValidationError as error:
        where = ".".join(str(part) for part in error.errors(include_input=False)[0]["loc"])
        raise PackageCountsError(f"the document is not a counts document: {where} is not as one holds it") from None


def check_counts_cover_report(counts: PackageCounts, *, manifest_digest: str, package_types: Iterable[str]) -> None:
    """Refuse ``counts`` unless they are of the image a Grype report of ``manifest_digest`` read, and count at least
    one package of the package URL type of each of ``package_types``, the kinds of package the report matched. A
    count of zero beside a match would say a kind of package was not read that the report found a vulnerability in."""
    if counts.subject != manifest_digest:
        raise PackageCountsError("the package counts are of another image than the Grype report")
    for package_type in sorted(set(package_types)):
        package_url_type = GRYPE_PACKAGE_URL_TYPES.get(package_type)
        if package_url_type is None:
            raise PackageCountsError("the Grype report matched a kind of package this reader does not know")
        if counts.count_of(package_url_type) == 0:
            raise PackageCountsError("the package counts count no package of a kind the Grype report matched")
