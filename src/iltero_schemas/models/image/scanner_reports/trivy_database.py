"""Reading the metadata file of a Trivy database (``db/metadata.json``, ``java-db/metadata.json``) and the form a stage
keeps it in.

Trivy writes a ``metadata.json`` beside each database it downloads: the database's schema version (``Version``), when
the database was built (``UpdatedAt``), when Trivy expects the next one (``NextUpdate``), and when this copy was
downloaded (``DownloadedAt``). The kept form holds the schema version and the build time, in UTC, which is how old the
database a scan matched against is. It never holds ``DownloadedAt``, which changes with every download, so neither the
file's bytes nor its digest name a database: the build time and the schema version do, beside the database's own file
digests. ``NextUpdate`` is Trivy's own schedule, which no rule reads.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import Field, ValidationError

from iltero_schemas.models.common.base import API_VERSION, StrictModel
from iltero_schemas.models.common.fields import Timestamp
from iltero_schemas.models.common.sent_documents import SentDocumentError, read_sent_document
from iltero_schemas.models.image.scanner_reports.common import (
    ReportError,
    closed_keys,
    kept_form,
    read_given,
    refusal,
    require_field,
    require_object,
    utc_time,
)
from iltero_schemas.models.image.sent_document_limits import TRIVY_DATABASE_METADATA_LIMITS

__all__ = [
    "KIND",
    "MAX_GIVEN_BYTES",
    "MAX_GIVEN_VALUES",
    "MAX_SCHEMA_VERSION",
    "TrivyDatabaseMetadata",
    "kept_trivy_database_metadata",
    "read_trivy_database_metadata",
]

KIND = "TrivyDatabaseMetadata"
# The name a refusal gives the file.
_WHAT = "the trivy database metadata"
# The largest metadata file a reader reads, and the values it may hold: the captured files are 150 bytes and hold 5.
MAX_GIVEN_BYTES = 4 * 1024
MAX_GIVEN_VALUES = 64
# The keys of a metadata file of Trivy 0.76.2; a file holding another is refused.
_METADATA_KEYS = frozenset({"Version", "NextUpdate", "UpdatedAt", "DownloadedAt"})
# The highest schema version a database names: Trivy's vulnerability database is at 2, its Java database at 1.
MAX_SCHEMA_VERSION = 1024


class TrivyDatabaseMetadata(StrictModel):
    """The schema version and build time of one Trivy database, as a stage keeps them."""

    api_version: Literal["iltero.com/v1"] = Field(alias="apiVersion")
    """The version of the document format; always ``iltero.com/v1``."""
    kind: Literal["TrivyDatabaseMetadata"]
    """Always ``TrivyDatabaseMetadata``, which names this kind of document."""
    schema_version: int = Field(ge=1, le=MAX_SCHEMA_VERSION)
    """The schema version of the Trivy database, from the metadata file's ``Version``; at least 1."""
    built: Timestamp
    """When the database was built, in UTC, from the metadata file's ``UpdatedAt``."""


def kept_trivy_database_metadata(data: bytes) -> dict[str, Any]:
    """The kept form of ``data``, a Trivy database's ``metadata.json`` as Trivy wrote it. Raises ``ReportError`` for a
    file this reader cannot read whole."""
    metadata = require_object(read_given(data, _WHAT, max_bytes=MAX_GIVEN_BYTES, max_values=MAX_GIVEN_VALUES), _WHAT)
    closed_keys(metadata, _METADATA_KEYS, _WHAT)
    version = require_field(metadata, "Version", _WHAT)
    if not isinstance(version, int) or isinstance(version, bool):
        raise ReportError(f"{_WHAT} Version is not a whole number")
    kept = {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "schema_version": version,
        "built": utc_time(require_field(metadata, "UpdatedAt", _WHAT), f"{_WHAT} UpdatedAt"),
    }
    return kept_form(TrivyDatabaseMetadata, _WHAT, kept, "metadata file")


def read_trivy_database_metadata(data: bytes, *, size_bytes: int, named_digest: str) -> TrivyDatabaseMetadata:
    """The kept metadata in ``data``, sent as the register entry of ``size_bytes`` and ``named_digest``, read within
    ``TRIVY_DATABASE_METADATA_LIMITS``. Raises ``ReportError`` otherwise."""
    try:
        document = read_sent_document(
            data, size_bytes=size_bytes, named_digest=named_digest, limits=TRIVY_DATABASE_METADATA_LIMITS
        )
        return TrivyDatabaseMetadata.model_validate(document)
    except SentDocumentError as error:
        raise ReportError(str(error), error.reason) from None
    except ValidationError as error:
        raise refusal(_WHAT, error, "metadata file") from None
