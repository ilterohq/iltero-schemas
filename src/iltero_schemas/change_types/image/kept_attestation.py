"""The attestation an image build kept, checked against the record.

A build that keeps an attestation names it by ``attestation.evidence_ref``, kept exactly as the pipeline gave it.
``kept_attestation_problems`` reads the kept file (``KeptFiles.attestations``) and works out again, with
``models.image.attestation.attestation_statement_of`` and ``check_attestation_subject``, that it is a bundle of one
signed statement of the build's provenance that names the image's digest and lists the build's secrets as ids only. The
signature is not checked here.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from iltero_schemas.canonical import digest
from iltero_schemas.models.image.attestation import attestation_statement_of, check_attestation_subject

if TYPE_CHECKING:
    from iltero_schemas.change_types.image.build import ImageBuild
    from iltero_schemas.models.common.car import CAR
    from iltero_schemas.models.common.kept_files import KeptFiles

__all__ = ["ATTESTATION_NOT_GIVEN", "kept_attestation_problems"]

ATTESTATION_NOT_GIVEN = "names an attestation that is not given, or one whose bytes have another digest"

_WHERE = "change.attestation.evidence_ref"


def kept_attestation_problems(car: CAR, build: ImageBuild, files: KeptFiles) -> list[tuple[str, str]]:
    """The way the attestation ``build`` names, as ``files.attestations`` holds it by its register digest, is missing,
    is not the build's or is not an attestation of the image, as (where, what) pairs: empty for a build that names
    none."""
    if build.attestation is None:
        return []
    ref = next(ref for ref in car.evidence_refs if ref.ref_id == build.attestation.evidence_ref)
    data = files.attestations.get(ref.digest)
    # The size is compared first, so bytes of another size are never hashed.
    if data is None or len(data) != ref.size_bytes or digest(data) != ref.digest:
        return [(_WHERE, ATTESTATION_NOT_GIVEN)]
    try:
        check_attestation_subject(build.image.digest, attestation_statement_of(data))
    except ValueError as error:
        return [(_WHERE, str(error))]
    return []
