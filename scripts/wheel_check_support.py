"""What the checks of ``check_wheel_verifies.py`` share: the refusal, the signature check, and reading a vector case.

Everything here uses the installed contract only; nothing of ``tests/`` is imported.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Callable, Iterator
from typing import Any, TypeVar

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from pydantic import ValidationError

from iltero_schemas.ast.document import load_document
from iltero_schemas.models.common.car import CAR
from iltero_schemas.models.common.kept_files import KeptFiles
from iltero_schemas.signing.signature import SIGNATURE_BYTES
from iltero_schemas.vectors.paths import VECTORS
from iltero_schemas.vectors.plans import remove_pointer, set_pointer

CHANGE_TYPES = ("iac", "image")
Change = TypeVar("Change")
SIGNATURE_HALF_BYTES = SIGNATURE_BYTES // 2
# The text pydantic puts before the sentence of a rule the contract wrote.
VALUE_ERROR_PREFIX = "Value error, "


# What the checks say beside their result: a case they could not reproduce, and why.
NOTES: list[str] = []


class NotReproducedError(Exception):
    """The installed wheel does not reproduce a vector."""


def verify_es256(public_key_der: bytes, signed: bytes, signature: bytes) -> bool:
    """Whether the raw ``r‖s`` ES256 ``signature`` over ``signed`` verifies under the DER key ``public_key_der``.

    It copies ``scripts/es256.py``: ``python -I`` keeps ``scripts/`` off the import path, so that file cannot be
    imported here.
    """
    key = serialization.load_der_public_key(public_key_der)
    if not isinstance(key, ec.EllipticCurvePublicKey) or len(signature) != SIGNATURE_BYTES:
        return False
    der = encode_dss_signature(
        int.from_bytes(signature[:SIGNATURE_HALF_BYTES], "big"), int.from_bytes(signature[SIGNATURE_HALF_BYTES:], "big")
    )
    try:
        key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def read_vector(*parts: str) -> Any:
    """The JSON file at ``parts`` under the vector root."""
    node = VECTORS
    for part in parts:
        node = node / part
    return json.loads(node.read_text(encoding="utf-8"))


def cases(
    folder: str, name: str = "cases.json", *, change_types: tuple[str, ...] = ("",), key: str | None = None
) -> Iterator[tuple[str, dict[str, Any]]]:
    """Each case of ``folder`` with the vector path it came from, in each of ``change_types`` (``""``: none, the file is
    in the folder itself); ``key`` names the list a file holds its cases under, when it is not the file itself."""
    for change_type in change_types:
        parts = (folder, change_type, name) if change_type else (folder, name)
        found = read_vector(*parts)
        for case in found if key is None else found[key]:
            yield "/".join(parts) + f" ({case.get('name', case.get('manifest'))})", case


def require(holds: bool, path: str) -> None:
    """Refuse with the vector ``path`` unless ``holds``."""
    if not holds:
        raise NotReproducedError(f"the installed wheel does not reproduce {path}")


def sentence_of(error: Exception) -> str:
    """The sentence of a refusal: a model's rule without pydantic's prefix, or the error's own text."""
    if isinstance(error, ValidationError):
        return str(error.errors()[0]["msg"]).removeprefix(VALUE_ERROR_PREFIX)
    return str(error)


def refused_with(
    path: str, message: str, refuse: Callable[[Any], object], argument: Any, *, exact: bool = True
) -> None:
    """Require ``refuse(argument)`` to raise an error whose sentence is ``message`` (``exact``) or holds it."""
    require(bool(message), path)
    try:
        refuse(argument)
    except Exception as refused:
        sentence = sentence_of(refused)
        require(sentence == message if exact else message in str(refused), path)
        return
    raise NotReproducedError(f"the installed wheel does not reproduce {path}")


def patched(case: dict[str, Any], folder: str) -> Any:
    """The document ``case`` names in ``folder`` of the vector root (``""``: the root), with its values set and its
    pointers removed; a YAML document is read as YAML."""
    node = VECTORS / folder / case["vector"] if folder else VECTORS / case["vector"]
    text = node.read_text(encoding="utf-8")
    document = load_document(text) if case["vector"].endswith(".yaml") else json.loads(text)
    for pointer, value in case.get("set", {}).items():
        set_pointer(document, pointer, copy.deepcopy(value))
    for pointer in case.get("remove", []):
        remove_pointer(document, pointer)
    return document


def kept_files_of_parts(**given: Any) -> KeptFiles:
    """Kept files holding only ``given`` (``plans=...``, ``served_exceptions=...``), every other kind empty."""
    kinds: dict[str, Any] = {
        "scanner_check_mappings": {},
        "observations": {},
        "reports": {},
        "plans": {},
        "assertions": {},
        "local_exceptions": {},
        "served_exceptions": {},
        "inputs": {},
        "identities": {},
        "build_metadata": {},
        "attestations": {},
        "served_bundles": {},
        "platform_manifests": {},
        "package_counts": {},
        "vulnerability_database_metadata": {},
        "plan_readings": {},
        "image_indexes": {},
        "evaluation_files": {},
        "resolution_files": {},
    }
    return KeptFiles(**{**kinds, **given})


def change_of(car: CAR, kind: type[Change], path: str) -> Change:
    """The change of ``car``, refused with the vector ``path`` unless it is a ``kind``."""
    change = car.change
    if not isinstance(change, kind):
        raise NotReproducedError(f"the installed wheel does not reproduce {path}")
    return change


def problem_lists(found: Any) -> list[list[Any]]:
    """The problems a check lists, each as a list, as a case writes them."""
    return [list(problem) for problem in found]
