"""Size limits that both the models and the canonical readers apply.

They live in a module with no imports of its own, so a reader in ``canonical`` and a field type in ``models`` can
share them without importing each other.
"""

from __future__ import annotations

from typing import Final

__all__ = ["ADDRESS_MAX_LENGTH", "MAX_RESOURCES", "MEBIBYTE"]

# A resource address, such as Terraform's, carries module and instance keys and can be much longer than an id.
ADDRESS_MAX_LENGTH: Final = 2048
# The most resources one list of a deployment or its identities may name.
MAX_RESOURCES: Final = 100_000
# The bytes in one mebibyte, the unit the limits on the size of documents are written in.
MEBIBYTE: Final = 1024 * 1024
