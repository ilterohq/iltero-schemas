"""The in-toto parts every signed statement shares."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from iltero_schemas.models.common import in_toto


def test_a_subject_digest_is_sha256_in_lowercase_hex_only() -> None:
    in_toto.SubjectDigest.model_validate({"sha256": "a" * 64})
    for refused in ({"sha256": "A" * 64}, {"sha256": "a" * 63}, {"sha512": "a" * 128}):
        with pytest.raises(ValidationError):
            in_toto.SubjectDigest.model_validate(refused)
