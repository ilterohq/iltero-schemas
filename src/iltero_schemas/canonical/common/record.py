"""The id of a record: one record per unit of one run, so its id is derived from the two.

The id is a name-based UUID (RFC 9562, version 5) over ``iltero-car:<run id>:<unit>``
in Iltero's record namespace. Every stage of the run that reports on the unit
writes the same record under the same id, and a reader recomputes it from the
record's ``run.id`` and ``unit``.

A run the tool opens on its own has no id from the server, so its id is derived from what its first stage
checked: the same input gives the same run id on every machine and at every later stage.
"""

from __future__ import annotations

import uuid

from iltero_schemas.canonical.common.encoding import digest_of
from iltero_schemas.models.common.change_type import IAC_RUNTIME_CHECK_ACTIVITY

__all__ = [
    "LOCAL_RUN_UUID_NAMESPACE",
    "RECORD_UUID_NAMESPACE",
    "local_iac_change_run_id",
    "local_run_id",
    "local_runtime_check_run_id",
    "record_uuid",
]

# The namespace every record id is derived in.
RECORD_UUID_NAMESPACE = uuid.UUID("2c9a7e41-8d3b-4f6e-b1c5-0e4a9d7f3b28")


def record_uuid(run_id: str, unit: str) -> str:
    """The id of the record of ``unit`` in the run ``run_id``, in its lowercase hyphenated form."""
    return str(uuid.uuid5(RECORD_UUID_NAMESPACE, f"iltero-car:{run_id}:{unit}"))


# The namespace every local run id is derived in.
LOCAL_RUN_UUID_NAMESPACE = uuid.UUID("6f1b3e0a-5c1e-4d9a-9a8f-2b7c4e1d0a53")


def local_run_id(content_digest: str) -> str:
    """The id of a local run that began with the content named by ``content_digest`` (``sha256:<hex>``).

    It is a name-based UUID (version 5) over ``iltero-run:<content digest>`` in the local run namespace, in its
    lowercase hyphenated form.
    """
    return str(uuid.uuid5(LOCAL_RUN_UUID_NAMESPACE, f"iltero-run:{content_digest}"))


def local_iac_change_run_id(first_plan_digest: str) -> str:
    """The id a run the tool opened takes from its first unit's first stage: the run id of the digest of the plan that
    stage checked.

    ``first_plan_digest`` is that record's ``change.plan.digest`` in its ``sha256:<hex>`` form. Later stages and later
    units of the run keep the id, even when they checked another plan, so it never changes.
    """
    return local_run_id(first_plan_digest)


def local_runtime_check_run_id(
    *,
    reading_digest: str,
    environment: str,
    commit: str,
    assertions_digest: str,
    scanner_check_mapping_digests: list[str],
    observed_at: str,
) -> str:
    """The id a runtime check run the tool opened takes from its first unit's first stage; later units keep it.

    A runtime check has no plan, so the run id is taken from the digest (``digest_of``) of what the check was made
    of: its activity, the digest of the kept reading (``sha256:<hex>``), the environment's name, the commit's id,
    the digest of the required assertions (``required_assertion_digest``), the digests of the scanner check
    mappings applied (sorted here, so their order never counts) and the stage's ``observed_at`` text, exactly as
    the record states it. Two different readings, or two checks made at different times, never share an id.
    """
    return local_run_id(
        digest_of(
            {
                "activity": IAC_RUNTIME_CHECK_ACTIVITY,
                "reading": reading_digest,
                "environment": environment,
                "commit": commit,
                "assertions": assertions_digest,
                "scanner_check_mappings": sorted(scanner_check_mapping_digests),
                "observed_at": observed_at,
            }
        )
    )
