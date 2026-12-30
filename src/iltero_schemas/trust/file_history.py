"""The rules between two issues of one server's signing keys file, for whoever issues it or replaces a copy of it.

A signing keys file is issued again whenever a key is added, retired or revoked. ``file_history_problems`` compares the
new file with the last one. Whoever issues the file refuses to issue one with a problem. The rules are not applied when
a file is read, since the file alone does not show what came before it.

A tool that replaces a file it holds with a newer one also calls ``file_history_problems`` and keeps the file it holds
when there is a problem, so an earlier issue never brings a revoked key back.
"""

from __future__ import annotations

from dataclasses import replace

from iltero_schemas.models.common.fields import nanoseconds_between
from iltero_schemas.trust.keys import SigningKeysFile, key_history_problems

__all__ = ["file_history_problems"]


def file_history_problems(before: SigningKeysFile, after: SigningKeysFile) -> list[str]:
    """Every way ``after`` cannot follow ``before``, an earlier issue of the same server's file: another server, an
    issue date that is not later, a key removed, or a key whose history changed (``key_history_problems``). The same
    file, by its digest, has none."""
    if after.file_digest == before.file_digest:
        return []
    problems = []
    if after.server != before.server:
        problems.append(f"the file is for the server {after.server}, and the earlier file is for {before.server}")
    if nanoseconds_between(before.issued_at, after.issued_at) <= 0:
        problems.append(f"issued_at {after.issued_at} is not later than {before.issued_at}, the earlier file's")
    for key_id, key in before.keys.items():
        kept = after.keys.get(key_id)
        if kept is None:
            problems.append(f"key {key_id} was removed")
        else:
            # The server is the file's, named above once.
            of_one_server = replace(kept, server=key.server)
            problems.extend(f"key {key_id}: {problem}" for problem in key_history_problems(key, of_one_server))
    return problems
