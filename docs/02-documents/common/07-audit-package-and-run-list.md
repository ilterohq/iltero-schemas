# Audit package and run list

Iltero Platform signs two documents that cover many runs at once. Both are in-toto statements in a signed envelope,
like a [run statement](05-run-statement.md). `iltero_schemas` reads and verifies them; it never signs them.

- An **audit package** is an archive of the files gathered for an audit of one period. It holds the run statements of
  the runs that ended in it, the records they list, the run list of each month of its period that has one, and any
  other file Iltero Platform adds. Its signed statement lists every file with its digest and size, except the statement
  itself, which is the archive's first file.
- A **run list** is a signed list of the runs Iltero Platform opened for one organization that were open at some
  time in one calendar month. Each list names the previous month's list by its digest, so a later change to a list you
  hold shows.

An audit package does not show every run of its period. Compare its runs with the run lists of the period, and the run
lists with your cloud provider's audit log, to find changes made outside a tracked run.

## Example

An audit package archive lays out its files like this:

```text
audit-package-statement.json
runs/<run id>/run-statement.json
runs/<run id>/units/<unit>/car.json
run-lists/<YYYY-MM>.json
```

An audit package statement's payload, decoded and trimmed from
`src/iltero_schemas/vectors/audit_packages/statements/valid.json`:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicate": {
    "period_end": "2026-11-01T00:00:00Z",
    "period_start": "2026-10-01T00:00:00Z",
    …
  },
  "predicateType": "https://iltero.com/statements/audit-package/v1",
  "subject": [
    {
      "annotations": {
        "size": 10954
      },
      "digest": {
        "sha256": "ed62fb99f72e107de7523619fc05de8699b5dae908b53c15607c92b052346bcc"
      },
      "name": "runs/0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43/run-statement.json"
    },
    …
  ]
}
```

A run list's payload, decoded and trimmed from
`src/iltero_schemas/vectors/run_lists/2026-09.json`:

```json
{
  "predicate": {
    "period_end": "2026-10-01T00:00:00Z",
    "period_start": "2026-09-01T00:00:00Z",
    "previous": {
      "content_digest": "sha256:4e683495d6fc7ad429064cfdf3ef6300019c86c75dcf5af19247216d33d06f5b",
      …
    },
    "run_count": 4,
    "runs": [
      {
        "activity": "iac_change",
        "environment": "production",
        "opened_at": "2026-09-16T18:30:00Z",
        …
      },
      …
    ],
    …
  },
  "predicateType": "https://iltero.com/statements/run-list/v1",
  …
}
```

## Models and checks

- Audit package: `iltero_schemas.models.common.audit_package.AuditPackageStatement`, verified with
  `iltero_schemas.audit_package.verify_audit_package_statement`.
- Run list: `iltero_schemas.models.common.run_list.RunListStatement`, verified with
  `iltero_schemas.run_list.verify_run_list`.
- You supply the ES256 signature check, as for a run statement.
- Vectors: `audit_packages/`, `audit_package_archives/`, `audit_packages_invalid/`, `run_lists/`,
  `run_lists_invalid/` and `run_list_chains/`.

Details: [docs.iltero.com](https://docs.iltero.com).
