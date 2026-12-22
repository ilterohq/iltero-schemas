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

A package holds a file a record cites only when Iltero Platform added it. You can give the other cited files beside the
package, keyed as your own storage keeps them: `<run id>/<sha256 digest as 64 lowercase hex digits>`. A record whose
cited files all match by digest and size, and whose run statement verifies, is checked without Iltero Platform. A given
file with other bytes is the problem `given_file_differs`. A record that cites a file neither in the package nor given
is left unchecked.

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

## Population table

The population table is a CSV (comma-separated values) file. It has one row for each run and unit that an audit package
and its run lists name. Its 47 columns hold codes, never display words, so you can filter them in a spreadsheet. The
file starts with a UTF-8 byte order mark, ends every line with a carriage return and line feed, and quotes a field that
holds a comma, a semicolon, a double quote or a line break, as RFC 4180 describes. A list cell is canonical JSON, such
as `[]`.

The first two columns, `package_id` and `package_statement_digest`, name the package and are the same on every row. A
package issued again keeps its id, so only the statement digest tells the two issues apart.

A run holds when its run statement verifies and its folder has no problem. Only the records of a run that holds are
checked. In the rows of a run that does not hold:

- The run's own columns, such as `activity`, `environment` and `ended_at`, come from the run list when a run list
  names the run. Otherwise they are empty.
- `accepted_stages` and the deploy columns are empty.
- No record is checked, and `record_check` says why. The exception is a unit the run statement names that the package
  holds no record for: its `record_check` is `accepted_not_in_package` or `no_record_accepted`, which is what the run
  statement says, not why a record was not checked.
- The run statement gives rows for its units only when the run's folder is named by the run of that statement. If the
  folder is named by another run, you get rows only for the unit folders the package holds.

What a record says of itself, such as its verdict, evidence status and approvals, fills its row only when the record
was checked and has no problem. A record has a problem when it fails a check, its run statement does not hold for it,
or Iltero Platform refused it or could not check it. `record_id` is filled for every record that could be read: it is
the record's own word for its id, kept as an identifier. On a self-attested record, an approver's authority code comes
from the record writer's copy of the reviewers the environment required.

The table has a row for every run the package holds. It also has a row for every run a checked run list names as ended
in the period that the package holds no folder for. A month whose run list was not checked is named as not checked.
The table travels with the period report, which carries the package id and the disclaimers.

The header and the one row of
`src/iltero_schemas/vectors/audit_package_population_tables/the_sample_package_with_its_cited_files_given.csv`,
trimmed: each `…` stands for the columns left out, or for the rest of a value.

```text
package_id,package_statement_digest,run_id,held_in_package,…,unit,record_check,…,trust_level,trust_level_reason,…
6e0a1f52-…,sha256:f6d9cdd2…,0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43,true,…,root,checked,…,policy_enforced,run_statement,…
```

The facts of a period report (the package's totals, the records counted, every gap found, and the exceptions used) are
canonical JSON (RFC 8785, one fixed byte form for each JSON value). The counts are by verdict, evidence status, trust
level and its reason. They cover only records that were checked and have no problem, in runs that hold. Every other
record and run is named in a gap.

## Models and checks

- Audit package: `iltero_schemas.models.common.audit_package.AuditPackageStatement`, verified with
  `iltero_schemas.audit_package.verify_audit_package_statement`.
- Run list: `iltero_schemas.models.common.run_list.RunListStatement`, verified with
  `iltero_schemas.run_list.verify_run_list`.
- Cited files: `iltero_schemas.audit_package.cited_files`.
- Population table: `iltero_schemas.audit_package.population_rows`, written with `population_csv`.
- Period report: `iltero_schemas.audit_package.period_report_facts`, written with `period_report_facts_json`.
- You supply the ES256 signature check, as for a run statement.
- Vectors: `audit_packages/`, `audit_package_archives/`, `audit_packages_invalid/`,
  `audit_packages_with_given_files/`, `audit_package_population_tables/`, `audit_package_period_reports/`, `csv_files/`,
  `run_lists/`, `run_lists_invalid/` and `run_list_chains/`.

Details: [docs.iltero.com](https://docs.iltero.com).
