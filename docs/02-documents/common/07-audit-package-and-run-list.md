# Audit package and run list

Iltero Platform signs two documents that cover many runs at once. Each is an in-toto statement in a signed envelope,
like a [run statement](05-run-statement.md). An audit package can also be [unsigned](#unsigned-audit-package).
`iltero_schemas` reads and verifies them; it never signs them.

- An **audit package** is an archive of the files gathered for an audit of one period. It holds the run statements of
  the runs that ended in it, the records they accept, the run list of each month of its period that has one, and any
  other file Iltero Platform adds. Its signed statement lists every file with its digest and size, except the statement
  itself, which is the archive's first file.
- A **run list** is a signed list of the runs Iltero Platform opened for one organization that were open at some
  time in one calendar month. Each list names the previous month's list by its digest, so a later change to a list you
  hold shows.

An audit package does not show that it holds every run of its period. Compare its runs with the run lists of the
period, and the run lists with your cloud provider's audit log, to find changes made outside a tracked run.

A run belongs to a package when it ended at or after `period_start` and before `period_end`. A month is a calendar
month in UTC (Coordinated Universal Time). Each month of the period that was not compared with a run list is reported
with a reason, in the period report and in `months_not_checked` of the population table. For either kind of package,
`month_not_ended_when_issued` means the month had not ended when the package says it was issued, so no run list for it
existed then. A run list you give beside the package for that month is used, and the month is then checked. A run list
inside the package that says it was issued after the package is used all the same, and is reported as the problem
`run_list_issued_after_the_package`. In an unsigned package, both rest on the issue time its holder wrote.

For each unit of a run, the package reports on the record the run statement names as the unit's subject, kept at
`units/<unit>/car.json`. Iltero Platform also adds every other record the run statement accepts for the unit, such as
the records of its earlier stages and the ones a later upload replaced, each at
`other-records/<unit>/<sha256 digest as 64 lowercase hex digits>.json`. A record is `policy_enforced` only when
every one of those other records is in the package or given beside it and no disagreement between it and another of
them fails it. A disagreement between two other records, or a replaced record that differs, is listed without failing
the record.

A run holds only when each file in `other-records/` is named by its own digest, is a record the run statement accepts
for that unit, is not the unit's subject record (the package keeps that one only in `units/`), and is the record its
name gives. A file that breaks one of these rules gives the run a problem (`other_record_not_named_by_its_digest`,
`other_record_not_listed_as_accepted`, `other_record_is_the_unit_subject`,
`other_record_wrong_file_in_the_package`), and none of its records is checked. A record the package does not hold is
looked for beside the package, keyed like a cited file, as `car.json`. A given file for it that is not that record is
the problem `other_record_wrong_file`, and a record found nowhere leaves the one you check `self_attested` with the
reason `other_records_not_given`.

The files another accepted record cites are not checked. A file in a run's folder that no record in a `units/` folder
cites is a problem of that run.

A package holds a file a record cites only when Iltero Platform added it. You can give the other cited files beside
the package, keyed as your own storage keeps them: `<run id>/<sha256 digest as 64 lowercase hex digits>/<path>`, where
`<path>` is the path the record cites, written as it is. A record is `<run id>/<digest>/car.json`. A file at the right
digest but at another path counts as not given. A record whose cited files all match by digest and size, and whose run
statement verifies, is checked without Iltero Platform. A given file with other bytes is the problem
`given_file_differs`. A record that cites a file neither in the package nor given is left unchecked.

## Example

An audit package archive lays out its files like this:

```text
audit-package-statement.json
runs/<run id>/run-statement.json
runs/<run id>/units/<unit>/car.json
runs/<run id>/other-records/<unit>/<sha256 hex digest>.json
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
        "size": 11742
      },
      "digest": {
        "sha256": "6cf36e41958fbd19556d1d958a930c102ffac35b8a22b948cf6d4315f5770065"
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

## Unsigned audit package

You can also read an **unsigned audit package**: an archive laid out the same way, without the files Iltero Platform
adds outside `runs/` and `run-lists/`, for any period, the current month included, and without a signature on its list
of files. Its first file is `unsigned-audit-package-statement.json`, plain canonical JSON with
the predicate type `https://iltero.com/statements/unsigned-audit-package/v1` and no `replaces`. It lists only files
under `runs/` and `run-lists/`, and neither statement file. You read it with `read_unsigned_audit_package`, and
`read_audit_package` refuses it with `package_not_signed`, as the unsigned reader refuses a signed package with
`package_is_signed`.

A run can be left out of an unsigned package without any sign unless the run list for its month is held. A run list
that a later one replaced may list fewer runs, and the package does not show that the one it holds is the latest.
For an audit, ask for a signed audit package of whole months.

Each run statement in an unsigned package is still checked against Iltero Platform's signature, and a record's trust
level comes from its own run statement, so leaving the package unsigned does not lower it. `policy_enforced` means
Iltero Platform accepted the record and signed the run statement that names it, never that the change met its checks.
What no key covers is the list of files, the package id, the server, the organization, the period and the issue time:
they are the holder's word. A month that had not ended when the package says it was issued has no run list, so its
runs may be missing. In the code, `package.signed` says which kind a read package is, and the period report says
`signed` for the package and `nothing_signed` when an unsigned package holds no run statement that verified and no run
list that verified.

## Population table

The population table is a CSV (comma-separated values) file. It has one row for each run and unit that an audit package
and its run lists name. Its 57 columns hold codes, never display words, so you can filter them in a spreadsheet. The
file starts with a UTF-8 byte order mark, ends every line with a carriage return and line feed, and quotes a field that
holds a comma, a semicolon, a double quote or a line break, as RFC 4180 describes. A list cell is canonical JSON, such
as `[]`. The run's columns include the state of the storage of its kept files when it opened and what its settings say
to do when that storage is not attested or none is connected, from the run statement. They are empty for a run known
only from a run list and for a run whose statement the package holds but does not rely on.

The first six columns describe the package and are the same on every row. `package_id` and `package_statement_digest`
name it; a package issued again keeps its id, so only the statement digest tells the two issues apart. `package_signed`
is `true` only when the package's signature verified when the table was made. `period_start` and `period_end` give the
period. `months_not_checked` lists each month of the period that was not compared with a run list, as `YYYY-MM:reason`,
and is `[]` when every month was checked. A package that holds and lists no run still gives one row, which holds only
these six columns and leaves the run columns empty, including `run_id`. A CSV file is not signed, so anyone can edit
any cell, `package_signed` included. Check the package itself.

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

A `record_check` of `checked` means that the verifier wrote a report for the record. It does not mean that the record
passed or was verified. Read it with `trust_level_reason`.

What a record says of itself, such as its verdict, evidence status and approvals, fills its row only when the record
was checked and has no problem. A record has a problem when it fails a check, its run statement does not hold for it,
Iltero Platform refused it or could not check it, it disagrees with another record of its unit in a way that fails
it, or a file given for another record the run statement accepts for its unit is not that record. `record_id` is
filled for every record that could be read: it is the record's own word for its id, kept as an identifier. On a
self-attested record, an approver's authority code comes from the record writer's copy of the reviewers the
environment required.

A record whose assertion bundle names a signing key your signing keys file does not list is treated as a record with a
problem: it is listed with the reason
[`signing_key_not_held`](06-verification-report.md#when-a-signing-key-is-not-listed) and is not counted. The columns for
what the record says of itself are empty. The record was not verified, which does not mean that it is wrong.

A run whose run statement names a signing key your file does not list is listed with the runs that have problems, with
the reason `key_not_trusted`. The run was not verified, and none of its records gets a verification report.

The table has a row for every run the package holds. It also has a row for every run a checked run list names as ended
in the period that the package holds no folder for. A month whose run list was not checked is named in
`months_not_checked`. The table travels with the period report, which carries the package id and the disclaimers.

The header and the one row of
`src/iltero_schemas/vectors/audit_package_population_tables/the_sample_package_with_its_cited_files_given.csv`,
trimmed: each `…` stands for the columns left out, or for the rest of a value.

```text
package_id,package_statement_digest,package_signed,…,run_id,held_in_package,…,unit,record_check,…,trust_level,trust_level_reason,…
6e0a1f52-…,sha256:f3893029…,true,…,0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43,true,…,root,checked,…,policy_enforced,run_statement,…
```

The facts of a period report (the package's totals, the records counted, every gap found, and the exceptions used) are
canonical JSON (RFC 8785, one fixed byte form for each JSON value). The counts are by verdict, evidence status, trust
level and its reason. They cover only records that were checked and have no problem, in runs that hold. Every other
record and run is named in a gap.

## Models and checks

- Audit package: `iltero_schemas.models.common.audit_package.AuditPackageStatement`, verified with
  `iltero_schemas.audit_package.verify_audit_package_statement`.
- Unsigned audit package: `iltero_schemas.models.common.audit_package.UnsignedAuditPackageStatement`, read with
  `iltero_schemas.audit_package.read_unsigned_audit_package_statement`.
- Run list: `iltero_schemas.models.common.run_list.RunListStatement`, verified with
  `iltero_schemas.run_list.verify_run_list`.
- Cited files: `iltero_schemas.audit_package.cited_files`.
- Population table: `iltero_schemas.audit_package.population_rows`, written with `population_csv`.
- Period report: `iltero_schemas.audit_package.period_report_facts`, written with `period_report_facts_json`.
- You supply the ES256 signature check, as for a run statement.
- Vectors: `audit_packages/`, `audit_package_archives/`, `audit_packages_invalid/`,
  `audit_packages_with_given_files/`, `audit_package_population_tables/`, `audit_package_period_reports/`, `csv_files/`,
  `run_lists/`, `run_lists_invalid/`, `run_list_chains/`, `unsigned_audit_package_archives/` and
  `unsigned_audit_package_statements/`.

Details: [docs.iltero.com](https://docs.iltero.com).
