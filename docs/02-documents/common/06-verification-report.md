# Verification report

A verification report (`kind: VerificationReport`) says what a verifier found when it checked one record. It gives
the record a trust level and a result for each of 21 properties, such as whether the record's files are intact. A
verifier writes it from the record, the files the record kept, this package's trusted keys and, when you have it, the
run's run statement.

A report has no overall verdict, and never establishes compliance with a framework.

## Example

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "VerificationReport",
  "record": {
    "uuid": "33a12410-4244-5439-9b2c-56dd6516b8a7",
    "digest": "sha256:c76d5451f947fca77a46ff3be82b68289f78d68746dbcf03d2fefc7f222d45fe"
  },
  "trust_level": {
    "level": "policy_enforced",
    "reason": "run_statement"
  },
  "trust_root": {
    "key_id": "dev-run-statements",
    "listed_in": "iltero",
    …
  },
  "properties": {
    "integrity": {
      "state": "verified",
      "reason": "run_statement",
      "detail": null
    },
    "deployment_coverage": {
      "state": "not_assessed",
      "reason": null,
      "detail": null
    },
    …
  },
  …
}
```

Trimmed from
`src/iltero_schemas/vectors/reports/iac/verification_report_tracked_run_with_its_run_statement.json`, the report of
`src/iltero_schemas/vectors/records/iac/tracked_run_deployed.json`. `…` marks a cut.

## Fields

| Field | Meaning |
| --- | --- |
| `record` | The record checked, by its universally unique identifier (UUID) and its digest. |
| `trust_level` | `self_attested` when nothing signed backs the record; `policy_enforced` when a run statement signed by a trusted key lists the record as accepted, the record differs from it in nothing, and the record disagrees with no other record of its unit and run that the statement lists. |
| `trust_root` | The key that signed the run statement, and the trust file that lists it. |
| `run_statement` | What reading the run statement found, or `null` when none was given. |
| `unit_records` | What comparing the record with the other records of its unit and run found: the compared records by digest, and each place where a stage, a part of the change, the evidence register or a fixed part reads differently from the reference record of its stage; evidence entries count once for each record and reason, with the number affected and the first path. A disagreement the record is one side of makes it `self_attested` with the reason `records_of_the_unit_disagree`, unless its integrity failed or the run statement refuses it, did not check it, or does not hold for it; when a run statement verified, only a disagreement with a record the statement lists counts, and any other stays a finding. `null` when no other record of the unit and run was given. |
| `properties` | One result per property: a `state` (such as `verified`, `failed`, `claimed_by_record` or `not_assessed`), a `reason` and a `detail`. |

`deployment_coverage` is always `not_assessed`: one record cannot show a deployment that left no record.

## Model and checks

- Model: `iltero_schemas.models.common.verification.VerificationReport`. Write one with
  `iltero_schemas.verifier.verification_report` (give it the other records you hold of the unit, or none), which
  opens no file and reads no clock. It returns a `VerificationReportWithProblems`: the report, and the problems found
  when the record was checked against its kept files.
- Vectors: `reports/`, `reports_expected/` (the result each property must have) and `reports_invalid/`.

Details: [docs.iltero.com](https://docs.iltero.com).
