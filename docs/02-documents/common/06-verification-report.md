# Verification report

A verification report (`kind: VerificationReport`) says what a verifier found when it checked one record. It gives
the record a trust level and a result for each of 21 properties, such as whether the record's files are intact. A
verifier writes it from the record, the files the record kept and, when you have them, the run's run statement and the
server's signing keys file.

The signing keys file (`kind: SigningKeys`) lists the public keys one server signs with. This package ships no keys:
you give the verifier the file of the server that opened the run. Without it, no signature can be verified.

A report has no overall verdict, and never establishes compliance with a framework.

## Example

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "VerificationReport",
  "record": {
    "uuid": "33a12410-4244-5439-9b2c-56dd6516b8a7",
    "digest": "sha256:2572ae290429bc605e69127ccac9637fbb42d473a890eeb549cafd818d5064aa"
  },
  "trust_level": {
    "level": "policy_enforced",
    "reason": "run_statement"
  },
  "trust_root": {
    "key_id": "dev-server-signing-key"
  },
  "signing_keys_file": {
    "operator": "Iltero conformance vectors",
    "server": "development",
    "issued_at": "2026-09-01T00:00:00Z",
    "expires_at": null,
    "digest": "sha256:4d23110830af1fa0be7cf3f0af58e43ae6fb1afa94846179ae7bddfe37813fe0"
  },
  …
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
| `trust_level` | `policy_enforced` when the record's files are intact, a run statement signed by a trusted key accepts the record and agrees with it, and no other record of its unit that the verifier must compare is missing or contradicts it. Every other record is `self_attested`, and the `reason` says why. |
| `trust_root` | The id of the key that signed the run statement (`key_id`), or `null` when no run statement was verified. |
| `signing_keys_file` | The signing keys file you gave the verifier: who operates the server (`operator`), the `server`, when the file was issued (`issued_at`), when it expires (`expires_at`, `null` when it has no such date) and its `digest`. `null` when you gave none. |
| `stage_signing_keys_file_digests` | For each stage, the digest of the signing keys file the stage says it checked its assertion bundle against. `null` for a stage that loaded the project's own assertions, or no assertion bundle. It may differ from the digest in `signing_keys_file`, for example after the server's operator issued a newer file, and a difference is not a failure. The verifier checks signatures only with the file in `signing_keys_file`. |
| `run_statement` | What reading the run statement found, or `null` when none was given. |
| `unit_records` | What comparing the record with the other records of its unit and run found: the compared records by digest, and each place where a stage, a part of the change, the evidence register or a fixed part reads differently from the reference record of its stage; evidence entries count once for each record and reason, with the number affected and the first path. A disagreement the record is one side of makes it `self_attested` with the reason `records_of_the_unit_disagree`, unless its integrity failed or the run statement refuses it, did not check it, or does not hold for it; when a run statement verified, a disagreement fails the record only when both records count at a stage of the unit, or when it is about a fixed part, such as the unit or the redaction policy, and the statement accepted both records. A record a later attempt replaced may hold its stages, change and evidence otherwise, and that stays a finding. When the verifier is required to compare every record the statement accepts for the unit (counting or replaced), `accepted_records_not_given` lists, by stage and digest, each one you did not give, and an empty list means none is missing; one not given makes the record `self_attested` with the reason `other_records_not_given`. `accepted_records_with_a_wrong_file` lists each one for which the file you gave is not that record; it makes the record `self_attested` with the reason `other_record_wrong_file`. `accepted_records_not_read` lists each one the verifier left unread, though you may have given it, because it compares at most 64 other records of a unit and run (`MAX_UNIT_RECORDS`; the records that count at a stage are read first), so a record of a unit with more accepted records cannot be `policy_enforced`; it also gives the reason `other_records_not_given`. The reasons apply in this order, the first that holds winning: `integrity_failed`, the run statement's own reasons (`refused_by_server`, `not_checked_by_the_server`, `run_statement_does_not_hold`), `records_of_the_unit_disagree`, `other_record_wrong_file`, `run_statement_key_not_held`, `signing_key_not_held`, `runtime_files_not_given`, `other_records_not_given`. All three lists are `null` when the verifier was not required to compare every accepted record, or no run statement verified, which does not mean nothing is missing. `unit_records` is `null` when no other record of its unit and run and the lists are `null`. |
| `properties` | One result per property: a `state` (such as `verified`, `failed`, `claimed_by_record` or `not_assessed`), a `reason` and a `detail`. |

The report names the signing keys file you gave the verifier. This does not mean that the file is genuine, or that a
signature was verified with it. Compare its `digest` with the file the server serves now. The report cannot show that
a key was withdrawn after `issued_at`. Signatures still verify under a file past its `expires_at`, so compare that
date with the date of the report.

The digest covers the file's exact bytes, so copy the file unchanged. A copy with a lost final newline or changed line
endings lists the same keys but has another digest.

`deployment_coverage` is never `verified`: one record cannot show a deployment that left no record.

## When a signing key is not listed

The reason `signing_key_not_held` means that a stage's assertion bundle names a signing key your signing keys file
does not list, or that you gave no file, and no other check failed. The record is `self_attested`, every property is
`could_not_decide` with the same reason, and the detail of `integrity` names the first such key. The bundle's
signature was not checked, so the record is not verified. Your file may be an earlier issue or another server's, the
bundle may not be the server's, or the record may have been changed. To find out:

1. Get the current signing keys file of the server that opened the run.
2. Check the record again with that file.

`stage_signing_keys_file_digests` shows which file each stage says it had, which can help you find the right one. It is
the record's own word, so still get the file from the server.

If the key is still not listed, do not rely on the record, and ask the server's operator about the key.

A bundle's key that the file lists as revoked is a failure instead: the reason is `integrity_failed`.

The reason `run_statement_key_not_held` means that the run statement names a signing key your signing keys file does not
list, or that you gave no file. The statement's signature was not checked, so nothing it says is used. The record is
`self_attested`, and its properties rest on the record alone. Your file may be an earlier issue or another server's, or
the statement may be forged. The report cannot tell which, so treat this as a problem and follow the same steps. When a
bundle's key is not listed either, this reason still comes first.

A run statement does not hold when its signature is wrong, when your file lists its key as revoked or for another
server, or when it differs from the record. The reason is then `run_statement_does_not_hold`.

## Model and checks

- Model: `iltero_schemas.models.common.verification.VerificationReport`. Write one with
  `iltero_schemas.verifier.verification_report` (give it the other records you hold of the unit, or none, and say
  whether it must compare every accepted record with `every_accepted_record_required`, which accepted records you gave
  a wrong file for with `records_given_with_a_wrong_file`, and which it left unread with `records_not_read`), which
  opens no file and reads no clock. It returns a `VerificationReportWithProblems`: the report, and the problems found
  when the record was checked against its kept files.
- Vectors: `reports/`, `reports_expected/` (the result each property must have) and `reports_invalid/`.

Details: [docs.iltero.com](https://docs.iltero.com).
