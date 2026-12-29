# Run statement

A run statement is what Iltero Platform signs when a tracked run ends. It names the records it accepted, by their
digests, how the run ended, and what it served each stage. It is the one document that can raise a record's trust
level to `policy_enforced`. A local run has no run statement.

It is an in-toto statement (a standard JSON statement about some files) inside a Dead Simple Signing Envelope (DSSE),
a signed wrapper.

## Example

The envelope, from `src/iltero_schemas/vectors/run_statements/iac/tracked_run.json`, with its base64 `payload` and
its signature cut:

```json
{
  "payloadType": "application/vnd.in-toto+json",
  "signatures": [
    {
      "keyid": "dev-server-signing-key",
      …
    }
  ],
  …
}
```

Its payload, decoded and trimmed:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicate": {
    "run": {
      "activity": "iac_change",
      "ending": "abandoned",
      "id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43",
      …
    },
    "units": [
      {
        "stages": [
          {
            "accepted_records": [
              {
                "counts": true,
                "digest": "sha256:59b9db68b379691744daf07cec6f9779a61b11dbeec9b6b386ac9875776c9c6f",
                …
              }
            ],
            …
          }
        ],
        "unit": "root",
        …
      }
    ],
    …
  },
  "predicateType": "https://iltero.com/statements/run-close/v1",
  "subject": [
    {
      "digest": {
        "sha256": "59b9db68b379691744daf07cec6f9779a61b11dbeec9b6b386ac9875776c9c6f"
      },
      "name": "root"
    }
  ]
}
```

Each `subject` entry is one unit and the digest of the record Iltero Platform accepted for it. That digest is the one
the [README example](../../../README.md#read-a-record) prints for `records/iac/tracked_run.json`.

## Fields

| Field | Meaning |
| --- | --- |
| `subject` | The records accepted, one per unit, each by its SHA-256 digest. |
| `predicate.run` | The run: its id, activity, environment, who started it, and how and when it ended. |
| `predicate.units` | For each unit and stage, the records accepted and what Iltero Platform served the stage. |
| `predicate.settings` | The settings the run was held to, such as the allowed pipeline definitions, and what to do when the kept files' storage is not attested or none is connected (`run_refused` or `run_opened`). |
| `predicate.kept_file_storage` | The state of the storage of the run's kept files when the run opened (`attested`, `not_attested` or `no_storage`), why it was not attested, and Iltero Platform's most recent check of it by id and time. |
| `predicate.gaps` | What the run left unanswered or refused, and the records it received but could not check. A record can be refused because of its kept files: an infrastructure change's or an image build's at `plan`, an image deploy's at `pre_deploy`. |

Attestation shows that, when the run opened, the storage this run's kept files go to kept files where they cannot be
deleted before the retention period ends. It does not show this run's files were written there. A copy of a kept file
can still be checked against the digest its record names.

## Model and checks

- Model: `iltero_schemas.models.common.run_statement.RunStatement`. Verify the envelope with
  `iltero_schemas.statement.verify_run_statement`, then compare it with the record with
  `iltero_schemas.statement.compare_record`.
- The package holds no cryptography: you supply the signature check for ES256 (the Elliptic Curve Digital Signature
  Algorithm, ECDSA, over the P-256 curve with SHA-256).
- Vectors: `run_statements/`, `run_statements_invalid/` and `run_statements_valid/`.

Details: [docs.iltero.com](https://docs.iltero.com).
