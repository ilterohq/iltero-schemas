# Conformance vectors

A conformance vector is a sample input with the exact output a program that follows the contract must give. The
vectors ship inside the package, under `src/iltero_schemas/vectors/`, and you reach them at run time as
`iltero_schemas.vectors.VECTORS`. A program that reproduces every vector of the version it pins follows the
contract. A program that fails one must fail its build.

## Folders

| Folders | What they hold |
| --- | --- |
| `canonical/` | Sample values with their canonical bytes (RFC 8785) and digests. |
| `assertions/`, `assertions_invalid/`, `compiler/`, `evaluation/` | Assertions, refused assertions, their compiled policies, and inputs with each policy's expected result. |
| `contexts/`, `contexts_invalid/`, `events/` | Evaluation inputs and events. |
| `records/`, `records_invalid/`, `records_valid/`, `records_integrity_failed/` | Complete records, and changed records that must be refused, accepted, or caught by an integrity check. |
| `reports/`, `reports_expected/`, `reports_invalid/` | Verification reports, and the result each property must have. |
| `run_statements/`, `audit_packages/`, `run_lists/` and their `_invalid/` folders | Signed statements, signed with development keys listed in `signing_keys/`. |
| `scanner_reports/`, `scanner_observations/`, `scanner_check_mappings/`, `scanner_verdicts/` | Scanner reports in their kept form, and what each gives. |
| `admission/`, `attached_build_records/` | Image admission decisions and the manifests they read. |
| `opa/` | The OPA functions a compiled policy must not call. |

Each document folder has a `digests.json` that gives the digest of each file, keyed by its path in the folder.

## How a case is written

A folder that tests refusals holds a `cases.json`. Each case names a base document, the values to change, and what
must happen:

```json
{
  "name": "record_says_the_server_opened_a_run_without_pins",
  "vector": "iac/tracked_run.json",
  "set": {
    "/stages/plan/coverage/assertions_required/origin": "project_files",
    "/coverage/assertions_required/origin": "project_files"
  },
  "remove": [],
  "message": "exactly when the server opened the run"
}
```

Trimmed from `src/iltero_schemas/vectors/records_invalid/iac/cases.json`. `set` and `remove` use JSON Pointers
(RFC 6901). Apply them to the base document, read it with its model, and check that the refusal's text contains
`message`. A case of `records_integrity_failed/` gives `problems`, a list of `[where, what]` pairs, in place of
`message`.

## Reproduce them

- Read each valid document with its model, and compare its digest with `digests.json`.
- Compile each assertion and compare the bytes with `compiler/`.
- Run each compiled policy over each case of `evaluation/` with the pinned Open Policy Agent (OPA) release, and compare
  the result:

```bash
opa eval --format json --strict-builtin-errors \
  --capabilities capabilities.json \
  --data ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.rego \
  --stdin-input \
  'data.iltero.assertions["ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"].evaluate' < input.json
```

`capabilities.json` ships as `iltero_schemas/opa/capabilities.json` (`iltero_schemas.opa.CAPABILITIES`), the `.rego`
file is in `compiler/`, and `input.json` is a case's `input` from `evaluation/`. OPA returns a list of one result.

Before every run, compare the SHA-256 of the OPA binary with the digest `iltero_schemas.opa.OPA_RELEASE_PIN` gives
for your platform, and refuse a binary that differs.

Vectors belong to the version that ships them. To upgrade, move your exact pin and reproduce the new version's
vectors.

Details: [docs.iltero.com](https://docs.iltero.com).
