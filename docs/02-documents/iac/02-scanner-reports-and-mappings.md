# Scanner reports and scanner check mappings

A scanner, such as Checkov, Trivy or Prowler, is a program of its own that the pipeline or the Iltero CLI runs. Two
documents tie each of its results to an assertion. A scanner's verdict stays the scanner's word.

- A **scanner check mapping** (`kind: ScannerCheckMapping`) says which checks of which scanner decide which
  assertion, at which stage and at which scanner versions. You write your project's own, or Iltero Platform serves a
  signed one.
- **Scanner observations** (`kind: ScannerObservations`) are what a stage read from one scanner's report: each result,
  matched to a resource of the plan. The stage keeps the report itself beside the record, so you can read it again.

## Example: a scanner check mapping

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "ScannerCheckMapping",
  "metadata": {
    "id": "ACME.SCANNER_CHECKS.PAYMENTS",
    "version": "1.0.0"
  },
  "spec": {
    "assertion_mappings": [
      {
        "assertion": {
          "id": "ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",
          "version": "1.0.0",
          "digest": "sha256:09ed0c1b59b391fb94bc1ffad7d295b1981ef2e817f3c1ec58de34411ca1d13f"
        },
        "scanner_checks": [
          {
            "tool": "checkov",
            "stage": "plan",
            "rule_ids": ["CKV_AWS_16"],
            "tool_version_constraint": ">=3,<4",
            "input_kind": "plan",
            "subject_match": "exact_address",
            "paths_read": ["storage_encrypted"]
          }
        ]
      },
      …
    ]
  }
}
```

Trimmed from `src/iltero_schemas/vectors/scanner_check_mappings/iac/payments.json`. `…` marks a cut.

## Example: scanner observations

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "ScannerObservations",
  "results": [
    {
      "decision": "fail",
      "plan_address": "aws_db_instance.missing",
      "rule_id": "CKV_AWS_16",
      "suppressed": false,
      …
    },
    …
  ],
  "ran_by": "pipeline",
  "tool": "checkov",
  "tool_version": "3.3.8",
  …
}
```

Trimmed from `src/iltero_schemas/vectors/scanner_observations/iac/rds_checkov.json`. Checkov 3.3.8 falls in the
mapping's range `>=3,<4`, so a stage that applies the payments mapping reads this failure for
`ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED`.

An assertion with `assert: null` has no rule of its own: only the scanner checks mapped to it decide it. A run can
also require a scanner, or any one of a group of scanners. When at least one scanner of such a group evaluated an
assertion about a subject, and each one that did gave no usable result (it did not run, its version is not allowed,
or its report holds no result of the mapped checks or none at all), another evaluator's `pass` or `not_applicable`
for that assertion and subject is dropped. A `fail` or an `unknown` still stands.

A run may have no scanner result for an assertion with `assert: null`. If the run did not require one, the plan stage
is not `incomplete` for that reason, and its verdict can be `met`. The evaluation stays `not_evaluated`, and the
evidence status is `has_gaps` with the reason `checks_no_scanner_decided`. A report Iltero could not use, or a result
suppressed in the source, still counts as a check that was not made. To make sure such a check is decided, require a
scanner that also reports the resources that pass, such as Checkov, on its own rather than as one of a group.

An assertion that has a rule of its own can also pass on a scanner's result alone. This happens when its rule was not
evaluated, for example because Open Policy Agent (OPA), the engine that runs the rule, was not available. The verdict
can still be `met`, but the evidence status is `has_gaps` with the reason `own_condition_not_evaluated`.

## Models and checks

- Models: `iltero_schemas.models.iac.scanner_check_mapping.ScannerCheckMapping` and
  `iltero_schemas.models.iac.scanner_observations.ScannerObservations`.
- Vectors: `scanner_check_mappings/`, `scanner_reports/iac/` (reports in the kept form, with their cases),
  `scanner_observations/` (what each report gives) and `scanner_verdicts/` (the verdict each subject gets).

Details: [docs.iltero.com](https://docs.iltero.com).
