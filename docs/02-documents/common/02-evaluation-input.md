# Evaluation input

An evaluation input (`kind: AssuranceContext`) is the one JSON document the policy reads for one assertion about one
subject. The Iltero CLI writes it at each stage, runs the policy over it, and keeps a copy beside the record. The event
names the input by its digest, so you can check that the kept copy is the one the policy read.

## Example

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "AssuranceContext",
  "evaluation": {
    "id": "eval_001",
    "activity": "iac_change",
    "stage": "plan",
    "assertion": {
      "id": "ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED",
      "version": "1.0.0"
    },
    …
  },
  "organization_scope": {
    "environment": {
      "name": "production",
      "production": true,
      …
    },
    …
  },
  "reference_time": {
    "value": "2026-09-16T18:05:00Z",
    "source": "runner_clock"
  },
  "subject": {
    "kind": "resource",
    "key": "sha256:b4a6e085a27299da641df0f6014d58551f6af1a059c92d76e75d8ac3b1cba193",
    …
  },
  "resource": {
    "id": "aws_db_instance.payments",
    "type": "aws_db_instance",
    "after": {
      "storage_encrypted": true,
      "publicly_accessible": false,
      …
    },
    …
  },
  "approvals": null,
  …
}
```

Trimmed from `src/iltero_schemas/vectors/contexts/iac/plan_resource.json`. `…` marks a cut.

## Fields

| Field | Meaning |
| --- | --- |
| `evaluation` | Which assertion is evaluated, in which activity and at which stage. |
| `organization_scope` | The organization, workspace and environment, including whether the environment is production. |
| `reference_time` | The time expiry and ordering checks use, and whether it came from Iltero Platform or the runner's clock. |
| `subject` | The one thing this evaluation is about, named by a stable key. |
| `source` | The repository, commit and branch the change comes from. |
| `change`, `plan`, `resource`, `deployment` | The change and what it did, as the IaC tool reports it. |
| `artifact`, `tests`, `vulnerability_findings` | The built image, its test reports and its vulnerability scans. |
| `approvals`, `evaluations`, `commit_review`, `verified_source` | Parts only Iltero Platform holds, such as approvals and code review. |

Each stage carries only the parts it needs; the others are `null`. A part only Iltero Platform holds is an unknown
marker in a local run, such as `{"__unknown": true, "reason": "not_supplied_by_the_server"}`. A comparison that reads
it is `unknown`. The result is `unknown` too, unless the other comparisons already decide it.

## Model and checks

- Model: `iltero_schemas.models.common.context.AssuranceContext`. An input is at most 16 MiB of canonical JSON.
- Vectors: `contexts/` (valid inputs) and `contexts_invalid/` (refused ones, with the expected message).

Details: [docs.iltero.com](https://docs.iltero.com).
