# IaC change and runtime check

A record's `change` field describes what the change was. For changes made with an infrastructure-as-code (IaC) tool,
such as Terraform, it takes one of two shapes:

- **IaC change** (`activity: iac_change`): one unit's plan and, once applied, what the deployment did and what reading
  the resources back found. Its stages are `plan`, `pre_deploy`, `post_deploy` and `post_verify`.
- **Runtime check** (`activity: iac_runtime_check`): a run that reads what is deployed in one environment and changes
  nothing. Its only stage is `runtime`. It is never a deployment.

## Example: an IaC change

```json
{
  "change": {
    "activity": "iac_change",
    "deployment": {
      "apply": {
        "changes": [
          {
            "action": "create",
            "address": "local_file.manifest",
            "outcome": "applied",
            "outcome_from": "apply_log",
            …
          },
          …
        ],
        "outcomes_from": "apply_log",
        …
      },
      …
    },
    "digest": "sha256:8b7bd731dfb6b21a5b23f7309fe1d1bb03fca5fec98c13825c9152b709528a17",
    "drift_check": {
      "differences_count": 0,
      "resources_read": 11,
      "tool": "terraform",
      …
    },
    "plan": {
      "applyable": true,
      "complete": true,
      "digest": "hmac-sha256:7d4be5becb78b465e3f0ee31e193a8550f71c9642539294eb87d9fae759d43c3",
      "tool": "terraform",
      …
    },
    …
  },
  …
}
```

Trimmed from `vectors/records/iac/tracked_run_post_verify.json`. `…` marks a cut.

| Field | Meaning |
| --- | --- |
| `digest` | The change digest: one plan, of one unit, for one environment. |
| `plan` | The plan the run evaluated, by its digest, and whether the tool says it is complete and can be applied. |
| `deployment` | What the apply did to each planned change, and where each outcome is known from. |
| `drift_check` | What two readings of the deployed resources after the apply found, compared with the IaC tool's state. |
| `identity`, `replan_check` | The cloud identity of each resource, and the comparison with a later re-plan, when there is one. |

## Example: a runtime check

```json
{
  "change": {
    "activity": "iac_runtime_check",
    "read_at": "2026-12-04T21:06:49Z",
    "resolutions": [
      {
        "resolution": {
          "address": "aws_db_instance.fails",
          "outcome": "matched_by_identifier",
          "unit": "database",
          …
        },
        …
      },
      …
    ],
    "unresolved_resources_digest": "sha256:7402d26d0db2f82518f0798d6558bc970c406131eea88ccb8a52e2752651e8a9",
    …
  },
  …
}
```

Trimmed from `vectors/records/iac/tracked_run_runtime_check.json`. The reading covers a whole environment, so each
record keeps only the resources that belong to its own unit. The resources that belong to no unit are listed once
for the run, in an `UnresolvedResources` document.

## Models and checks

- Models: `iltero_schemas.change_types.IacChange` and `iltero_schemas.change_types.IacRuntimeCheck`, read as part of
  the record.
- Vectors: the `records/iac/` files, with `local_run*` records of local runs and `tracked_run*` records of tracked
  runs, and `identities/` for resource identities.

Details: [docs.iltero.com](https://docs.iltero.com).
