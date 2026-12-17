# Record

A Change Assurance Record (CAR), or record, is the record of one attempted change for one unit of one run. A unit is
the part of a project that a run plans, builds or deploys as one. The Iltero CLI writes the record, stage by stage,
whatever the outcome. Iltero Platform, verifiers and auditors read it.

A record holds what was checked and how it came out. It never establishes compliance with a framework.

## Example

```json
{
  "apiVersion": "iltero.com/v1",
  "change": {
    "activity": "iac_change",
    …
  },
  "evidence_status": {
    "reasons": [],
    "value": "whole"
  },
  "expected_stages": ["plan", "pre_deploy", "post_deploy", "post_verify"],
  "kind": "ChangeAssuranceRecord",
  "metadata": {
    "uuid": "33a12410-4244-5439-9b2c-56dd6516b8a7"
  },
  "run": {
    "id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43",
    "opened_by": "server"
  },
  "stages": {
    "plan": {
      "enforcement_mode": "enforcing",
      "events": {
        "count": 5,
        "digest": "sha256:abd263fb629c0f4ed872d544cc9094613dc46d1c6a49ffe5a5fe467e67d7a080",
        "path": "units/root/plan/events.json"
      },
      "observed_at": "2026-09-22T00:00:00.000Z",
      "verdict": {
        "value": "not_met",
        …
      },
      …
    }
  },
  "unit": "root",
  "verdict": {
    "stage": "plan",
    "value": "not_met",
    …
  },
  …
}
```

Trimmed from `src/iltero_schemas/vectors/records/iac/tracked_run.json`. `…` marks a cut.

## Fields

| Field | Meaning |
| --- | --- |
| `run` | The run's id, and who opened it: `server` for a tracked run, `local` for a local run. |
| `unit`, `subject` | The unit, the environment and the source code the change is about. |
| `expected_stages`, `stages` | The stages the run expects, and what each stage that reported did, with its events. |
| `change` | What the change was, in the shape of its activity: an IaC change, a runtime check, an image build or deploy. |
| `verdict` | What the required checks came to: `met`, `not_met`, `undecided` or `incomplete`. |
| `evidence_status` | `whole`, or `has_gaps` with every reason for a gap. |
| `evidence_refs` | Every file the record cites, each with its digest, in order of the files' paths (UTF-8 bytes). |

Sensitive values, such as credentials in a plan, are replaced by a marker that says why they were hidden.
Fixed values a plan repeats from its configuration and variables are hidden too, whether or not they are sensitive.

## Model and checks

- Model: `iltero_schemas.models.common.car.CAR`. It checks the record's shape and its own rules.
- Vectors: `records/` (valid records), `records_invalid/` (refused), `records_valid/` (changed but still accepted)
  and `records_integrity_failed/` (edited values an integrity check catches).

Details: [docs.iltero.com](https://docs.iltero.com).
