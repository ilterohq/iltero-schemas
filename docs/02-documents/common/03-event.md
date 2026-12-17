# Event

An event (`AssuranceEvent`) is the result of one assertion about one subject. It also says where the result came
from, so you can reproduce it: the input, the policy engine and the assertion's source. Events have no `kind`: they
travel inside a [record](04-record.md) and in the events file each stage keeps.

## Example

```json
{
  "assertion": {
    "id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
    "version": "1.0.0",
    "digest": "sha256:363672bedffd12abcb8ca4dde27fc253ea5d6180994c4a781a7ab382d2e5000e"
  },
  "subject": {
    "kind": "resource",
    "key": "sha256:b4a6e085a27299da641df0f6014d58551f6af1a059c92d76e75d8ac3b1cba193",
    …
  },
  "evaluation": {
    "activity": "iac_change",
    "stage": "plan",
    "status": "pass",
    "policy_reason": "assert: true",
    …
  },
  "provenance": {
    "input_digest": "sha256:634949b8b2ce11c8bf968dd798be85b9236901a7284637cc935df9be409e5bfe",
    "evaluator": {
      "engine": "opa",
      "version": "1.23.2",
      …
    },
    "assertion_source": "contract_starter",
    …
  },
  "observed_at": "2026-09-16T18:05:00.000Z"
}
```

Trimmed from `src/iltero_schemas/vectors/events/iac/plan_pass.json`. `…` marks a cut.

## Fields

| Field | Meaning |
| --- | --- |
| `assertion` | The assertion's id, version and the digest of its document. |
| `subject` | What the result is about, named by the same key as in the evaluation input. |
| `evaluation` | The activity, the stage, the status and the reason for it. |
| `provenance` | The run, the input's digest, the evaluator (OPA or a scanner), the policy bundle and where the assertion came from. |
| `observed_at` | When the stage observed the change. Every event of one stage carries the same value. |

A status is `pass`, `fail`, `unknown`, `not_applicable`, `not_evaluated` or `error`. A policy gives the first four;
only the program that ran it gives `not_evaluated` and `error`. When OPA and a scanner both decide one assertion
about one subject, their results combine into one. A result that decided something beats one that did not: `fail`
beats `unknown`, `unknown` beats `pass`, and `pass` beats `not_applicable`. `error` and `not_evaluated` decided nothing,
so they stand only when no evaluator decided, and `error` beats `not_evaluated`.

## Model and checks

- Model: `iltero_schemas.models.common.event.AssuranceEvent`.
- Vectors: `events/`, and the events inside every record of `records/`.

Details: [docs.iltero.com](https://docs.iltero.com).
