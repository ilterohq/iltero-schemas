# How Iltero works

Iltero checks each change to your infrastructure or container images against rules you choose, and keeps a record of
what it checked. This page goes from the rule to the record, one step at a time. Each step shows a related sample,
trimmed from a file in the package's conformance vectors; the samples are not one chain. `…` marks a cut.

## On this page

- [Write an assertion](#write-an-assertion)
- [Compile it to a policy](#compile-it-to-a-policy)
- [Evaluate it at each stage](#evaluate-it-at-each-stage)
- [Get an event](#get-an-event)
- [Collect the events in a record](#collect-the-events-in-a-record)
- [Sign the run](#sign-the-run)
- [Give the record a trust level](#give-the-record-a-trust-level)
- [Terms](#terms)

## Write an assertion

An assertion is a rule about infrastructure or a built image, written in YAML. It says what must be true, at which
stage it is checked, and what it is about. This one checks that a production database is encrypted, not
publicly accessible, keeps backups for at least seven days, and avoids the small db.t3 classes:

```yaml
# src/iltero_schemas/vectors/assertions/ACME.IAC.RESOURCE.AWS.RDS.PRODUCTION_SETTINGS.yaml
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.AWS.RDS.PRODUCTION_SETTINGS
  version: "1.0.0"
  title: >-
    A production RDS instance is encrypted, not publicly accessible, keeps backups for at least 7 days and avoids
    small t3 classes
  description: >-
    In an environment marked production, an RDS instance the change defines passes this assertion when its storage is
    encrypted, it is not publicly accessible, it keeps automated backups for at least seven days, and its class is
    neither db.t3.micro nor db.t3.small, the small t3 classes. It does not show that backups succeed, that the
    instance's security groups block the internet, or which key encrypts the storage, and it does not cover Aurora
    clusters or their instances.
  remediation: >-
    Set storage_encrypted to true, publicly_accessible to false and backup_retention_period to 7 or more, and use an
    instance class other than db.t3.micro or db.t3.small. Do not change storage_encrypted on an existing instance:
    Terraform would delete the database and create an empty one.
spec:
  change_type: iac_change
  stage: plan
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: aws
        resource_types: [aws_db_instance]
  when:
    path: organization_scope.environment.production
    equal: true
  assert:
    all:
      - path: resource.after.storage_encrypted
        equal: true
      - path: resource.after.publicly_accessible
        equal: false
      - path: resource.after.backup_retention_period
        greater_than_or_equal: 7
      - path: resource.after.instance_class
        not_in: [db.t3.micro, db.t3.small]
```

## Compile it to a policy

The package compiles each assertion into a policy for Open Policy Agent (OPA), an open-source policy engine. The same
assertion always gives the same bytes, so anyone can compile it again and compare:

```text
# src/iltero_schemas/vectors/compiler/ACME.IAC.RESOURCE.AWS.RDS.PRODUCTION_SETTINGS.rego
package iltero.assertions["ACME.IAC.RESOURCE.AWS.RDS.PRODUCTION_SETTINGS"]

assertion_id := "ACME.IAC.RESOURCE.AWS.RDS.PRODUCTION_SETTINGS"
# …
```

Every Iltero program runs the one OPA release the package pins.

## Evaluate it at each stage

A stage is a point in a change's life where assertions are checked:

| Stage | What is checked |
| --- | --- |
| `plan` | The change before anyone approves it: an infrastructure-as-code (IaC) tool's plan, or the image a build pushed. |
| `pre_deploy` | The change at the gate before it is deployed: approvals, earlier results and code review. |
| `post_deploy` | What the deployment did. |
| `post_verify` | What runs after the deployment, read back. |
| `runtime` | The resources deployed in one environment, read outside any change. |

An IaC change uses the first four stages. An image build, and an external image scan of an image you did not
build, are checked at `plan`. An image deploy is checked at `pre_deploy`, `post_deploy` and `post_verify`. A runtime
check uses `runtime` only.

At a stage, the policy reads an evaluation input: one JSON document about one subject, such as one database.

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "AssuranceContext",
  "evaluation": {
    "id": "eval_001",
    "activity": "iac_change",
    "stage": "plan",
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
  "resource": {
    "id": "aws_db_instance.payments",
    "after": {
      "storage_encrypted": true,
      "publicly_accessible": false,
      …
    },
    …
  },
  …
}
```

Trimmed from `src/iltero_schemas/vectors/contexts/iac/plan_resource.json`.

## Get an event

Each evaluation gives an event: the result of one assertion about one subject, and what is needed to reproduce it.

```json
{
  "assertion": {
    "id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
    "version": "1.0.0",
    "digest": "sha256:0b56c6e51a80bb3e0bf7456743ed99ea69cfe5089cb68bedf1d384551bd78ee2"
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
    …
  },
  …
}
```

Trimmed from `src/iltero_schemas/vectors/events/iac/plan_pass.json`. A status is `pass`, `fail`, `unknown`,
`not_applicable`, `not_evaluated` or `error`.

## Collect the events in a record

The Change Assurance Record (CAR), or record, holds what happened to one change, stage by stage. Its verdict says what
the required checks came to. Its evidence status says whether the evidence behind the verdict has gaps.

```json
{
  "apiVersion": "iltero.com/v1",
  "evidence_status": {
    "reasons": [],
    "value": "whole"
  },
  "kind": "ChangeAssuranceRecord",
  "run": {
    "id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43",
    "opened_by": "server"
  },
  "verdict": {
    "stage": "plan",
    "value": "not_met",
    …
  },
  …
}
```

Trimmed from `src/iltero_schemas/vectors/records/iac/tracked_run.json`.

## Sign the run

A tracked run is a run Iltero Platform opened. When it ends, Iltero Platform signs a run statement: the records it
accepted, by their digests, and what it served each stage. A local run, one the Iltero CLI opened on its own, has no
run statement.

## Give the record a trust level

A verifier checks a record and writes a verification report. The report gives the record a trust level:

- `self_attested`: nothing valid and signed backs the record, so it rests on its own word.
- `policy_enforced`: the record's files are intact, a run statement signed by a trusted key accepts the record and
  agrees with it, and no other record of its unit contradicts it.

A trust level says what Iltero Platform accepted. It never says that the infrastructure meets a framework.

## Terms

| Term | Meaning |
| --- | --- |
| Iltero Platform | Iltero's server, or a compatible self-hosted server. It opens tracked runs and signs run statements. |
| tracked run | A run Iltero Platform opened. Its record says `run.opened_by: server`. |
| local run | A run the Iltero CLI opened on its own. Its record says `run.opened_by: local`. |
| stage | A point in a change's life where assertions are checked. |
| assertion | A rule about infrastructure or a built image, written in YAML. |
| record | The Change Assurance Record (CAR): what happened to one change, stage by stage. |
| run statement | The statement Iltero Platform signs when a tracked run ends. |
| trust level | `self_attested` or `policy_enforced`: how far a record can be relied on. A verifier gives it. |
| digest | `sha256:` and the SHA-256 of a value's canonical JSON (RFC 8785), or of a file's bytes. |
| conformance vector | A sample input with its exact expected output. See [Conformance vectors](03-conformance-vectors.md). |

Details: [docs.iltero.com](https://docs.iltero.com).
