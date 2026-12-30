# Assertion

An assertion (`kind: TechnicalAssertion`) is a rule about infrastructure or a built image. You write it in YAML. It
says what must be true, at which stage of a change it is checked, and what it is about. This package compiles it into
a policy for Open Policy Agent (OPA), and the Iltero CLI and Iltero Platform run that policy.

## Example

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

## Fields

| Field | Meaning |
| --- | --- |
| `metadata.id` | The assertion's id. Its dot-separated parts name the namespace, change type, target and check. `ILT` is Iltero's own namespace. |
| `metadata.version`, `metadata.title` | A version such as `1.0.0`, and a one-line title that states what must be true. |
| `metadata.description`, `metadata.remediation` | What the check does and does not show, and what to change when it fails. |
| `spec.change_type` | `iac_change`, `image_release`, or `null` for an assertion about any change. |
| `spec.stage`, `spec.evidence.stages` | The stage it is checked at, such as `plan` or `pre_deploy`. An assertion that only scanner checks decide lists its stages in `spec.evidence.stages` instead. |
| `spec.target` | What it is about: a `resource`, a `change`, a `deployment`, an `artifact` (a built image) or `assurance`. |
| `spec.when` | An optional condition. When it is false, the result is `not_applicable`. |
| `spec.assert` | The rule, built from comparisons joined with `all`, `any`, `not` and `exists`. `null` when only scanner checks decide the assertion. |

A rule reads values from the [evaluation input](02-evaluation-input.md) by path. A comparison that reads a value that
is missing, hidden or not yet known is `unknown`, never false. The result is `unknown` too, unless the other
comparisons already decide it.

## Model and checks

- Model: `iltero_schemas.models.common.assertion.TechnicalAssertion`. Read the YAML text with
  `iltero_schemas.ast.parse`, which also checks the rule's grammar and limits.
- Compile with `iltero_schemas.compiler.compile`. The same assertion always gives the same policy bytes.
- Vectors: `assertions/` (valid assertions), `assertions_invalid/` (refused ones, with the expected message),
  `compiler/` (the compiled policies) and `evaluation/` (inputs with their expected results).

Details: [docs.iltero.com](https://docs.iltero.com).
