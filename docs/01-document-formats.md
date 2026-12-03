# Document formats

Iltero components exchange JSON documents (an assertion is written in YAML). Each document named here has a
Pydantic model in `iltero_schemas.models`. A consumer validates a document with that model before it uses any value.

- [Conventions](#conventions)
- [TechnicalAssertion](#technicalassertion)
- [AssuranceContext](#assurancecontext)
- [AssuranceEvent](#assuranceevent)
- [Change Assurance Record (CAR)](#change-assurance-record-car)
- [VerificationReport](#verificationreport)
- [ResourceIdentities](#resourceidentities)
- [ScannerCheckMapping](#scannercheckmapping)
- [ScannerObservations](#scannerobservations)
- [LocalExceptions](#localexceptions)
- [ServedExceptions](#servedexceptions)
- [PolicySource](#policysource)
- [AssertionBundleDescriptor](#assertionbundledescriptor)
- [ScannerCheckMappingDescriptor](#scannercheckmappingdescriptor)
- [SigningKeys](#signingkeys)
- [OperatorSigningKeys](#operatorsigningkeys)
- [Run statement](#run-statement)
- [DisplayWords](#displaywords)

## Conventions

Every document names itself by two top-level fields: `apiVersion`, which is `iltero.com/v1` for every document
(`iltero_schemas.models.common.base.API_VERSION`), and `kind`, which names the document type. A reader accepts exactly its
own pair. A document with any other `apiVersion`, with no `kind`, or with the `kind` of another document is refused.
A `kind` nested inside a document, such as a target's, a subject's or a gap's, is an ordinary field described with
its parent.

| `kind` | Document | Read by |
| --- | --- | --- |
| `TechnicalAssertion` | [An assertion](#technicalassertion) | `iltero_schemas.models.common.assertion.TechnicalAssertion` |
| `AssuranceContext` | [An evaluation input](#assurancecontext) | `iltero_schemas.models.common.context.AssuranceContext` |
| `AssuranceEvents` | The events file a stage keeps (see the stage's [`events`](#change-assurance-record-car)) | No model: `iltero_schemas.models.common.event.events_file_bytes` writes it, and a record names it by path and digest |
| `ChangeAssuranceRecord` | [A record](#change-assurance-record-car) | `iltero_schemas.models.common.car.CAR` |
| `VerificationReport` | [A verification report](#verificationreport) | `iltero_schemas.models.common.verification.VerificationReport` |
| `ResourceIdentities` | [A resource identities document](#resourceidentities) | `iltero_schemas.models.iac.resource_identities.ResourceIdentities` |
| `ScannerCheckMapping` | [A scanner check mapping](#scannercheckmapping) | `iltero_schemas.models.iac.scanner_check_mapping.ScannerCheckMapping` |
| `ScannerObservations` | [What a stage read from a scanner's report](#scannerobservations) | `iltero_schemas.models.iac.scanner_observations.ScannerObservations` |
| `LocalExceptions` | [A project's own exceptions](#localexceptions) | `iltero_schemas.models.iac.local_exceptions.LocalExceptions` |
| `ServedExceptions` | [The exceptions Iltero Platform serves one stage of a run](#servedexceptions) | `iltero_schemas.models.common.served_exceptions.ServedExceptions` |
| `PolicySource` | [A directory of hand-written policies](#policysource) | `iltero_schemas.models.common.policy_source.PolicySource` |
| `AssertionBundleDescriptor` | [How Iltero Platform serves a signed assertion bundle](#assertionbundledescriptor) | `iltero_schemas.models.common.bundle.BundleDescriptor` |
| `ScannerCheckMappingDescriptor` | [How Iltero Platform serves a signed scanner check mapping](#scannercheckmappingdescriptor) | `iltero_schemas.models.iac.scanner_check_mapping_descriptor.ScannerCheckMappingDescriptor` |
| `AssertionBundle` | The assertion bundle's own description, in its `.manifest` file (`iltero_schemas.models.common.bundle.BUNDLE_KIND`) | `iltero_schemas.bundle.check_descriptor`, which rebuilds it |
| `SigningKeys` | [The trusted signing keys](#signingkeys) | `iltero_schemas.trust.parse_signing_keys` |
| `OperatorSigningKeys` | [The signing keys of a self-hosted server](#operatorsigningkeys) | `iltero_schemas.trust.parse_operator_signing_keys` |
| `DisplayWords` | [The words every report shows](#displaywords) | `iltero_schemas.display.read_display_words` |

A [run statement](#run-statement), which a server signs when a run ends, is an in-toto Statement: it is named by its
`_type` and `predicateType`, not by `apiVersion` and `kind`.

Documents take one of two shapes:

- A document Iltero writes as evidence keeps its content at the top level. Details about the document itself sit in a
  `metadata` object where the document has any: a record's `metadata` holds its `uuid`, a verification report's its
  `verifier` and `verified_at`, and a resource identities document's its `generator`. An evaluation input, a bundle
  descriptor, a scanner check mapping descriptor, scanner observations, the two trust files and the display words file
  have no `metadata`.
- A document a person writes has four top-level fields: `apiVersion`, `kind`, `metadata`, which says which document
  it is, and `spec`, which holds what it says. A TechnicalAssertion and a ScannerCheckMapping name themselves by
  `metadata.id` and `metadata.version`. LocalExceptions and PolicySource name themselves by `metadata.name`, a
  name the project chooses: 1 to 63 lowercase letters, digits and hyphens, starting and ending with a letter or a
  digit (`iltero_schemas.models.common.fields.PROJECT_DOCUMENT_NAME_PATTERN`).

A document's digest covers the whole document, `apiVersion`, `kind` and `metadata` included.

Every model applies the same rules:

- A key the model does not define is refused.
- No value is converted. The string `"true"` is not a boolean, and `"7"` is not a number.
- A text field the model types (a name, an identifier, an address, a title) never contains a control character,
  a zero-width character, a bidirectional formatting character or another character that shows as nothing: a soft
  hyphen, the combining grapheme joiner, the Arabic letter mark, the Mongolian vowel separator or a Hangul filler.
  The refused characters are listed by code point (`iltero_schemas.models.common.assertion.CONTROL_CHARACTERS`), so every
  reader refuses the same ones whatever its Unicode version: U+0000–U+001F, U+007F–U+009F, U+00AD, U+034F,
  U+0600–U+0605, U+061C, U+06DD, U+070F, U+0890–U+0891, U+08E2, U+115F–U+1160, U+180E, U+200B–U+200F,
  U+2028–U+202E, U+2060–U+2064, U+2066–U+206F, U+3164, U+FEFF, U+FFA0, U+FFF9–U+FFFB, U+110BD, U+110CD,
  U+13430–U+1343F, U+1BCA0–U+1BCA3, U+1D173–U+1D17A, and the tag characters U+E0000–U+E007F, which spell text a
  reader does not see. The message is "must not contain control characters". Variation selectors, which follow
  ordinary emoji, are accepted.
  Fields that carry data as another tool wrote it, such as a resource's planned values in an AssuranceContext,
  accept any JSON value.
- A list of names that the model keeps sorted is sorted by Unicode code point, with no name twice.
- A count (`iltero_schemas.models.common.fields.Count`) is an integer from 0 to 2^53 − 1
  (`iltero_schemas.canonical.INT_MAX`), the largest integer the evaluator reads exactly.
- A tool that writes a JSON document writes every optional field, as `null` when it has no value: the form the
  model's `model_dump(mode="json", by_alias=True)` gives. One set of values then has one document digest. A reader
  also accepts the field left out. A TechnicalAssertion is written by a person, in YAML, and keeps its own rules.

The tables below use these value types:

| Type | Form |
| --- | --- |
| digest | `sha256:` followed by 64 lowercase hexadecimal digits. Unless a row says otherwise, it is the SHA-256 of the value's RFC 8785 canonical JSON. |
| timestamp | RFC 3339 in UTC, ending in `Z`, such as `2026-09-21T10:00:00.000Z`. Up to nine fractional digits are accepted, and two timestamps compare to the nanosecond. Iltero writes milliseconds. |
| UUID | A lowercase, hyphenated UUID. |
| commit | A full git object id: 40 lowercase hexadecimal digits (SHA-1) or 64 (SHA-256). |
| git object id | The id of any other git object, such as a tree, in the same form as a commit (`iltero_schemas.models.common.fields.GitObjectId`). |
| identifier | Text of 1 to 256 characters. |
| stage | `plan`, `pre_deploy`, `post_deploy`, `post_verify` or `runtime` (see below). |

A stage is a point in a change's life at which assertions are checked:

| Stage | What is checked |
| --- | --- |
| `plan` | The change to deploy, once it is produced and before anyone approves it. For an IaC (infrastructure-as-code) change, the IaC tool's plan. For a container image build, the image the build pushed, before any deployment uses it. |
| `pre_deploy` | The change, at the gate before it is deployed: approvals, earlier evaluations and whether its commits were reviewed. |
| `post_deploy` | What the deployment did. |
| `post_verify` | What runs after the deployment: the deployed resources, read back, or the workload that runs a deployed image. |
| `runtime` | Resources as they run, outside any change. No record has a `runtime` stage. |

## TechnicalAssertion

A technical assertion is a rule about infrastructure or a built artifact, written in YAML. It states what must be
true, at which stage of a change it is checked, and what kind of thing it is about. The compiler turns it into one
OPA program.

- **apiVersion:** `iltero.com/v1`, with `kind: TechnicalAssertion`
- **Model:** `iltero_schemas.models.common.assertion.TechnicalAssertion`. `iltero_schemas.ast.parse` reads the YAML text,
  applies the limits below and validates the rule's grammar.

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `TechnicalAssertion`. |
| `metadata.id` | string | The assertion's id, which says in fixed places what kind of check it is (see [Assertion ids](#assertion-ids)). The namespace `ILT` is Iltero's alone. The first segment must not be a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`): "an assertion id must not start with a name Windows reserves for a device", at `metadata`. |
| `metadata.version` | string | A semantic version `X.Y.Z`, at most 18 characters (`VERSION_MAX_LENGTH`). Evidence cites the assertion's digest, not this version. |
| `metadata.title` | string | One line, at most 200 characters. |
| `metadata.remediation` | string | Optional; when absent, the key is left out, never `null`. What a person does to make a failing subject meet the assertion. One line, at most 300 characters. |
| `metadata.description` | string | What is true of a subject that meets the assertion, in full. One line, at most 1,000 characters (YAML `>-` folds a long one). Required when `spec.assert` is `null`, optional otherwise; when absent, the key is left out, never `null`. |
| `spec.change_type` | string or null | Required. The [change type](#change-types-and-activities) the assertion is about: `iac_change` or `image_release`. `null` for an assertion about any change, which reads only what every change type's input shares. Left out, it is refused: "change_type is missing: give iac_change or image_release, or null for an assertion about any change". |
| `spec.stage` | stage | When the assertion is checked. Present exactly when `spec.assert` is a rule. |
| `spec.evidence.stages` | list | The stages whose scanner results may decide an assertion that has no rule of its own. The only such stage is `plan`, since Iltero reads scanner results at no other stage (`iltero_schemas.models.common.assertion.STAGES_WITH_SCANNER_RESULTS`). Stages are in lifecycle order, each once ("stages are in lifecycle order, each stage once"). Present exactly when `spec.assert` is `null`. |
| `spec.target` | object | What the assertion is about. `kind` is `resource`, `change`, `deployment`, `assurance` or `artifact` (the artifact a build produced, such as a container image). `resources` lists resource selectors: a `resource` target names exactly one; a `change` or `deployment` target may name up to 16, and is then in scope only when the change touches a resource one of them picks. Only an assertion about an `iac_change` names them on a `change` or `deployment` target: "a change target names resources only in an assertion about an iac_change". An `assurance` or `artifact` target names none: "an artifact target names no resources: it has no change to scope". |
| `spec.when` | object | Optional condition. When it is false, the result is `not_applicable`. |
| `spec.assert` | object or null | Required. The rule, or `null` for an assertion that only scanners decide (see below). |

Key rules:

- Each change type allows its own stage and target pairs (`iltero_schemas.models.common.assertion.COMBINATIONS`). Any
  other pair is refused: "stage ... is not valid for target kind ... in an assertion about ...".

  | Change type | Target kind | Stages |
  | --- | --- | --- |
  | `iac_change` | `resource` | `plan`, `runtime` |
  | `iac_change` | `change` | `pre_deploy` |
  | `iac_change` | `deployment` | `post_deploy`, `post_verify`, `runtime` |
  | `iac_change` | `assurance` | `runtime` |
  | `image_release` | `artifact` | `plan` |
  | `image_release` | `change` | `pre_deploy` |
  | `image_release` | `deployment` | `post_deploy`, `post_verify` |

  An assertion whose `change_type` is `null` may use any pair some change type allows (`VALID_COMBINATIONS`). It
  reads only the parts that the input of every activity evaluated at that stage and target carries
  (`iltero_schemas.profiles.roots_for`).

- A resource selector is one of:

  | Selector | Where | Picks |
  | --- | --- | --- |
  | `{tool, provider, resource_types}` | A `resource` target: exactly one. | Resources of `provider` whose type, as the infrastructure-as-code (IaC) `tool` (`terraform`) spells it, is one of `resource_types` (1 to 64). A resource's values are that tool's own attributes. |
  | `{provider, kinds}` | A `change` target, or a `deployment` target at `post_deploy`, of an assertion about an `iac_change`: up to 16. | Resources of `provider` whose kind is one of `kinds` (1 to 64), from the provider's list (`iltero_schemas.kinds.RESOURCE_KINDS`). |

  A kind is a tool-independent name for what a resource is, such as `rds_instance`, so one selector holds for every
  IaC tool. Each tool's table gives its resource types their kinds: `iltero_schemas/kinds/iac/terraform.json`, read with
  `iltero_schemas.kinds.kind_of`. From a `change` or `deployment` target's selectors the compiler writes a scope
  guard (`iltero_schemas.ast.scope.scope_guard`): a condition that decides whether the assertion applies. It is
  checked ahead of `when`, and holds when some resource of the provider has one of the kinds. A resource whose type
  the table lacks holds the unknown marker, so the guard is `unknown`, not `false`. When the guard is `false`, the
  result is `not_applicable`: the policy's reason is `when: false`, and the status reason is `when_guard_excluded`.
  A hand-written policy names no selectors: "a hand-written policy names no resources: no compiler writes its scope
  guard".
- A rule is built from predicates. A predicate names a `path` and exactly one comparison: `equal`, `not_equal`,
  `greater_than`, `greater_than_or_equal`, `less_than`, `less_than_or_equal`, `in`, `not_in` or `contains`. The
  operand is a literal or `{path: ...}`. Predicates combine with `all`, `any`, `not` and `exists` (`in` and an
  optional `where`, in which `item` names the element).
- A path's first segment must be a part of the [assurance context](#assurancecontext) that the assertion's input
  carries at its stage and target.
- A value of the wrong type is never an error: `equal`, the ordering comparisons, `in` and `contains` are `false` on
  it, and `not_equal` and `not_in`, their exact negations, are `true`.
- `equal` and `not_equal` also take the literal `null`, to check whether a value is null: `equal: null` holds for a
  `null`, and `not_equal: null` for any value that is set, even `false` or an empty list. Any other comparison with
  `null` is refused: "only equal and not_equal compare with null". A value that is absent, or an unknown marker, is
  still `unknown`, as the next rule says.
- An `in` or `not_in` list holds no `null`: one is refused at its place in the list, such as `spec.assert.in[1]`, with
  "must be a string, number or boolean (quote dates)".
- A predicate whose value is missing, redacted or not yet known is `unknown`, with a reason: `path_missing`, `redacted`,
  `not_a_list`, or the reason the value's marker carries (such as `known_after_deploy` or `not_reported_by_tool`, or
  `unspecified` when it carries none). `all`, `any`, `not` and `exists` follow three-valued logic. The assertion's
  result is `not_applicable`, `unknown`, `pass` or `fail`.
- The compiled program's `reason` says why: `when: false` for `not_applicable`, `<path>: <reason>` for `unknown`
  (such as `resource.after.server_side_encryption_configuration: known_after_deploy`), and `assert: true` for `pass`.
  A failure is named from the comparisons and `exists` that decided `assert`: a false `all` is decided by its first
  false part, a true `any` by its first true part, and any other decided result by all its parts. A `not` marks what
  decided it as negated, and a second `not` clears the mark. When the first of them is negated, the reason names the
  last, as `assert: false; <path> <op> is true, but must be false`, such as
  `assert: false; resource.after.ingress exists is true, but must be false`: in a negated `all` that held, the last
  part usually states the condition and the earlier ones narrow what it is about. Otherwise it names the first, as
  `assert: false; <path> <op> is false`, such as
  `assert: false; resource.after.backup_retention_period greater_than_or_equal is false`. With none, it is
  `assert: false`.
- The program's `observations.predicates` list each comparison and `exists` it evaluated, those of the scope guard and
  `when` first (`clause: when`), then those of `assert` (`clause: assert`), each with its position (`index`), `path`,
  `op` and `status`.
- Limits: a document of at most 256 KiB, nested at most 32 levels; at most 128 expressions (predicates and
  combinators), nested at most 8 levels, and 64 in one `all` or `any`; a path of at most 16 segments of 64 characters;
  at most 256 values in an `in` list; text values of at most 1024 characters; integers within ±(2^53 − 1). YAML
  anchors, aliases, tags, merge keys and duplicate keys are refused. The document is read as YAML 1.1, so unquoted
  `yes`, `no`, `on` and `off` are booleans.
- No value is written only as the word `null`. YAML also reads an empty value, `~`, `Null` and `NULL` as null, so the
  loader refuses them, as a value or as a key, and a forgotten value is never read as a comparison with null. For
  such a value on line 4: "line 4: no value is written as null, never as an empty value, ~, Null or NULL".
- `iltero_schemas.ast.source_digest` gives the assertion's source digest. It covers the id, version, type, change
  type, stage (or evidence stages), target, `when` and `assert`, and not the title, the remediation or the
  description. The compiler ignores all three. The assertion's digest, the one evidence cites, is taken over the whole
  document and covers them.

An assertion with `assert: null` has no rule of its own: only the scanner checks a
[scanner check mapping](#scannercheckmapping) maps to it decide it, and its `metadata.description` says exactly what they
check. Its rules (`iltero_schemas.models.common.assertion.Spec`):

| Rule | Refused with |
| --- | --- |
| It names `spec.evidence.stages` and no `spec.stage`. | "an assertion with assert: null names evidence.stages and no stage" |
| Every evidence stage is `plan`, the only stage whose scanner results Iltero reads (`check_evidence_stages`, also run on an abstract syntax tree node built directly). Checked before the order rule. | "evidence.stages may name only plan: Iltero reads scanner results at no other stage", at `spec.evidence` |
| It is about a resource (`spec.target.kind: resource`). | "an assertion with assert: null is about a resource: only a resource is scanned" |
| It has a `metadata.description`. | "an assertion with assert: null has a metadata.description saying exactly what it checks" |
| An assertion with a rule names `spec.stage` and no `spec.evidence`. | "an assertion with a condition names its stage and no evidence" |
| Each evidence stage is a valid pair with the target, as `spec.stage` is. A `when` path is valid only where it resolves at every evidence stage. | The pair or path refusal above. |

Its compiled program never passes or fails it. It applies the scope guard and `when` only: `not_applicable` when they
exclude the subject; `unknown` with the policy reason `assert: observed_by_scanners` (the unknown path `assert`, the
reason `observed_by_scanners`) when they admit it, so the scanners' verdict applies; and `unknown` with the guard's own
reason when the guard cannot be settled. In the abstract syntax tree, such an assertion has `evidence.stages` in place
of `stage`, and `assert` is `null`.

```yaml
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.AWS.RDS.PRODUCTION_BASELINE
  version: "1.0.0"
  title: Production databases are encrypted and private
  remediation: Set storage_encrypted to true and publicly_accessible to false.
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
```

An assertion that only scanners decide:

```yaml
apiVersion: iltero.com/v1
kind: TechnicalAssertion
metadata:
  id: ACME.IAC.RESOURCE.AWS.IAM.NO_ADMIN_POLICY
  version: "1.0.0"
  title: IAM policy does not allow every action on every resource
  description: >-
    An aws_iam_policy the plan defines meets this assertion when none of its statements allows Action "*" on
    Resource "*".
spec:
  change_type: iac_change
  evidence:
    stages: [plan]
  target:
    kind: resource
    resources:
      - tool: terraform
        provider: aws
        resource_types: [aws_iam_policy]
  assert: null
```

### Assertion ids

An assertion id says what kind of check the assertion is. Its segments are joined by dots, and each one sits in a
fixed place (`iltero_schemas.models.common.assertion_id`):

```text
<NAMESPACE>.<CHANGE_TYPE>.<TARGET>.<SCOPE...>.<CHECK>
```

| Segment | Value |
| --- | --- |
| `NAMESPACE` | `ILT` for Iltero's own assertions (`ILTERO_NAMESPACE`), or the project's own name for its own, which does not start with `ILT`. |
| `CHANGE_TYPE` | The segment of `spec.change_type`, or `COMMON` when it is `null` (see the table below). |
| `TARGET` | `spec.target.kind` in upper case. |
| `SCOPE` | For a `resource` target, two segments: the provider and the service. The provider is the selector's `provider` in upper case, with `-` written as `_` (`provider_segment`: `google-beta` gives `GOOGLE_BETA`). The service, such as `RDS`, is the author's word. For any other target, one segment: the area of the process it checks. |
| `CHECK` | What the assertion checks, in plain words. |

| `spec.change_type` | Segment |
| --- | --- |
| `iac_change` | `IAC` |
| `image_release` | `IMAGE` |
| `null` | `COMMON` |

The segments come from `iltero_schemas.models.common.change_type.CHANGE_TYPE_SEGMENT` and `COMMON_SEGMENT`.

| Target kind | Segment | Kind of check | Scope segments (`SCOPE_SEGMENTS`) |
| --- | --- | --- | --- |
| `resource` | `RESOURCE` | The state of a resource | 2: `PROVIDER.SERVICE` |
| `change` | `CHANGE` | A process | 1: `AREA` |
| `deployment` | `DEPLOYMENT` | A process | 1: `AREA` |
| `artifact` | `ARTIFACT` | A process | 1: `AREA` |
| `assurance` | `ASSURANCE` | A process | 1: `AREA` |

An Iltero process assertion takes its area from `ASSERTION_AREAS`. A project's own process assertion names an area
of its own.

| Area | Starter assertions in it |
| --- | --- |
| `APPROVAL` | `ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED`, `ILT.IAC.CHANGE.APPROVAL.SENSITIVE_CHANGE_APPROVED`, `ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_STAGE_RECORD_ACCEPTED` |
| `SOURCE` | `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED`, `ILT.COMMON.CHANGE.SOURCE.JOB_RAN_FROM_AN_ALLOWED_PIPELINE_DEFINITION`, `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` |
| `CONTENT` | `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN`, `ILT.IMAGE.DEPLOYMENT.CONTENT.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE`, `ILT.IAC.CHANGE.CONTENT.RECEIVED_PLAN_FILE_MATCHES_EVALUATED_PLAN_FILE`, `ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES_EVALUATED_PLAN`, `ILT.IAC.CHANGE.CONTENT.EVALUATED_PLAN_IS_PINNED_PLAN` |
| `DRIFT` | `ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT_AFTER_APPLY`, `ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE` |
| `BUILD` | `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT`, `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` |
| `CHECKS` | `ILT.IMAGE.ARTIFACT.CHECKS.TESTS_RAN` |
| `VULNERABILITIES` | `ILT.IMAGE.ARTIFACT.VULNERABILITIES.EVERY_PLATFORM_IMAGE_SCANNED`, `ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH`, `ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH`, `ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_WITH_FIX_AVAILABLE` |
| `PROVENANCE` | `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN` |
| `HISTORY` | None |
| `TIMING` | `ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT` |

Examples:

| Id | Reads as |
| --- | --- |
| `ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED` | Iltero's check of the state of an AWS RDS resource in an IaC change: its storage is encrypted. |
| `ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED` | Iltero's check of a change's approval, for every change type: a production change was approved. |
| `VEC.IAC.CHANGE.TEST.SCOPE_CHANGE` | A conformance vector's check of an IaC change, outside Iltero's namespace, so in an area of its own, `TEST`. |

How to read an id:

- The change-type segment says what an assertion is about, not which change it was evaluated in. A `COMMON`
  assertion is evaluated in records of every change type. Evidence is grouped by change with an event's
  `evaluation.activity`.
- An area compares only within one namespace: `ACME`'s `APPROVAL` need not mean what Iltero's does.
- A resource's service, such as `RDS`, is the author's word, not a value the contract checks.
- Once released, an id is never renamed. A renamed check is a new assertion.

`ILT` is Iltero's alone (`iltero_schemas.models.common.assertion_id.ILTERO_NAMESPACE`). No other namespace starts with
`ILT`. Where an id is a project's own, `ILT` itself is refused too (`check_project_id`): the assertion of
an event from the project's own files (see [AssuranceEvent](#assuranceevent)), a policy source entry's assertion (see
[PolicySource](#policysource)), and a scanner check mapping read from a file, with each assertion it maps (see
[ScannerCheckMapping](#scannercheckmapping)). `check_project_id` refuses with "a project's own id has a namespace of
its own, not ILT or one starting so".

Limits: an id is at most 72 characters (`ASSERTION_ID_MAX_LENGTH`), and each segment at most 48
(`SEGMENT_MAX_LENGTH`). Each segment starts with an upper-case letter and holds only upper-case letters, digits and
`_`. An id of at most 72 characters and a version of at most 18 keep the file name of a kept assertion,
`<id>@<version>.ast.json`, within the 100 bytes of a ustar archive name, so an audit package can hold it.

The model checks the id against the assertion's own `spec` (`check_assertion_id`). In a TechnicalAssertion, an id
longer than 72 characters is refused at `metadata.id` first ("String should have at most 72 characters"), and a
Windows device name at `metadata`.

| Rule | Refused with |
| --- | --- |
| The id is at most 72 characters. | "an assertion id must be at most 72 characters" |
| Each segment is at most 48 characters. | "each segment of an assertion id must be at most 48 characters" |
| The first segment is not a Windows device name (`WINDOWS_DEVICE_NAMES`). | "an assertion id must not start with a name Windows reserves for a device" |
| The namespace is `ILT` or one that does not start with `ILT`. | "an assertion id's namespace must be ILT or one not starting ILT" |
| The id has as many segments as its target kind calls for. | "a resource assertion's id must be NAMESPACE.CHANGE_TYPE.RESOURCE.PROVIDER.SERVICE.CHECK", or, for a process target, the same with its kind and `AREA`, such as "a change assertion's id must be NAMESPACE.CHANGE_TYPE.CHANGE.AREA.CHECK" |
| The second segment is that of `spec.change_type`. | "the id's second segment must be IAC, for change_type: iac_change", or "COMMON, for change_type: null" |
| The third segment is the target kind. | "the id's third segment must be RESOURCE, for target kind resource" |
| For a `resource` target, the fourth segment is the selector's provider. | "the id's fourth segment must be AWS, for provider aws" |
| An `ILT` process assertion's area is one of `ASSERTION_AREAS`. | "an Iltero process assertion's area must be one of APPROVAL, BUILD, CHECKS, CONTENT, DRIFT, HISTORY, PROVENANCE, SOURCE, TIMING" |

A new change type, provider, target kind or area adds a value to its list and changes no existing id.

An id that refers to an assertion, in an event, a record, an assertion mapping or a bundle, keeps only the general
shape: upper-case segments joined by dots, at least two, at most 72 characters
(`iltero_schemas.models.common.assertion.ID_PATTERN` and `ID_MAX_LENGTH`, which is `ASSERTION_ID_MAX_LENGTH`). A scanner
check mapping's id, such as `ILT.SCANNER_CHECKS.STARTER`, is not an assertion id and keeps the same general shape.

## AssuranceContext

The assurance context is the evaluation input: the one JSON document OPA receives for one assertion about one
subject. The tool that runs OPA records the context's digest in the event as `input_digest`, and the stage keeps the
context, as canonical JSON, for a reader to check against the record (see [Checking the kept evaluation
inputs](#checking-the-kept-evaluation-inputs)).

- **apiVersion:** `iltero.com/v1`, with `kind: AssuranceContext`
- **Model:** `iltero_schemas.models.common.context.AssuranceContext`.
  `iltero_schemas.profiles.profile_for(activity, stage, kind)` gives the parts an input of an activity carries at a
  stage, for a target kind.

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `AssuranceContext`. |
| `evaluation` | object | This evaluation: its `id`, the [`activity`](#change-types-and-activities) it belongs to (`iac_change`, `image_build`, `image_deploy` or `external_image_scan`), its `stage`, the runner's `timestamp`, and the `assertion` (`id`, `version`). |
| `organization_scope` | object | The `organization`, `workspace` and `environment`, each `null` when the run has none. The `environment` has its `name`, `production`: whether Iltero Platform's environment policy treats it as production, and `allowed_pipeline_definitions`: the [pipeline definitions](#pipeline-definitions) the policy allows a run's job to come from. Both hold the unknown marker in a run Iltero Platform did not open, and only then: "an environment's allowed pipeline definitions hold the unknown marker exactly when its production flag does: both come from the server". |
| `reference_time` | object | The time every expiry and ordering comparison uses (`iltero_schemas.models.common.reference_time.ReferenceTime`): its `value` (timestamp) and its `source`, `server` for the time Iltero Platform gave the run or `runner_clock` for the runner's own clock. Any other source is refused: "Input should be 'server' or 'runner_clock'". The document states the source; a [verification report](#verificationreport) judges how far it can be trusted. Read from the runner's clock, its `value` is the same instant as `evaluation.timestamp`: "an input that reads its runner's clock uses the time of its evaluation". |
| `source` | object | The code the change comes from: `vcs` (`git`) and the `commit` (`sha`); the `repository` (`name`), `null` for a checkout with no remote; the `ref` (`type`: `branch` or `tag`, and `name`), `null` for a detached head; and the `pull_request` (`id`), `null` for a run outside a pull request. A run on a developer's machine is never a pull request. |
| `change` | object | The resources the plan changes (`id`, `provider`, `type`, `kind`, `action`, `module`), and the change `digest`: the [change digest](#the-change-digest) of `iac_change`, the subject's unit, the environment key `organization_scope.environment.name` (`null` when the environment is `null`) and `plan.digest`. A context with any other `digest` is refused: "change.digest is the digest of the change type, unit, environment and plan". `provider` is the provider's short name: lower-case letters, digits, `_` and `-`, starting with a letter (`aws`, `google-beta`). `kind` is the kind the plan tool's table gives the type, or the unknown marker `{"__unknown": true, "reason": "kind_unmapped"}` when the table lacks it; it is `null` exactly for a provider with no kinds. A context whose kinds differ from the table's is refused. In an `image_deploy` input, the change is the deployed image instead: its `digest`, the change digest of `image_release`, the subject's unit, the environment key and the image; the `image` (`repository`, `digest`); and the `build` Iltero Platform accepted, `null` when it accepted none, or the unknown marker `{"__unknown": true, "reason": "not_supplied_by_the_server"}` in a run the tool opened (see [The `image_deploy` body](#the-image_deploy-body)). An `image_deploy` input names its environment ("a deploy's input names its environment: a deploy is to one"), and `build` holds the marker exactly when `organization_scope.environment.production` does: "change.build holds the unknown marker exactly when the environment's production flag does: both hold it only in a run no server opened". A context with any other `digest` is refused: "change.digest is the digest of the change type, unit, environment and image". |
| `plan` | object | The IaC `tool` and `tool_version`, the plan `format_version`, the plan's digests, `source_commit`, whether the plan is `complete` and `applyable`, and the same table of contents for every resource the plan covers. `tool_version`, `complete` and `applyable` hold the unknown marker `{"__unknown": true, "reason": "not_reported_by_tool"}` when the tool's plan does not say; `null` is refused. |
| `subject` | object | The subject's `kind`, its `key` and its `identities` (`scheme`, `value`, `scope`): one or two, its local identity and, at runtime, its cloud identity (at most `iltero_schemas.models.common.fields.MAX_SUBJECT_IDENTITIES`, 2). An identity's `scope` holds at most 8 keys (`MAX_SCOPE_KEYS`). |
| `resource` | object | For a resource subject, the resource as planned: `id`, `provider`, `type`, `kind`, `name`, `module`, `action`, `before`, `after`, the resources that refer to it (`related`), and `tool_data`. |
| `deployment` | object | What the apply did: the applied `plan`, and `apply` with its `source` log (its tool and its given file digest, see [Given file digests](#given-file-digests)), the `state` after it (its tool and its state digest, see [State digests](#state-digests)), or the `state_not_read` marker when it was not read (see [When the state after the apply was not read](#apply-with-the-state-not-read)), `outcomes_from` (`apply_log`; `apply_log_and_state` when the log lost messages and the state settled what it could; `apply_log_alone` when the state was not read), each change of the applied plan once (`changes`, each saying where its outcome came from in `outcome_from`: `apply_log`, `apply_log_alone`, `state` or `none`), `timing`, and `tool_data`: what only the IaC tool says, keyed by `tool`, which must be `apply.source.tool`. For `terraform`: the `summary` counts it reported, `errors_reported`, the number of error diagnostics the log holds (see [When the state after the apply was not read](#apply-with-the-state-not-read) for the rules on both), the `log_lines` it could not read (`other_output_lines`, `damaged_messages`, `interrupted_operations`), and the delete of each `deposed` object (an old copy a replacement set aside), settled by the state, or the `state_not_read` marker when it was not read. `superseded_by` is `{"reason": "dependency_replanned"}` when the pipeline says it applied a re-plan, which must differ from the evaluated plan, and `null` otherwise. In an `image_deploy` input, the image the pipeline reports it deployed (see [The `image_deploy` body](#the-image_deploy-body)). |
| `evaluations`, `approvals` | list or marker | Parts only Iltero Platform holds, as the items below (`iltero_schemas.models.common.server_held_parts`). |
| `run` | object | The run the input belongs to, by Iltero's run `id`; an approval of a run names it. |
| `drift_check` | object | What two readings of the unit's deployed resources, taken after the apply, found: the shape of a record's [`drift_check`](#change-assurance-record-car). In an `image_deploy` input, what one reading of the workload found (see [The `image_deploy` body](#the-image_deploy-body)); its `change_digest` is `change.digest`: "drift_check.change_digest is change.digest", and it compares every container, of the pod template or of a pod, whose image is from `change.image.repository`: "a reading compares every container whose image is from the deployed repository". |
| `assurance` | object | An assertion's results about one subject over time (`iltero_schemas.models.common.assurance.Assurance`): the `assertion` (`id`, `version`), the `subject` (`kind`, `key`), the `current` result and the `previous` one (each a `status`, the `stage` that reached it and `observed_at`), and what happened in between (`since_previous`: the `deployments` recorded for the subject's unit, each its `record` UUID, `change_digest` and `deployed_at`). `previous` and `since_previous` are both `null` for a subject with no earlier result: "what happened since the previous result is given exactly when there is one". The previous result is no later than the current one ("the previous result comes before the current one"), and every deployment falls between them ("a deployment since the previous result comes between it and the current one"). |
| `artifact` | object | The image a build produced: its `repository`, its `digest`, the digest of each platform's image (`platform_digests`) and `build_commit`: the commit the build tool's provenance names, or the unknown marker `{"__unknown": true, "reason": "not_reported_by_tool"}` when the build named none (see [The build's commit](#the-builds-commit)), with the rules of the [`image_build` body](#the-image_build-body). |
| `tests` | list | Each test report the build was given, at most 64 (see below). |
| `vulnerability_findings` | list or marker | What the vulnerability scans of each platform image of the image found, as the part [`vulnerability_findings`](#vulnerability-findings) (see below). |
| `verified_source` | object or marker | The commit Iltero Platform verified from the identity the continuous integration (CI) system gave the stage's own job, the job that asked for the stage's reply (at `pre_deploy`, the job that applies the change; at an `image_build`'s `plan` stage, the build job), not the commit the tool reads from its checkout, with what that identity named (see the Verified source item below). A value only Iltero Platform holds. An input whose environment's `production` holds the unknown marker holds the marker here too: "an input whose environment's production flag holds the unknown marker, of a run no server opened, holds the unknown marker for verified_source". |
| `attestation_outcome` | object or marker | What Iltero Platform found when it checked the signature of the build's attestation: verified, refused or not sent (see [The build's attestation](#the-builds-attestation)). A value only Iltero Platform holds. |
| `commit_review` | object or marker | Whether every commit the change ships since its review starting point was reviewed (see [Commit review](#commit-review)). A value only Iltero Platform holds. |
| `apply_job_details` | object or marker | What Iltero Platform says about the job that applies an infrastructure change (see [The apply job's details](#the-apply-jobs-details)). A value only Iltero Platform holds. |
| `apply_job_timing` | object | The plan's age and the counts of the apply job's approvals, worked out from `apply_job_details` and `approvals` (see [The apply job's details](#the-apply-jobs-details)). |
| `replan_check` | object | The re-plan check the apply job made: a comparison, or `{"outcome": "not_compared"}` (see [The re-plan check](#the-re-plan-check)). Present exactly when `apply_job_details` are of a later job, and maybe when they are the unknown marker. |

Key rules:

- The parts present are exactly those the profile of the evaluation's activity, stage and target kind provides. A
  part outside the profile is written as `null` and reads as absent, as does one left out. A missing required part
  or an extra part is refused, and the error names it. `evaluation`, `organization_scope` and `reference_time` are
  always required. A resource target also requires `resource`.

  | Activity | Stage | Required | Optional |
  | --- | --- | --- | --- |
  | `iac_change` | `plan` | `source`, `change`, `plan`, `subject` | none |
  | `iac_change` | `pre_deploy` | `source`, `change`, `plan`, `subject`, `evaluations`, `approvals`, `commit_review`, `run`, `verified_source`, `apply_job_details`, `apply_job_timing` | `replan_check` |
  | `iac_change` | `post_deploy` | `source`, `change`, `plan`, `subject`, `deployment` | none |
  | `iac_change` | `post_verify` | `subject`, `deployment`, `drift_check` | `source`, `assurance` |
  | `iac_change` | `post_verify`, about a resource (a [postponed check](#checks-postponed-until-after-the-deployment)) | `subject`, `resource`, `plan`, `deployment` | `source` |
  | `iac_change` | `runtime` | `subject` | `source`, `deployment`, `assurance` |
  | `image_build` | `plan` | `source`, `subject`, `artifact`, `tests`, `vulnerability_findings`, `verified_source`, `attestation_outcome` | none |
  | `external_image_scan` | `plan` | `source`, `subject`, `artifact`, `vulnerability_findings`, `verified_source` | `tests`, `attestation_outcome` |
  | `image_deploy` | `pre_deploy` | `source`, `change`, `subject`, `evaluations`, `approvals`, `commit_review`, `run`, `verified_source`, `vulnerability_findings` | none |
  | `image_deploy` | `post_deploy` | `source`, `change`, `subject`, `deployment` | none |
  | `image_deploy` | `post_verify` | `change`, `subject`, `deployment`, `drift_check` | `source` |

- An input is at most 16 MiB (`iltero_schemas.models.common.context.MAX_INPUT_BYTES`, 16,777,216 bytes) of canonical JSON,
  measured over the model's dump with every part present, an absent one as `null`: "an evaluation input is at most
  16777216 bytes of canonical JSON".
- `change`, `deployment` and `drift_check` are read in the shapes of the input's activity: an `iac_change` input's
  as described above, an `image_deploy` input's as the deployed image, the deployment it reports and the reading of
  its workload. A field of the wrong shape is refused by its path in the activity's own shape, such as
  `change.resources`.

- An `image_build` input names no environment (`organization_scope.environment` is `null`): "a build's input names no
  environment: a build belongs to none". So does an `external_image_scan` input: "a scan's input names no environment:
  a scan of an external image belongs to none". A scan has no test report, no attestation and no build, so its input
  names `tests` and `attestation_outcome` as `null` and `artifact.build_commit` as the not-reported marker; an
  assertion about the `image_release` change type reads the same names at `plan` for both. An `external_image_scan`
  input that holds a test report is refused with "a scan's input holds no test reports: a scan of an external image
  builds nothing"; one that holds an attestation outcome, with "a scan's input holds no attestation outcome: a scan of
  an external image has no build"; one whose `artifact.build_commit` names a commit, with "a scan's input holds no
  build commit: artifact.build_commit is the not-reported marker".
- A build runs its own tests; the tool reads the JUnit reports they wrote and never runs them. A JUnit report names no
  image, so the image each report is about (`image_digest`) is the pipeline's word. An assertion reads these entries.

  | `tests` item field | Meaning |
  | --- | --- |
  | `format` | `junit`. |
  | `file_digest` | The SHA-256 of the report file's bytes as the pipeline gave it, which the record keeps as given. |
  | `image_digest` | The image the pipeline says the report is about. |
  | `counts` | `tests`, `failures`, `errors` and `skipped`, each from 0. `failures`, `errors` and `skipped` together are at most `tests`. |

- `vulnerability_findings` holds one entry per platform image (see [Vulnerability findings](#vulnerability-findings)).
  A build's input names each platform image of the image it built, sorted by digest: those `artifact.platform_digests`
  lists, or the image itself for an image pushed as a single manifest ("a build's vulnerability_findings names each
  platform image of artifact.platform_digests, or the artifact's own digest for an image pushed as a single
  manifest"). It is never a marker: "a build's vulnerability_findings lists its platform images: it is never a
  marker". A build whose record names no vulnerability scan names each platform image with
  `scan_read: false` and the one marker `platform_image_not_scanned`.
- At an image deploy's `pre_deploy` stage, `vulnerability_findings` follows what Iltero Platform accepted for the image
  (`vulnerability_findings_input.accepted_image_findings`, over `deploy.accepted_image_scans`): the unknown marker
  `{"__unknown": true, "reason": "not_supplied_by_the_server"}` when `build` is the marker (a run the tool opened); the
  marker `{"__unknown": true, "reason": "no_build_accepted"}` when Iltero Platform accepted neither a build nor an
  [external image](#accepted-external-image) (`build: null` and `accepted_external_image: null`); and otherwise one
  entry per platform image of the accepted build or external image (its `platform_digests`, or the image itself for an
  image pushed as a single manifest), each with `platform: null`. When the build, or the scan run the acceptance of an
  external image names, names no vulnerability scans (`vulnerability_scans: null`, which an acceptance with no scan
  run always has), each entry has `scan_read: false` and the marker `platform_image_not_scanned`; any other part is
  refused: "an image deploy's vulnerability_findings is the unknown marker when change.build is, the marker
  no_build_accepted when the server accepted neither a build nor an external image, and otherwise names each platform
  image of the accepted build or external image, none scanned when it names no vulnerability scan". When it names
  scans, each entry is what the files they cite give at the deploy (see [Cited vulnerability
  scans](#cited-vulnerability-scans)), which a reader of the record checks; the input itself refuses a part that does
  not name each platform image by its digest alone, or names a platform image the accepted build or external image kept
  no report of otherwise than `platform_image_not_scanned`: "an image deploy's vulnerability_findings names each
  platform image of the accepted build or external image by its digest alone, and each one it kept no scanner report of
  platform_image_not_scanned".

- A subject's `key` is `sha256:` and the hex SHA-256 of the canonical bytes of `{"kind": <kind>, "identity": {"scheme":
  ..., "value": ..., "scope": ...}}`, the local identity with all three fields, `scope` as `null` when it has none,
  computed by `iltero_schemas.models.common.subjects.subject_key`. Every document is checked against it. The key is over
  the identity's text exactly as written, with no Unicode normalization, so a composed and a decomposed spelling of
  one character (`é` as U+00E9, or `e` and U+0301) give two keys. The
  local identity is exactly one of the subject's identities:

  | Subject | Local identity |
  | --- | --- |
  | A resource an IaC tool manages | Its address (`scheme: terraform_address`), with `scope` exactly `{"unit": <its unit>}`. |
  | A resource no IaC tool manages, read at `runtime` | Its cloud identity (`scheme: aws_arn`). |
  | A `change`, `deployment`, `assurance` or `artifact` subject | Its unit (`scheme: iltero_unit`), with no `scope`. |

  The key names an address in a unit, not a cloud resource: a resource replaced in the cloud keeps its key, and a
  resource moved to another address gets a new one. Only a resource identities document ties a key to a cloud resource
  over time. A key is unique within one project's records. Neither a stack nor any other Iltero Platform scope is part
  of it, so a project keeps every key when it connects to Iltero Platform. A cloud identity is read only at runtime,
  beside the local identity, never in its place: at any other stage, a subject with a cloud identity is refused ("a
  resource only the cloud knows is read at runtime, never at plan", for the `plan` stage). Only a resource has a cloud
  identity: "a change subject has no cloud
  identity: only a resource has one", and the same for a `deployment`, `assurance` or `artifact` subject. A resource
  subject's address is the `id` of the `resource` the input carries, and an event's local identity is of the event's
  `provenance.run.unit`.
- A resource's `type`, in `change.resources`, `plan.resources` and `resource`, is never `null`, nor is
  `resource.name`, `resource.tool_data.provider_source` or a related resource's `type`. A redacted value is the
  redaction marker.
- A resource's `provider` is the short name an assertion targets (`aws`). `kind` follows the same rule as a change
  entry's. `name` is the resource's name within its configuration, and `module` the address of the module that
  contains it, in the tool's own syntax, or `null` at the root.
- `tool_data` holds what only the IaC tool that planned the resource says about it, keyed by `tool`, which must be
  the plan's `tool`, as must each related resource's; any other is refused. For `terraform`: `provider_source` (the
  provider's full source address), `action_reason`, `previous_address` (the address before a rename), `importing` and
  `replace_paths`, as the plan wrote them. Each related resource's `tool_data` says how Terraform matched it: `match`
  is `instance` (this instance of a `count` or `for_each`) or `every_instance`.
- `plan.digest` is the plan's digest by the rule for the plan's `tool`, keyed or of the redacted plan (see
  [Plan digests](#plan-digests)), and `digest_version` is the version of the rule its form names. A context with any
  other `digest_version` is refused. `deployment.plan.digest_version` is held to the rule of
  `deployment.apply.source.tool` in the same way: the applied plan may be a re-plan, so it follows its own tool's rule.
  `artifact_digest` is the digest of the saved plan file. It is
  present exactly when `artifact_digest_source` is `saved_plan`, and `null` when it is `not_provided`.
  `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN` compares `plan.digest`, `plan.artifact_digest` and
  `plan.artifact_digest_source` with the same fields of `deployment.plan`. When neither side was given the saved plan
  file, both artifact digests are `null` and both sources `not_provided`: the assertion passes, and the event's
  observations show `not_provided`. Such a pass shows that the applied plan's digest equals the evaluated plan's, not
  that the applied plan file is the evaluated one byte for byte. When only one side has the saved plan file, it fails.
- `plan.source_commit` equals `source.commit.sha`.
- A value removed by redaction is a marker, `{"__redacted": true, "reason": ..., "present": true, "type": ...}`
  (`iltero_schemas.models.common.redaction.RedactedMarker`). Its `reason` is one of the
  [redaction reasons](#redaction-reasons), and its `type` is the JSON type of the hidden value: `object`, `array`,
  `string`, `number`, `boolean` or `null`. `present` is `false` only for a hidden `null`. Only the JSON value `true`
  marks a value redacted, never `1` or `1.0`, as in the evaluator's runtime. A value not yet known is
  `{"__unknown": true, "reason": ..., "present": true}`; redaction writes `"reason": "known_after_deploy"`
  (`UnknownMarker`). A predicate that reaches either is `unknown`. A tool writes a value known only after
  the deploy as the `known_after_deploy` marker, never as `null`; the context does not check this, since
  `resource.after` is the tool's data. An `equal: null` check on the marker is `unknown`.
- `null` means a value has no value, never that it is unknown. The evaluator reads a `null` at the end of a path as a
  known value: `equal: true` on it is `false`, never `unknown`, so `not` over that predicate is `true`. A path through a
  `null` part, or a key left out, is `unknown` with `path_missing`; `exists` over a `null` collection is `unknown`
  with `not_a_list`. A value that is not known is the unknown marker, and a predicate that reads it is `unknown` with
  the marker's reason. The one `null` that stands for values not carried is a related resource's `resource`: a
  predicate that reads through it is `unknown`.
- `organization_scope.environment.production` comes from Iltero Platform's environment policy for the run's
  environment. A run Iltero Platform did not open cannot know it, so it is the unknown marker, and a guard on it is
  `unknown`, never `false`: such a run never silently skips an assertion that guards on production.
- A value Iltero Platform could not supply is the marker `{"__unknown": true, "reason": "not_supplied_by_the_server"}`,
  never an empty list. A predicate that reads it is `unknown`, never `fail`.
- A `drift_check` was read by the IaC tool that applied the `deployment` (`deployment.apply.source.tool`), and its
  first reading is no earlier than the end of the apply (`deployment.apply.timing.ended_at`), when the apply's timing
  is known. A first reading written without a fraction of a second (`2026-10-29T02:28:13Z`) is compared with the whole
  second the apply ended in; one written with a fraction, even `.000`, is compared exactly. An IaC tool may date a
  reading in whole seconds, from when the reading started; Terraform does.
- The context holds no evaluator version, bundle digest or provenance.

The parts only Iltero Platform holds are normalised whatever produced them. Each item is Iltero Platform's claim, as
served. No input carries an exception: no assertion reads one. Iltero Platform serves exceptions in a
[ServedExceptions](#servedexceptions) document.

| Item | Fields |
| --- | --- |
| Approval | `id`, `actor` (`provider`, and `id`: the provider's stable account id, never a login, a name or an address), `roles`, `status` (`approved`), `subject`, `method` (`ci_deployment_review` or `iltero_review`), `independence` (`independent` when the approver neither started the run nor triggered the attempt; `self_permitted_by_policy` otherwise, with the permitting `policy_version`, `null` when independent), `timestamp`: when Iltero received the approval, by its own clock, and `bound_to`: the CI job a CI deployment review approved (`ci_run_id`, `ci_run_attempt`, an integer from 1, and `ci_job_id`, `iltero_schemas.models.common.ci.CiJob`), `null` for a review in Iltero. An approval from a CI deployment review names no role, since none is verified. An approval names its job exactly when a CI deployment review gave it: "an approval names the CI job it approved exactly when a CI deployment review gave it". |
| Earlier evaluation | `id`, `assertion` (`id`, `version`), `stage`, `subject` (`kind`, `key`), `result`, `checked_content` (the [checked content](#checked-content) it read, or `null`: its kind, or `null`, is one an activity's input carries at that stage (`iltero_schemas.profiles.reads_checked_content`, one kind per activity, `None` for an activity whose input carries none). So `plan` and `container_image` are accepted at `plan`, `pre_deploy` and `post_deploy`; `container_image` or `null` at `post_verify`, where an `image_deploy` input carries the image and an `iac_change` input nothing; and only `null` at `runtime`. Any other is refused: "an earlier evaluation names the content it checked exactly when its stage reads that content"), `observed_at`. One earlier evaluation is the [combined verdict](#how-evaluators-combine) of a stage's evaluations of one assertion about one subject: `result.status` is that verdict, and `result.decided_by` names the engine of each evaluator that reached it (`opa`, `checkov`, `trivy` or `none`), sorted, each once ("decided_by is sorted, each engine once"). |
| Verified source | `commit`: the commit Iltero Platform verified from the identity the CI system gave the stage's own job, the job that asked for the stage's reply: at `pre_deploy`, the job that applies the change; at an `image_build`'s `plan` stage, the build job. What that identity named: `ci_provider`, the CI system (`github_actions`, from `iltero_schemas.models.common.ci.CI_SYSTEMS`); `ci_instance`, the instance of it by its host name, such as `github.com`; `repository_id`, the repository's id at the CI system, which does not change when the repository is renamed, and `repository`, its name; `ci_run_id` and `ci_run_attempt` (an integer from 1), the CI run and its attempt; `pipeline_definition`, the [pipeline definition](#pipeline-definitions) the CI run started from, and `job_definition`, the one the job's steps came from, the same definition when the job runs no shared one; `job_definition_admitted_by_protected_tag`, the branch entry of the run's allowed pipeline definitions, as they stood when the run opened, by which Iltero Platform admitted a job started by a protected tag, or `null` when it admitted the job's definition by no such entry (see [Pipeline definitions](#pipeline-definitions)). A CI system's ids are unique only within one instance of it, so each id is read with `ci_provider` and `ci_instance`. |

- An approval's `subject` names what it approves: `{kind: change, digest}`, that plan and no other, or `{kind: run,
  id}`, Iltero's run, never a CI run. An approval of a run approves the run, not a plan's content: a CI deployment
  review approves the deploy job when it starts, whether or not that run has planned yet.
- `ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED` and `ILT.IAC.CHANGE.APPROVAL.SENSITIVE_CHANGE_APPROVED` pass on an
  approved, independent approval of the change by its digest from the `security` role, or on an approval of the run
  whose `subject.id` is the input's `run.id`. Each is its own `exists`, so the observations show which one held. An
  approval of the run may be a self-approval the policy permitted; an approval of the change may not. For an approval of
  the run, both assertions read the same CI environment approval: there is no separate security sign-off behind it.

### Pipeline definitions

A pipeline definition is the file a CI system runs, such as a GitHub workflow or a GitLab CI configuration
(`iltero_schemas.models.common.pipeline_definitions`). A verified source names two: the one the CI run started from and
the one the job's steps came from. Each is named the way the CI system's identity token names it.

| Field | Type | Meaning |
| --- | --- | --- |
| `repository` | string | The repository that holds the file, by the name the identity token gives. |
| `path` | string | The file's path from the repository's root. |
| `ref` | string or null | The Git reference the file was read at, such as `refs/heads/main`; `null` when the job pinned it to a commit. |
| `commit` | commit | The commit the file was read at. |

For GitHub Actions, Iltero Platform fills `pipeline_definition` from the identity token's `workflow_ref` and
`workflow_sha`, and `job_definition` from its `job_workflow_ref` and `job_workflow_sha`.

An environment's policy lists the definitions it allows, in `allowed_pipeline_definitions`: each entry names a
`repository`, a `path`, and exactly one of a `ref` or a `commit` ("an allowed pipeline definition names exactly one of a
Git reference or a commit"). The list is sorted by repository, path, Git reference and commit, an absent reference or
commit first, each entry once ("a list of allowed pipeline definitions is sorted by repository, path, Git reference and
commit, each entry once"), and holds at most 256 entries (`MAX_ALLOWED_PIPELINE_DEFINITIONS`). An empty list sets no
restriction, and the starter that checks it fails a job of an environment that lists none. A job's definition matches an
entry when the repository and the path are the same and the entry's reference, or its commit, is the definition's.
Repository and path are compared exactly, in the identity token's own spelling.

- A shared definition's repository is named by its name, which its owner can rename or hand over. An entry for a
  shared definition should pin a commit.
- An entry by Git reference trusts whoever can move that reference. An entry that pins a commit does not.
- An entry by branch also admits a job started by a protected tag whose commit is on that branch, so it trusts whoever
  the Git host lets create such a tag, including anyone its rule lets bypass it, and the definition may be an older
  version of the file from that branch's history.
- A job started by a protected tag reads its definition at that tag (`job_definition.ref` is `refs/tags/<name>`), which
  no entry by branch matches. Iltero Platform admits it by the branch's entry when the Git host reports the tag
  protected and the job's commit is on that branch, and then names that entry in
  `job_definition_admitted_by_protected_tag`, which is `null` otherwise. Its presence is Iltero Platform's word for
  both, read when it issued the job's token. A tag is protected when an active rule of the Git host covers the tag,
  blocks creating, moving and deleting it, and excludes none; a rule may still let the people it names bypass
  it. A commit is on the branch when it is the branch's head or an earlier commit of its history, including one that
  came in through a merge. It is an entry as listed: the same `repository` and `path` as `job_definition`, a `ref` that
  starts with `refs/heads/`, and no `commit`. It is always one the environment lists. The model refuses a verified
  source that breaks one of the first three rules: "a job's definition is admitted by a protected tag only when the
  job's definition was read at a tag"; "the allowed pipeline definition that admitted the job's definition by a
  protected tag names the same repository and path as the job's definition"; "the allowed pipeline definition that
  admitted the job's definition by a protected tag names a branch as its Git reference and no commit". It refuses an
  input whose entry the environment does not list, or that has no environment: "a job's definition is admitted by a
  protected tag only by an entry of the environment's allowed pipeline definitions". A run statement whose stage's CI
  job names an entry that the run's allowed pipeline definitions do not list is refused: "a stage's CI job is admitted
  by a protected tag only by an entry of the run's allowed pipeline definitions".
- Only the job's definition (`job_definition`) is matched, not the definition that called it (`pipeline_definition`):
  an allowed shared definition matches whichever workflow calls it.
- The record shows what the identity token named and, in `job_definition_admitted_by_protected_tag`, Iltero
  Platform's reading of the Git host. It does not show that the runner was untampered with, or that the
  credentials the job deployed with are bound to the definition.

The starter `ILT.COMMON.CHANGE.SOURCE.JOB_RAN_FROM_AN_ALLOWED_PIPELINE_DEFINITION` reads both, at `pre_deploy`, about
any change: the verified source there is the identity of the job that applies or deploys the change.

| Assertion | Checks | Reads |
| --- | --- | --- |
| `ILT.COMMON.CHANGE.SOURCE.JOB_RAN_FROM_AN_ALLOWED_PIPELINE_DEFINITION` | The job that deploys the change ran from a pipeline definition its environment lists, and the environment lists some | `verified_source.job_definition`, the definition of the job that applies or deploys the change, matches an entry of `organization_scope.environment.allowed_pipeline_definitions`, or `verified_source.job_definition_admitted_by_protected_tag` is an entry the environment lists for the same `repository` and `path`, and the entry's `ref` is its `ref`. An environment that lists none fails, so an unrestricted environment shows as a failure in every record that evaluates it. It is `unknown` (`not_supplied_by_the_server`) in a run the tool opened, and when Iltero Platform could not supply the verified source. Its remediation: "List the pipeline definitions the environment allows, each pinned to a commit where it is shared, and run the change from one of them." |

### The apply job's details

What Iltero Platform says, at the `pre_deploy` stage of an `iac_change` run it opened, about the job that applies the
change. A run may plan in one job and apply in a later one, after a person reviewed the plan; these details say which
job asked for them, the plan-stage record that counts and when Iltero Platform received it, when it issued the
details, the plan age limit, the saved plan file the job sent, the plan the job reports it rendered from
that file, and the plan the run is held to. The input carries them as `apply_job_details`, or the unknown marker
`{"__unknown": true, "reason": "not_supplied_by_the_server"}` when Iltero Platform could not supply them.

- **Model:** `iltero_schemas.models.iac.apply_job_details.ApplyJobDetails`

| Field | Type | Meaning |
| --- | --- | --- |
| `flow` | string | How the run applies its change: `plan_and_apply_in_one_job`, `apply_in_a_later_job`, or `job_not_identified` for a job Iltero Platform could not identify, held to the rules of a job that applies later (`ApplyJobFlow`; the constants `ONE_JOB_FLOW`, `LATER_JOB_FLOW` and `JOB_NOT_IDENTIFIED_FLOW`). |
| `apply_job` | object | The job that asked for the details: `ci_run_id`, `ci_run_attempt` (an integer from 1) and `ci_job_id` (`iltero_schemas.models.common.ci.CiJob`). |
| `accepted_plan_stage_record` | object | The plan-stage record Iltero Platform accepted for the plan the run applies. When the plan job ran more than once (several CI run attempts), it is the record from the latest attempt that sent one, and within that attempt the earliest record of the change that Iltero Platform kept. It names its `run_id`, `change_digest`, `plan_digest` (a keyed digest, see [Plan digests](#plan-digests)), and `artifact_digest`, the saved plan file the plan stage evaluated, `null` when it was given none. |
| `plan_stage_record_accepted_at`, `reply_issued_at` | timestamp | `plan_stage_record_accepted_at` is when Iltero Platform received that record; `reply_issued_at` is when it issued these details. Both are on Iltero Platform's own clock. |
| `plan_age_limit` | object | The longest plan age (`apply_job_timing.plan_age_seconds`) the details accept: `seconds`, from 1 to `MAX_PLAN_AGE_SECONDS` (604,800, seven days); `source`, `environment_policy` or `server_default` (`IacSettingSource`; the constants `ENVIRONMENT_POLICY_SOURCE` and `SERVER_DEFAULT_SOURCE`); and `policy_version`, the id of the environment policy version that set the limit, present exactly when that policy set it. |
| `approval_requirement` | object | Whether an approval of the apply job is required, and what set that: `required`; `source`, `environment_policy` or `server_default` (`IacSettingSource`); and `policy_version`, the id of the environment policy version that set it, present exactly when that policy set it. Only an environment's policy can require none. |
| `received_plan_file_digest` | digest, object or null | The digest the pipeline reported for the saved plan file the apply job holds; `{"outcome": "not_sent"}` (`PlanFileNotSent`) when a later apply job sent none; `null` exactly when the run plans and applies in one job. |
| `rendered_plan` | object or null | The apply job's report, which Iltero Platform passes on (`RenderedPlan`). The job renders its saved plan file, that is, turns it back into the tool's plan document, and reports that plan's `digest`, a keyed digest (see [Plan digests](#plan-digests)), with `digest_version`, the version of the keyed plan digest rule that computed it, and `tool`, the IaC tool. `{"outcome": "not_sent"}` (`RenderedPlanNotSent`) when a later apply job reported none; `null` exactly when the run plans and applies in one job. |
| `pinned_plan_digest` | keyed digest | The plan the run is held to, by its keyed digest (see [Plan digests](#plan-digests)). |

The model refuses:

- details issued before `plan_stage_record_accepted_at`: "the apply job's details are issued no earlier than the
  plan-stage record was accepted";
- a saved plan file named, or not, against the flow: "the apply job's details name the saved plan file it sent, or that
  it sent none, exactly when the run does not plan and apply in one job";
- a rendered plan named, or not, against the flow: "the apply job's details name the plan it rendered from its saved
  plan file, or that it sent none, exactly when the run does not plan and apply in one job";
- a rendered plan whose `digest_version` is not the version of its tool's keyed plan digest rule
  (`KEYED_PLAN_DIGEST_VERSIONS`): "a keyed plan digest names the version of the terraform keyed plan digest rule";
- a limit that names its policy version when the server's default set it, or names none when a policy did: "a plan
  age limit names its policy version exactly when the environment's policy set it";
- an approval requirement that names its policy version, or not, against its source: "an approval requirement names
  its policy version exactly when the environment's policy set it";
- an approval requirement that requires no approval unless an environment's policy said so: "only an environment's
  policy leaves the apply job without a required approval".

The approvals a stage reads are timed when Iltero Platform received them, by its own clock.

`apply_job_timing` is what `iltero_schemas.models.iac.apply_job_details.apply_job_timing(details, approvals)` works out
from `apply_job_details` and `approvals`, so that a check can compare it: the evaluator cannot subtract one time from
another. Every reader works it out the same way.

| Field | Type | Meaning |
| --- | --- | --- |
| `plan_age_seconds` | integer or marker | The plan age in whole seconds, from `plan_stage_record_accepted_at` to `reply_issued_at`: the time since Iltero Platform received `accepted_plan_stage_record`, not the time since the IaC tool wrote the plan file. It is measured to the nanosecond and rounded up, so an age a fraction of a second over the limit is over it. |
| `approvals_given_before_plan_stage_record_accepted` | integer or marker | The approvals of the apply job timed before `plan_stage_record_accepted_at`. |
| `approvals_given_after_plan_stage_record_accepted` | integer or marker | The approvals of the apply job timed at or after `plan_stage_record_accepted_at` and no later than `reply_issued_at`. |

An approval of the apply job is one a CI deployment review gave for that job: its `bound_to` equals `apply_job`. Every
field is the unknown marker when `apply_job_details` is; the two counts are when `approvals` is, beside details Iltero
Platform did supply. A pre-deploy input of an `iac_change` carries both parts (its profile requires them:
"pre_deploy_change: missing apply_job_timing"). Its details are about its own run, change and plan: their
`accepted_plan_stage_record` equals the input's `run.id`, `change.digest`, `plan.digest` and `plan.artifact_digest`,
"the apply job's details name the accepted plan-stage record of this run, change, plan and saved plan file". A run that
does not plan and apply in one job evaluated a saved plan file: "a run that does not plan and apply in one job evaluated
a saved plan file". No approval is timed after the details were issued: "no approval is timed after the apply job's details
were issued". Its `apply_job_timing` is what the function gives for its details and approvals, and any other value is
refused: "the input's apply_job_timing is what the function apply_job_timing gives for its apply job's details and
approvals".

### Commit review

`commit_review` says whether every commit a change ships since its review starting point was reviewed. At the
change's `pre_deploy` stage, Iltero Platform reads the repository's history at its git host, the service that keeps
the repository and its pull requests, and serves the outcome. It is a value only Iltero Platform holds, carried by the
`pre_deploy` input of an `iac_change` and of an `image_deploy`.

- **Model:** `iltero_schemas.models.common.commit_review.CommitReview`, one shape per `outcome`. The input checks it against
  its other parts with `iltero_schemas.models.common.commit_review.check_commit_review`.

The terms it uses:

- **The commits checked** are the first-parent line from `head_commit` back to, not including, the first commit on it
  that `counted_since.commit` has in its history: the commits that merges and direct pushes put on the branch, found
  by following each commit's first parent. A merge commit's content is checked against the reviewed final head of its
  pull request, which covers the commits the merge brings in, so those are not checked one by one. That includes the
  merge that brought the starting point in. The check covers only the files the pull request changed from its merge
  base, the commit where its final head and the branch before the merge last shared history, so a merge that changes
  any other file is not reviewed.
- **Reviewed.** A commit is reviewed when the merge of a pull request put it on that line (its merge commit, squash
  commit or rebased commits; a pull request that only contains the commit does not count), and before the merge an
  approval qualified for the pull request's final head.
- **A qualifying approval** is the reviewer's latest decision when the git host is read and was not dismissed: a
  re-approval or a request for changes after the merge replaces an earlier approval. The reviewer is a person who can
  write to the repository when the git host is read and is neither the pull request's author nor an author or
  committer of any of its commits.
- **A person** is a user account at the git host, machine users included. Apps, organizations, deleted accounts and
  unknown users are not.
- **The review starting point** is a commit an administrator recorded: the commits before it are not checked. A head
  commit that is the commit the count starts after has no commits to check. A head commit in the starting point's
  history, older than it, is `head_commit_before_review_starting_point`.
- **Where the count starts** (`counted_since`). Iltero Platform chooses where the count starts: after the review
  starting point, or after the head commit of an earlier reading of the same repository, decided after the same
  starting point was set, whose outcome was `reviewed` and whose head commit is on this head's first-parent line.
  Which such reading it counts from, if any, is its choice: counting from an older one, or from the starting point,
  only checks more commits. Those earlier readings form a chain that ends at the starting point. Each link was judged
  once, as the git host stood when it was read: a later reading does not judge again the commits an earlier one
  covered, so a decision made at the git host after a reading does not change what that reading judged. Iltero
  Platform keeps every reading of a chain as long as any record rests on it. More than 100 commits since the reading
  counted from is still `too_many_commits`.

**Limit:** who pushed to a pull request's branch is not checked. The reading keeps the repository's branch rules as
the git host reports them, including whether the most recent push needs another person's approval.

Every outcome has these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `outcome` | string | One of the eight outcomes below. |
| `host_reading_id`, `host_reading_digest` | UUID, digest | The reading of the git host the outcome was decided from, and a digest of what the decision rests on. The reading keeps when the host was read. With no review starting point the host is not called, and the reading is Iltero Platform's record of that. |
| `decided_at` | timestamp | When Iltero decided the outcome from that reading. |
| `repository` | object | The repository, as its git host names it (see [Git repository](#git-repository)). |
| `head_commit` | commit | The commit the change is from, where the line starts. |

`head_commit` and `repository` are what Iltero Platform verified, never what the input names. For an `iac_change`,
they are the commit and repository it verified from the identity the CI system gave the stage's own job. For
an `image_deploy`, they are the accepted build's `verified_commit` and `repository` (see
[The `image_deploy` body](#the-image_deploy-body)).

| `outcome` | Meaning | Further fields |
| --- | --- | --- |
| `reviewed` | Every commit on the line was reviewed. | `review_starting_point`, `counted_since`, `commits_counted` |
| `not_reviewed` | Some commits on the line were not reviewed. | `review_starting_point`, `counted_since`, `commits_counted`, `commits_not_reviewed`, `commits_not_reviewed_list_complete` |
| `too_many_commits` | The line holds more commits than Iltero Platform checks. | `review_starting_point`, `counted_since`, `commits_counted` |
| `no_review_starting_point` | No administrator recorded a review starting point for the repository. | none |
| `review_starting_point_not_in_history` | The review starting point is not in the head commit's history, so there is no line to check. | `review_starting_point` |
| `head_commit_before_review_starting_point` | The head commit is in the review starting point's history, older than it, so the review never covered it. | `review_starting_point` |
| `source_commit_not_verified_commit` | The input's source commit is not the commit Iltero Platform verified for the stage's own job, so a review of the verified commit says nothing about the change. `head_commit` is the verified commit. Only for an `iac_change`. | none |
| `build_commit_not_verified_commit` | The image's build names no commit, or another commit than the one Iltero verified for its build, so a review of the verified commit says nothing about the image. Only for an `image_deploy`. | none |

`source_commit_not_verified_commit` and `build_commit_not_verified_commit` come before every other outcome: when one
holds, nothing else is decided.

| Field | Type | Meaning |
| --- | --- | --- |
| `review_starting_point` | object | The commit an administrator recorded (`commit`), who set it (`set_by`: `provider` and `id`, as an approval's `actor`), when (`set_at`, a timestamp) and why (`reason`, text of 1 to 1024 characters). |
| `counted_since` | object | The commit the count starts after, not counted (`commit`), and the earlier reading whose head commit it is (`earlier_reading`): that reading's own `host_reading_id` (UUID) and `host_reading_digest` (digest), and when its outcome was decided (`decided_at`, a timestamp). `earlier_reading` is `null` for a count since the review starting point. |
| `commits_counted` | integer | The commits on the line since `counted_since.commit`, from 0. At most 100 (`MAX_COMMITS_CHECKED`) for `reviewed` and `not_reviewed`. For `too_many_commits`, more than 100, and the line holds at least this many. |
| `commits_not_reviewed` | list | Each commit not reviewed (`commit`) and why (`reason`): 1 to 50 entries (`MAX_COMMITS_NOT_REVIEWED`), the first found walking back from the head commit, each listed once, sorted. |
| `commits_not_reviewed_list_complete` | boolean | Whether the list holds every commit not reviewed. Iltero Platform stops listing after 50. |

Each commit not reviewed has one reason, Iltero Platform's word, backed by the reading: the first of these that holds,
in this order (`NotReviewedReason`).

| `reason` | Meaning |
| --- | --- |
| `no_pull_request` | No pull request could have put the commit on the line. |
| `pull_request_not_merged` | The pull request was not merged. |
| `pull_request_not_read_in_full` | The git host would not list all of the pull request's commits, approvals or changed files. |
| `merged_commits_not_one_line` | The commits the merge put on the line are not one first-parent line. |
| `no_qualifying_approval` | No approval qualified for the pull request's final head. |
| `approved_after_merge` | The qualifying approval came after the merge. |
| `changed_after_approval` | A file the merge changed, from the first parent of the earliest commit it put on the branch to its merge commit, is one the pull request did not change (its final head holds it as at the merge base), or has another mode or content than in the approved final head. |

Of several pull requests that could have put a commit on the line, one that reviewed it is enough. Otherwise the
commit takes the reason of the one that met the most conditions, the one with the lowest id on a tie.

Iltero Platform serves the unknown marker `{"__unknown": true, "reason": "not_supplied_by_the_server"}` in place of the
part when it could not read the git host or has no adapter for it, when no server opened the run, and when an image
deploy has no accepted build.

Rules:

| Rule | Refused with |
| --- | --- |
| `commits_not_reviewed` lists each commit once, sorted. | "commit_review lists each commit not reviewed once, sorted" |
| The list is incomplete only when it holds 50 entries, the most it may, and more commits were counted. | "commit_review's list of commits not reviewed is incomplete only when it holds 50, the most it may, of more commits counted" |
| The list holds no more commits than `commits_counted`. | "commit_review lists no more commits not reviewed than it counted" |
| The list never names `counted_since.commit`, which is the review starting point when the count starts there. | "commit_review never lists the commit it counts since as not reviewed" |
| With no earlier reading, `counted_since.commit` is the review starting point. | "commit_review counts since the review starting point when it names no earlier reading" |
| With an earlier reading, `counted_since.commit` is not the review starting point. | "commit_review counts since an earlier reading only of a commit after the review starting point" |
| The earlier reading is not the outcome's own: its `host_reading_id` is not the outcome's `host_reading_id`. | "commit_review counts since an earlier reading, not its own" |
| The earlier reading's `decided_at` is later than the review starting point's `set_at`. | "commit_review counts since a reading decided after its review starting point was set" |
| The earlier reading's `decided_at` is earlier than the outcome's `decided_at`. | "commit_review counts since a reading decided before its own outcome" |
| The count is 0 exactly when `head_commit` is `counted_since.commit`. | "commit_review counts no commits exactly when the head commit is the one it counts since" |
| `reviewed` and `not_reviewed` count at most 100 commits. | "commit_review checks at most 100 commits; more is too_many_commits" |
| `too_many_commits` counts more than 100. | "commit_review is too_many_commits only for more than 100 commits" |
| The review starting point's `set_at` is no later than `decided_at`. | "commit_review's review starting point was set no later than the outcome was decided" |
| For `review_starting_point_not_in_history`, the starting point is not `head_commit`. | "a review starting point that is the head commit is in its history" |
| For `head_commit_before_review_starting_point`, the starting point is not `head_commit`. | "a head commit that is the review starting point is not before it" |
| `iac_change`: the part is the unknown marker when `organization_scope.environment` is `null` or its `production` is the marker. | "commit_review holds the unknown marker when the input names no environment or its production flag is the marker: only a server that opened the run reviews its commits" |
| `iac_change`: the outcome is never `build_commit_not_verified_commit`. | "an infrastructure change's commit_review is not about an image's build" |
| `iac_change`: `head_commit` is `source.commit.sha`, except for `source_commit_not_verified_commit`, where it is not. | "commit_review.head_commit is source.commit.sha, unless the outcome is source_commit_not_verified_commit, which names the verified commit" |
| `image_deploy`: the outcome is never `source_commit_not_verified_commit`. | "an image deploy's commit_review is not about an infrastructure change's source commit" |
| `image_deploy`: the part is the unknown marker unless `change.build` is an accepted build. | "commit_review holds the unknown marker when the deploy has no accepted build" |
| `image_deploy`: `head_commit` and `repository` are `change.build.verified_commit` and `change.build.repository`. | "commit_review.head_commit and repository are the accepted build's verified_commit and repository" |
| `image_deploy`: the outcome is `build_commit_not_verified_commit` exactly when `change.build.build_commit` is not `change.build.verified_commit`, `null` included. | "commit_review is build_commit_not_verified_commit exactly when the accepted build's build_commit is not its verified_commit" |

The starter assertion `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` reads the part. It is about any change
(`change_type: null`), at `pre_deploy`, about the `change` target:

| Assertion | Title | Passes when |
| --- | --- | --- |
| `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` | Every commit the change ships since its review starting point was merged through a pull request with a qualifying approval | `commit_review.outcome` is `reviewed`. It fails for every other outcome, and is `unknown` with `not_supplied_by_the_server` when the part is the unknown marker. In a run the tool opened it is never `pass`, `fail` or `not_applicable`, and when it is `unknown` its reason is `not_supplied_by_the_server`, so a `pre_deploy` stage that evaluates it is never `met`, and is `undecided` when nothing else is wrong; see the record rule for such a run in [Change Assurance Record (CAR)](#change-assurance-record-car). Not built in: a project adds it, and an exception may name it. Its remediation: "Merge every commit through a pull request approved on its final head, before the merge, by a person who can write to the repository and wrote none of it; run the change from, or build the image from, the commit Iltero verified; have an administrator set a review starting point when none fits." |

#### Git repository

A repository as its git host names it (`iltero_schemas.models.common.git.GitRepository`). A git host's ids are unique only
within one instance of it, so the id is read with the host and instance.

| Field | Type | Meaning |
| --- | --- | --- |
| `host` | string | The git host: `github` (`iltero_schemas.models.common.git.GIT_HOSTS`). Any other is refused. |
| `instance` | identifier | The instance of the git host, by its host name, such as `github.com`. |
| `repository_id` | identifier | The repository's id at the git host, which does not change when the repository is renamed. |

### Apply with the state not read

The state is the IaC tool's record of the resources it manages. When the pipeline says the tool could not read the
state after the apply, the post-deploy stage is still recorded, from the apply log alone. That the state was not read
is the pipeline's word; nothing corroborates it. `deployment.apply.state` is then the unknown marker
`{"__unknown": true, "reason": "state_not_read"}` (`iltero_schemas.models.iac.markers.StateNotRead`), with no other
key, and `deployment.apply.outcomes_from` is `apply_log_alone`.

Such a deployment shows that an apply was invoked, which plan the pipeline says it applied, by its digest, and what
the log says happened to each change. When the apply has a `timing`, it started no earlier than the plan stage was
observed, by the clocks that wrote them; an apply whose every operation is unknown may have no `timing`. The
deployment does not show which resources the state holds, and no outcome of the apply was held to the state. The
record does not show why the state was not read, nor whether the apply failed.

Each change says how its outcome is known (`outcome_from`):

| `outcome_from` | Meaning |
| --- | --- |
| `apply_log` | The log's word, held to the applied plan by address, action and operation, and to which resources the state holds. |
| `apply_log_alone` | The log's word, held to the applied plan only, since the state was not read. |
| `state` | The log lost what happened to the change, and the state settled which operations completed. Only a `create`, `delete` or `replace`, as `applied`, `errored` or unknown. |
| `none` | Nothing settles it. `outcome` is an unknown marker, and so is `completed` for a change that needs an operation: `deployment_log_incomplete` for an update the log lost, which the state never settles, or `state_not_read` where only the state would have settled it. |

Rules:

- `outcomes_from` is `apply_log_alone` exactly when `state` is the marker: "outcomes_from is apply_log_alone exactly
  when the state after the apply was not read".
- With the state not read, every change is `apply_log_alone`, or `none`: "with the state not read, a change is known
  from the log alone or not at all". A change is `none`, with the `state_not_read` marker as its `outcome`, where only
  the state would have settled it: a `create`, `delete` or `replace` whose end the log lost, with the marker as
  `completed` too, and every change that needs no operation (a rename, an import or a `forget`), whose `completed` is
  `[]`. A change that needs no operation is never `no_operation` or `not_attempted` without the state: "only the
  state after the apply shows whether a change that needs no operation was done". Any other use of the marker is
  refused: "a change stays unknown for want of the state only when the state would have settled it: a create, delete
  or replace whose end the log lost, or a change that needs no operation".
- With the state read, no change is `apply_log_alone`, and no change or deposed object's delete holds the
  `state_not_read` marker: "a change stays unknown for want of the state only when the state was not read".
- The log and the state are held to one IaC tool only when the state was read.
- When the log lost messages, whether or not the state was read, no change that needs an operation is `not_attempted`; a
  change that needs no operation is not affected. The log cannot show that a change it never names was not started, and
  the state never shows that a change was not attempted. "a log that lost messages never shows that a change with
  operations was not attempted: it is unknown". For `terraform`, the log lost messages when `damaged_messages` or
  `interrupted_operations` is above 0, or when its `summary` is the `deployment_log_incomplete` marker, and no deposed
  object's delete is then `not_attempted` either: "a log that lost messages never shows that a deposed object's delete
  was not attempted: it is unknown".
- For `terraform`: Terraform 1.14 ends an apply log with its counts when the apply ran to its end, and with its errors
  when it stopped. `errors_reported` counts the error diagnostics the log holds, each counted whether or not the
  record keeps it; a warning is not counted, and a damaged line is counted in `damaged_messages` instead. The `summary`
  is `null` exactly when `errors_reported` is above 0: "an apply log that reports an error holds no counts: its
  summary is null". A log that holds neither its counts nor an error was cut short: its `summary` is the
  `deployment_log_incomplete` marker, "an apply log that holds neither its counts nor an error was cut: its summary is
  unknown", and the log counts as having lost messages, so no change with operations and no deposed object's delete
  is `not_attempted`.
- A change that needs no operation, left unknown, is not an operation that may have run: an apply whose only unknown
  changes need no operation has a `timing` only when an operation ran.
- For `terraform`: with the state not read, every deposed object's delete is the `state_not_read` marker: "with the
  state not read, every deposed object's delete is unknown". A change that needs an operation left `none` needs a
  log that lost messages: "only a log that lost messages leaves a change to the state or unknown". The one
  exception: with the state not read, a `delete`, or a `replace` that deletes, at an address that also holds deposed
  objects may be `none` with the `state_not_read` marker even when the log lost no messages, since the log names every
  delete at that address alike and only the state shows which was the current object's. A change that needs no
  operation, left unknown, still allows the `summary`; an import among them is still counted in `imported`. The
  summary's `removed` count may include the deposed deletes left unknown.
- A `post_verify` input whose deployment's state was not read is refused: "post-verify needs the identities the state
  after the apply gives, and the state after the apply was not read".

An assertion that reads a change's outcome decides on the log's word alone. One that reads a `state_not_read` marker,
such as `deployment.apply.state.tool`, is `unknown` with reason `state_not_read`.
`ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN` reads only the applied plan, so it still decides. A
`not_equal` or `not_in` over `outcomes_from` also matches `apply_log_alone`: `not_equal: apply_log_and_state` holds when
the state was not read. The same holds for each change's `outcome_from`, which has four values (`apply_log`,
`apply_log_alone`, `state`, `none`): `not_equal: state` matches `apply_log_alone`.

## AssuranceEvent

An assurance event is one verdict: the result of one assertion about one subject, with the provenance needed to say
who produced it and to reproduce it.

- **apiVersion:** none. An event travels inside a [CAR](#change-assurance-record-car), and in the events file of its
  stage.
- **Model:** `iltero_schemas.models.common.event.AssuranceEvent`

| Field | Type | Meaning |
| --- | --- | --- |
| `assertion` | object | The assertion's `id`, `version` and the `digest` of its document as it was read. |
| `subject` | object | The subject's `kind`, `key` and `identities`, in the same shape as on the evaluation input, with at most 2 identities. `key` is `null`, and `identities` empty, exactly when no subject was in scope. |
| `evaluation` | object | The [`activity`](#change-types-and-activities) and `stage` the evaluation belongs to, the `status`, the runner's `status_reason` and `status_detail`, and the policy's own reason (`policy_reason`) and `observations`. |
| `provenance` | object | Where the verdict came from (see below). |
| `observed_at` | timestamp | The run's timestamp. Every event of one run carries the same value. |

`iltero_schemas.models.common.event.event_digest(event)` gives an event's digest: the digest of its canonical JSON (RFC
8785), the same whether the event is read from its stage's events file or sent on its own.

| `provenance` field | Meaning |
| --- | --- |
| `run` | The run `id` and the `unit`, a unit name. A unit is the part of a project the IaC tool plans and applies as one. |
| `source_commit`, `checked_content` | The commit and the [checked content](#checked-content) the evaluation is about. |
| `input_digest` | The digest of the assurance context the evaluator received. |
| `evaluator` | The engine that produced the verdict. For `opa`: its `version`, binary `digest` and the `limits` applied: `timeout_seconds`, `memory_limit`, `max_output_bytes`, `evaluations_per_process`, `capabilities_digest` and `platform`. For a scanner (`checkov` or `trivy`): the `version` the scanner wrote into its report (`null` for a member of a scanner requirement that gave no report) and what its verdict rests on (see below). What ran, and where, is named once on the scanner's report (`ScannerReport`, in the [CAR](#change-assurance-record-car)'s `scanners`), which the evaluation names by its `input_digest` (see [Evaluations from a scanner's results](#evaluations-from-a-scanners-results)). |
| `bundle` | The bundle the program came from: `kind` (`server` or `local_bundle`), `tarball_digest`, the SHA-256 of the bytes of the bundle tarball the evaluator loaded, `content_digest` and `key_id`. For `server`, they are the served [descriptor](#assertionbundledescriptor)'s `tarball_digest`, `content_digest` and `key_id`. For `local_bundle`, `tarball_digest` is the digest of the tarball the tool built, and `content_digest` and `key_id` are `null`, because a bundle the tool built has no descriptor. Any other combination is refused: "a bundle names its content digest and signing key exactly when its kind is server". The writer's claim: nothing compares these values with a descriptor. Present exactly when the evaluator is `opa`. An evaluation whose `assertion_source` is `server_bundle` and that ran over a bundle names a bundle of kind `server`; otherwise it is refused: "an assertion from the server's bundle is evaluated over the server's bundle". |
| `scanner_checks` | The scanner checks entry of a [scanner check mapping](#scannercheckmapping) whose checks decided the evaluation, by its `digest` alone (`ScannerChecksRef`). Present exactly when the evaluator is a scanner; otherwise it is refused: "a scanner checks entry is named exactly when a scanner's result was read for this evaluation". |
| `assertion_source`, `assertion_source_digest` | Where the assertion came from, and its source digest. `server_bundle`: an assertion bundle Iltero Platform served. `local`: the project's own files; `custom_rego` when hand-written in Rego. A record of a run Iltero Platform opened has only `server_bundle`. `contract_starter`: a starter assertion this package ships, added to a local run. The writer's claim. |
| `compiled_digest`, `compiler` | The compiled program's digest, and the compiler's `version`, `contract_version`, `contract_digest` and `install` (`wheel` or `editable`). Absent for a scanner. |
| `executor` | Who ran the evaluation: `type` (`human` or `workload`), `provider` (`local`, `ci` or a CI system such as `github_actions`) and the CI system's run id (`ci_run_id`). |
| `served_by` | For an evaluation whose input may carry parts only Iltero Platform holds (approvals, earlier evaluations, the commit review, the verified source, the verified attestation: an `iac_change` input at `pre_deploy`, an `image_build` input at `plan`, and an `image_deploy` input at `pre_deploy`), where they came from: `server` or `none`. `null` for every other input (`iltero_schemas.profiles.reads_server_held_parts`). It names where the server's reply came from: the parts only Iltero Platform holds (`SERVER_HELD_PARTS`: `evaluations`, `approvals`, `commit_review`, `verified_source`, `attestation_outcome`, `apply_job_details`). A value Iltero Platform supplies inside another part is not counted: the environment's production flag and allowed pipeline definitions (`organization_scope.environment.production` and `allowed_pipeline_definitions`) in every input, and the accepted build (`change.build`) in an `image_deploy` input. In a run the tool opened, such a value holds the unknown marker (`not_supplied_by_the_server`), so it follows `run.opened_by`. The `post_deploy` and `post_verify` inputs of an `image_deploy` name no `served_by`. |

Key rules:

- `status` is one of six values. Only `pass` and `fail` may omit `status_reason`, and a reason must belong to its
  status:

  | Status | Reasons |
  | --- | --- |
  | `pass` | none |
  | `fail` | none: a failure's reason is the policy's `policy_reason` |
  | `unknown` | `known_after_deploy`, `redacted`, `path_missing`, `not_a_list`, `unspecified`, `not_supplied_by_the_server`, `not_reported_by_tool`, `deployment_log_incomplete`, `state_not_read`, `kind_unmapped`, `rendered_plan_not_sent`, `replan_not_compared`, `scanner_result_unresolved`, `scanner_report_incomplete` |
  | `not_applicable` | `when_guard_excluded`, `no_subject_in_scope` |
  | `not_evaluated` | `scanner_not_run`, `credential_denied`, `resource_type_unsupported`, `scanner_version_not_allowed`, `timeout`, `subject_unresolved`, `evaluator_unavailable`, `identity_unverified`, `stage_not_run`, `suppressed_in_source`, `tool_reports_only_failures`, `no_result_of_the_mapped_checks`, `no_result_in_the_report`, `no_scanner_report` |
  | `error` | `evaluator_crash`, `evaluator_timeout`, `evaluator_memory_limit`, `output_overflow`, `output_contract_violation`, `adapter_parse_failure`, `bundle_verification_failed`, `compile_failure` |

- Only an evaluation of `ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES_EVALUATED_PLAN` gives `rendered_plan_not_sent`
  (`iltero_schemas.models.common.event.RENDERED_PLAN_NOT_SENT`), and only an evaluation of
  `ILT.IAC.CHANGE.CONTENT.REPLAN_HAS_SAME_ACTIONS_AS_EVALUATED_PLAN` gives `replan_not_compared` (`REPLAN_NOT_COMPARED`;
  both in `REASONS_OF_ONE_CHECK`): "only an evaluation of ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES_EVALUATED_PLAN
  gives the reason rendered_plan_not_sent", and the same for the re-plan check's reason.
- An event is checked on its own against its activity. Its activity, stage and subject kind have a profile
  (`iltero_schemas.profiles.profile_for`); otherwise it is refused, such as "stage 'plan' is not valid for target kind
  'artifact' in an iac_change input". Its `provenance.checked_content.kind` is the activity's
  (`CHECKED_CONTENT_KIND_OF`: `plan` for `iac_change`, `container_image` for `image_build` and `image_deploy`): "an
  image_build evaluation names the container_image it checked".
- An event's assertion id sits in the namespace its `provenance.assertion_source` allows:

  | Rule | Refused with |
  | --- | --- |
  | Whatever its source, an event's assertion has the namespace `ILT` or one that does not start with `ILT`. | "an assertion's namespace is ILT or one not starting ILT" |
  | An assertion from the project's own files (`local` or `custom_rego`, `iltero_schemas.models.common.event.PROJECT_ASSERTION_SOURCES`) has an id whose namespace does not start with `ILT`. | "an assertion from a project's own files has an id outside ILT" |
  | An assertion named as a starter (`contract_starter`) is one this package ships, at its version and document digest (`iltero_schemas.assertions.SHIPPED_ASSERTIONS`, each a `ShippedAssertion` with its `version`, document `digest` and `compiled_digest`). | "an assertion named as this package's starter is the document this package ships" |

- A built-in assertion's id is reserved. `iltero_schemas.assertions.BUILT_INS`, the built-ins among
  `SHIPPED_ASSERTIONS`, gives each built-in (`ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN`, `ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT_AFTER_APPLY`,
  the five [checks of the apply job](#the-checks-of-the-apply-job),
  `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT`,
  `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT`,
  `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT`,
  `ILT.IMAGE.DEPLOYMENT.CONTENT.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE` and
  `ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE`) as shipped; `BUILT_IN_IDS` is the set of their
  ids. An event that names a built-in is evaluated as shipped, and each rule is refused with its message, where the
  id stands for the built-in's:

  | Rule | Refused with |
  | --- | --- |
  | `assertion.version` and `assertion.digest` are the shipped ones. | "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT is a built-in assertion: it names the document this package ships" |
  | `provenance.assertion_source` is `contract_starter` or `server_bundle` (`iltero_schemas.models.common.event.BUILT_IN_SOURCES`). | "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT is evaluated from this package or the server's bundle" |
  | `provenance.compiled_digest` is the shipped module's. It is `null` only when no evaluator ran (`evaluator` is `null`). | "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT runs the module compiled from the document this package ships" |

- No scanner's result decides an assertion in `iltero_schemas.assertions.NOT_DECIDED_BY_SCANNERS`: the built-in
  assertions, and the starters that read a value only Iltero Platform holds (`ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED`,
  `ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED`, `ILT.IAC.CHANGE.APPROVAL.SENSITIVE_CHANGE_APPROVED` and
  `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN`). An event that names one with
  `provenance.scanner_checks` is refused, with its id: "ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED is never decided
  by a scanner's result".
- An evaluation from a scanner's results is one whose `provenance.evaluator` is a scanner. Its rules:

  | Rule | Refused with |
  | --- | --- |
  | It is about a resource (`subject.kind: resource`). | "an evaluation from a scanner's result is about a resource" |
  | Its `status` and `status_reason` are one of the pairs in `iltero_schemas.models.iac.scanner_evaluator.SCANNER_OUTCOMES` (see below). | "an evaluation from a scanner's results is one of: fail, not_evaluated/no_result_in_the_report, not_evaluated/no_result_of_the_mapped_checks, not_evaluated/scanner_not_run, not_evaluated/scanner_version_not_allowed, not_evaluated/suppressed_in_source, not_evaluated/tool_reports_only_failures, pass, unknown/known_after_deploy, unknown/not_reported_by_tool, unknown/scanner_report_incomplete, unknown/scanner_result_unresolved" |
  | It read no values from Iltero Platform: `provenance.served_by` is not `server`. | "an evaluation from a scanner's result reads no values from the server" |
  | Only such an evaluation gives `scanner_version_not_allowed`, `suppressed_in_source`, `tool_reports_only_failures`, `scanner_result_unresolved`, `scanner_report_incomplete`, `no_result_in_the_report`, `no_result_of_the_mapped_checks` or `scanner_not_run` (`SCANNER_ONLY_REASONS`). | "only an evaluation from a scanner's results is scanner_version_not_allowed" (with the reason) |
  | It names a project's exception (`local_exception`) only when it is `suppressed_in_source`. | "a scanner's evaluation names a project's exception only for a suppressed check" |
  | It names no compiled module and no compiler. | "a scanner's result was not compiled here, so it names no module and no compiler" |
  | Its evaluator's `version` and its `provenance.input_digest` are `null` exactly when it is `scanner_not_run`. | "a scanner's evaluation names no version and no input exactly when the scanner gave no report" |
  | A `scanner_not_run` evaluation has empty `result_addresses`, `unknown_paths` and `failed_rule_ids`, and its `undecided_rule_ids` are its `rule_ids`. | "a scanner that gave no report decided none of its mapped checks and read no resource" |
  | A `no_result_of_the_mapped_checks` evaluation has the same empty lists, and its `undecided_rule_ids` are its `rule_ids`. Unlike `scanner_not_run`, it names its scanner's `version` and its `provenance.input_digest`. | "a scanner whose report holds no result of its mapped checks decided none of them and read no resource" |
  | A `no_result_in_the_report` evaluation has the same empty lists, and its `undecided_rule_ids` are its `rule_ids`; it also names its scanner's `version` and its `provenance.input_digest`. | "a scanner whose report holds no result at all decided none of its checks and read no resource" |

  A scanner `evaluator` (`iltero_schemas.models.iac.scanner_evaluator.ScannerEvaluator`) also names what the verdict
  rests on. Each list is sorted, each item once ("rule_ids is sorted, each once", with the field's name):

  | Field | Meaning |
  | --- | --- |
  | `rule_ids` | The checks its scanner checks entry lists, 1 to 16. |
  | `subject_match` | How their results found the subject: `exact_address` or `plan_configures`. |
  | `result_addresses` | The plan addresses of the resources the results it rests on were about, at most 16. Empty when no result of a mapped check was about the subject. |
  | `unknown_paths` | The paths, at most 512, that the plan marks known only after the deployment on those resources and that a key the result read, or a path of the entry's `paths_read`, reaches. |
  | `failed_rule_ids`, `undecided_rule_ids` | The mapped checks that failed for the subject, and those that decided nothing about it. Each names mapped checks, and no check is in both: "failed_rule_ids and undecided_rule_ids name mapped checks, each in one of them". |
  | `local_exception` | The project's own exception the source's suppression rests on (`LocalExceptionRef`: its `id` and the `file_digest` of the [LocalExceptions](#localexceptions) file it is in), or `null`. A record of a run Iltero Platform opened names none: "a record of a run the server opened names no exception from a project's own files". |

  A record ties each one to the scanner report its stage kept and to the scanner checks entry, in one of the scanner
  check mappings its stage applied, that decided it (see [Evaluations from a scanner's
  results](#evaluations-from-a-scanners-results)).
- A policy can return `pass`, `fail`, `unknown` or `not_applicable`. Only the runner sets `not_evaluated` and
  `error`.
- A policy verdict names its `input_digest`. When no subject was in scope, the event's subject has no `key` and no
  `identities`, and the event has no `input_digest`.
- `evaluator` is `null` only for `evaluator_unavailable`, `no_subject_in_scope` and `no_scanner_report` (an
  assertion that only scanners decide, when no report the stage was given has checks mapped to it). A
  `scanner_not_run` evaluation names its scanner, with `version: null`.
- Reading an event or a record does not compare its OPA evaluator with the [pinned OPA
  release](02-conformance-vectors.md#the-pinned-opa-release). A verifier that checks it calls
  `iltero_schemas.models.common.pinned_evaluator.pinned_evaluator_problems(events)`, which returns every problem as a
  `(where, what)` pair, such as `("events.0.provenance.evaluator.digest", "is not the digest of the pinned OPA binary
  for its platform")`. A scanner's evaluation, and one no evaluator ran, names no OPA binary and is not compared. The
  check compares the binary the record states with the pin; it cannot show which binary ran.

  | `where` | `what` |
  | --- | --- |
  | `events.<index>.provenance.evaluator.version` | "is not the pinned OPA release `<version>`" |
  | `events.<index>.provenance.evaluator.limits.platform` | "is not a platform the pinned OPA release has a binary for" |
  | `events.<index>.provenance.evaluator.digest` | "is not the digest of the pinned OPA binary for its platform" |

  `iltero_schemas.models.common.pinned_evaluator.evaluator_binary_result(events)` turns these problems into a
  verification report's [`evaluator_binary`](#verificationreport) result.
- From worst to best, statuses rank `not_evaluated`, `error`, `unknown`, `fail`, `not_applicable`, `pass`
  (`iltero_schemas.models.common.event.STATUS_SEVERITY`).
- A policy's `policy_reason` is at most 2 KiB. Its `observations` are at most 512 KiB of canonical JSON, nested at
  most 4 levels.

### How evaluators combine

A stage may evaluate one assertion about one subject with several evaluators: its own rule, which OPA runs, and each
scanner whose report the stage was given and whose checks are mapped to the assertion. Each gives its own event. The
stage's verdict for that assertion and subject is their combined verdict (`iltero_schemas.models.common.verdicts`); verdicts
of different stages never combine. The status that comes first in `COMBINING_ORDER` wins:

| Order | Status | Why |
| --- | --- | --- |
| 1 | `fail` | One evaluator's failure is never outweighed. |
| 2 | `unknown` | A value one evaluator could not settle keeps a pass from standing. |
| 3 | `pass` | Stands only where no evaluator failed or could not settle the value. |
| 4 | `not_applicable` | |
| 5 | `error` | Not a decision: it never hides another evaluator's decision. |
| 6 | `not_evaluated` | Not a decision. |

A run can require groups of scanners, one scanner of each group (`scanners.scanner_requirements`, see
[Change Assurance Record (CAR)](#change-assurance-record-car)). A group of one requires that scanner. A member of a
group gives a gap for an assertion and subject when it gave no report (`scanner_not_run`, see [Evaluations from a
scanner's results](#evaluations-from-a-scanners-results)), when its report came from a version its scanner checks entry
does not allow (`scanner_version_not_allowed`), or when its report holds no result of the entry's checks
(`no_result_of_the_mapped_checks`) or no result at all (`no_result_in_the_report`) (`SCANNER_REQUIREMENT_GAP_REASONS`).

Only the members whose checks are mapped to the assertion count for a check. A group is unmet for an assertion and
subject when at least one member that counts evaluated it and each one that did gave a gap. When no member counts, the
group places nothing on that check. An unmet group is a gap no pass fills: it cancels every `pass` and `not_applicable`
(`CANCELLED_BY_AN_UNMET_SCANNER_REQUIREMENT`), and the order above applies to what is left. A `fail` or `unknown` still
stands, and so does another evaluator's `error`. A pass beside the gap gives `not_evaluated`, decided by the members
that gave it. A group one of whose members read the input cancels nothing, and neither does a scanner no group names:
its `scanner_version_not_allowed`, `no_result_of_the_mapped_checks` or `no_result_in_the_report` is an evaluation that
could not decide, like any other. The members of a group need not check the same things, so a group is only as strong as
its weakest member. `combined_verdict` and `stage_verdicts` take the groups (`scanner_requirements`, which
`stage_scanner_requirements` reads from a stage record, each group as the set of its members).

For example, the plan stage of `records/iac/local_run_scanner_required.json` names two groups of one, Checkov and
Trivy, and was given only Checkov's report. Its five checks give ten events. OPA and Checkov both pass
`ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC` and `ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED`, and Trivy's `scanner_not_run`
leaves its group unmet, which cancels both passes:

| Counts | `pass` | `fail` | `unknown` | `not_evaluated` |
| --- | --- | --- | --- | --- |
| OPA's own (`evaluator_status_counts.opa`) | 2 | 2 | 1 | 0 |
| Checkov's own (`evaluator_status_counts.checkov`) | 2 | 1 | 0 | 0 |
| Trivy's own (`evaluator_status_counts.trivy`) | 0 | 0 | 0 | 2 |
| Combined (`status_counts`) | 0 | 2 | 1 | 2 |

So an evaluator's own passes can sit beside a combined `pass` count of 0. The verdict reads only the combined counts.

The same stage with one group of both scanners (`{"any_of": ["checkov", "trivy"]}`, the `records_valid/` case
`iac_record_whose_group_of_two_scanners_is_met_by_the_one_that_read_the_plan`) is met by Checkov, which read the plan.
Both passes stand, so the combined counts are 2 `pass`, 2 `fail` and 1 `unknown`. Trivy still gives its two
`scanner_not_run` evaluations, since every member that gave no report gives one. They are listed as an
`evaluator_did_not_decide` gap (count 2), which leaves the stage's evidence `whole`.

The combined verdict names, in `decided_by`, the engine of every evaluator whose own status is the one it reached
(`combined_verdict`, `stage_verdicts`). A stage's `status_counts` and `evaluations` count combined verdicts, not events;
its [`evaluator_status_counts`](#each-evaluators-own-counts) count events. An evaluation that could not decide and that
its combined verdict does not count is listed as an [`evaluator_did_not_decide` gap](#change-assurance-record-car).

## Change Assurance Record (CAR)

A Change Assurance Record (CAR) is the record of one attempted change, for one unit of one run: an infrastructure
change, the build of an artifact, such as a container image, or the deployment of a built image to one environment.
It holds the evaluations, what the deployment did and the evidence each part cites. It exists whatever the outcome:
deployed, failed, stopped, refused before deployment, or a plan that changes nothing.

A CAR records technical and process assurance results. It does not, by itself, establish certification or compliance
with a regulatory framework.

- **apiVersion:** `iltero.com/v1`, with `kind: ChangeAssuranceRecord`
- **Model:** `iltero_schemas.models.common.car.CAR`

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `ChangeAssuranceRecord`. |
| `metadata` | object | The record's `uuid`, its id, and nothing else. The `uuid` is derived from the run and the unit (`iltero_schemas.canonical.record_uuid(run_id, unit)`): a version 5 UUID, in the namespace `RECORD_UUID_NAMESPACE`, of the text `iltero-car:<run.id>:<unit>`. Every stage of the run that reports on the unit writes the same record under the same id, and a reader recomputes it. |
| `run` | object | The run's `id` (UUID) and `opened_by`, who opened it: `server` when the writer says a server opened the run, Iltero Platform or a self-hosted one, `local` when the tool opened it on its own. Only that server confirms that it opened a run, in the [run statement](#run-statement) it signs when the run ends (see [What checking offline establishes](#what-checking-offline-establishes)). |
| `unit` | unit name | The unit the record covers: a [unit name](#units-file) (`UnitName`). |
| `subject` | object | What the record is about (`iltero_schemas.models.common.record_subject.RecordSubject`): `kind: change`, the `environment`: the environment the change is for, in the shape of an [AssuranceContext](#assurancecontext)'s `organization_scope.environment` (`iltero_schemas.models.common.context_parts.Environment`), with its `name`, `production`, whether Iltero Platform's environment policy treats it as production, and `allowed_pipeline_definitions`, the [pipeline definitions](#pipeline-definitions) it allows, both the unknown marker in a run the tool opened (see the rules below), and every evaluation input a stage kept names the same environment, name, `production` value and allowed pipeline definitions (see [Checking the kept evaluation inputs](#checking-the-kept-evaluation-inputs)); `null` when the change is for no environment, such as an image build (`RecordSubject.environment_name` gives the name, or `null`), the `unit`, the `source`: the code the change comes from, in the shape of an [AssuranceContext](#assurancecontext)'s `source`, the `project_directory`: the project's directory relative to the repository's root, `.` for the root (`iltero_schemas.models.common.fields.DirectoryPath`), and the `project_tree`: that directory's git tree at the record's commit (see the project tree rule below). Every project path the record names is relative to it, and a reader can follow one to the repository only with the record's repository and commit; a record of a local run may name no repository. `project_directory` and `project_tree` are not part of `source`, which an evaluation reads, so they change no evaluation input. `project_tree` is `{"id": <git object id>}` (`ProjectTree`), required: git's id of the names, file modes and contents of every file git tracks under the project directory at the commit, the commit's root tree for `.`. It covers no uncommitted, untracked or ignored file, no file outside the directory, a submodule only by the commit it points at, and no variable, state or tool version. Its `id` uses the same hash as `source.commit.sha`, both 40 characters or both 64: "the project tree's id and the commit's id use the same hash: both are 40 or both 64 characters long". `project_directory` follows the directory rule below: a bad value is refused with "must be '.' or a relative path with no '..', '.', empty part, ':' or leading '/'", or "must name each part plainly: not only dots and spaces, and with no character that looks like a separator or a colon". |
| `change` | object | The change the record is about: the body of its [activity](#change-types-and-activities), named by `change.activity` (see [The `iac_change` body](#the-iac_change-body), [The `image_build` body](#the-image_build-body) and [The `image_deploy` body](#the-image_deploy-body)). |
| `units_file` | object or null | The project's [units file](#units-file) as the writer read it. `null` for a project that declares none. |
| `redaction_policy` | object | The [redaction policy](#redaction-policy) every stage ran, written out so a reader rebuilds it and its digest: `id`, `version`, `additional_paths` and `exempt_paths`. Every stage's redaction report and every redacted evidence file names it by its digest. |
| `stages` | object | One entry per stage that reported, keyed by stage (see below). Every stage is one the record expects. |
| `events` | list | Every [event](#assuranceevent), grouped in stage order. At most 100,000. |
| `coverage` | object | The stages' coverage combined: subjects in scope and evaluated, assertions required and evaluated, the subjects each required assertion was evaluated about (`subjects_per_assertion`), counts per status, the failed checks served exceptions cover in full summed over the stages (`failed_checks_excepted`), each evaluator's own counts per status summed over the stages that name it (`evaluator_status_counts`), the number of `evaluations`, gaps, truncation and sampling, and the inputs replaced with placeholders (`substituted_inputs`), each naming its stage. |
| `verdict` | object | What the stages' required checks came to: `value` (`met`, `not_met`, `undecided` or `incomplete`), `reason` (`not_evaluated` or `evaluator_failed` for an `incomplete` verdict, `every_failure_excepted` for a `not_met` verdict whose every failure a served exception covers, `null` otherwise), `computed_from` (`stage_precedence`) and the deciding `stage`. See [Verdict and evidence status](#verdict-and-evidence-status). |
| `evidence_status` | object | Whether the evidence behind the verdict is whole: `value` (`whole` or `has_gaps`) and `reasons`, every reason it has gaps, each with its `stage` and a `detail`, empty when it is whole. See [Verdict and evidence status](#verdict-and-evidence-status). |
| `all_expected_stages_reported` | boolean | Whether every expected stage has reported: "all_expected_stages_reported is true exactly when every expected stage has reported". |
| `expected_stages` | list | The stages the record expects. |
| `out_of_scope` | list | Each stage of the activity the record does not expect, with a `reason` and `declared_in` (see below). |
| `evidence_refs` | list | The evidence register: every file the record cites (see below). At most 501,024 (`iltero_schemas.models.common.car.MAX_EVIDENCE_REFS`): five files for each event, its input and the four files its assertion was compiled into, and 256 more for each of a record's four stages. |

A record does not vouch for itself. It names no trust level, no issuer, no signature and no retention: a field the
model does not define, such as `trust_level`, is refused ("Extra inputs are not permitted"). How far a reader can
trust a record is for the verifier to decide, and a [verification report](#verificationreport) states it. How long
the run's records are kept is the server's to state, in its run statement's [`predicate.retention`](#fields). A record
says what was checked and how it came out; it never establishes compliance with a framework.

Each `stages` entry says what one stage did:

| Field | Type | Meaning |
| --- | --- | --- |
| `stage` | stage | The stage, the same as the entry's key. |
| `observed_at` | timestamp | When the stage observed the change. |
| `reference_time` | object | The shape and rules of an [AssuranceContext](#assurancecontext)'s `reference_time`. Read from the runner's clock (`source: runner_clock`), its `value` is the same instant as `observed_at`. |
| `execution` | object | What ran the evaluations: the `evaluator` (`engine: opa`, `version`, binary `digest`) and the `bundle` (`kind`, `tarball_digest`, `content_digest` and `key_id`, with the rules of an event's `bundle`, the `capabilities_digest` its programs were built under, and the `trust_data_digest` its signature was checked against, see below), or, when nothing ran, both `null` and a `reason` (identifier) with an optional `detail`. `reason` is `null` when something ran. The bundle is the writer's claim: nothing compares it with a descriptor. A `local_bundle` has no descriptor. The stage's compiled index (`assertions`) and `coverage.assertions_required.required_assertion_digest` describe what it held; both are the writer's claims, and nothing compares them with the tarball. |
| `enforcement_mode` | string | The mode the stage's gate ran in: `enforcing` or `advisory` (see the key rules). |
| `checks_enforced_in_advisory_mode` | list or null | The checks, by assertion id, the Iltero CLI stops on when the stage runs in `advisory` mode: sorted, each once. The writer's claim; a listed check the stage does not evaluate has no effect. `null` at a stage after the deployment (see the key rules). |
| `approvals` | list, marker or null | The approvals the stage's evaluations read, in the shape of the [approval item](#assurancecontext), whatever their source, at most 256, each listed once and of the record's change or run, or the unknown marker `{"__unknown": true, "reason": "not_supplied_by_the_server"}` the input held in their place, or the marker `{"__unknown": true, "reason": "not_read_by_the_stage"}` (`iltero_schemas.models.common.unknown_markers.NotReadByTheStage`) when none of the stage's evaluations read an input that carries them (an event with a `provenance.served_by` and an `input_digest`), so the stage keeps no copy. Present exactly at a stage whose input carries approvals (the `pre_deploy` stage of an `iac_change` or an `image_deploy`), `null` at every other: "the post_deploy stage keeps approvals, or the unknown marker, exactly where its input carries them". A stage keeps the `not_read_by_the_stage` marker exactly then: "the pre_deploy stage keeps the marker that it read no approvals exactly when none of its evaluations read an input that carries them". Otherwise, a stage none of whose events read its reply from Iltero Platform (`provenance.served_by: server`) keeps the unknown marker: "the pre_deploy stage keeps the unknown marker for its approvals when its results read no values from the server". One whose events did keeps the list or the unknown marker its input held. `StageRecord.listed_approvals` gives the list, empty for a marker or `null`. |
| `commit_review` | object, marker or null | The [commit review](#commit-review) the stage's evaluations read, as the input carried it (`iltero_schemas.models.common.commit_review.CommitReview`, one shape per outcome), the unknown marker `{"__unknown": true, "reason": "not_supplied_by_the_server"}` the input held in its place, or the `not_read_by_the_stage` marker (see below). `null` at every other stage. |
| `apply_job_details` | object, marker or null | [The apply job's details](#the-apply-jobs-details) the stage's input carried, or the unknown marker `{"__unknown": true, "reason": "not_supplied_by_the_server"}` it held in their place; never the `not_read_by_the_stage` marker. Present exactly at the `pre_deploy` stage of an `iac_change` record of a run Iltero Platform opened, `null` at every other stage: "the plan stage keeps the apply job's details, or the unknown marker, exactly where its input carries them: at the pre-deploy stage of an infrastructure change in a run the server opened". |
| `compiler` | object | The compiler, in the shape of an event's `compiler`: `version`, `contract_version`, `contract_digest` and `install`. |
| `redaction` | object | The stage's redaction report (see below). |
| `events` | object | The file of the stage's events: its `path`, `digest` and `count`, the number of the stage's events. The file is `{"apiVersion": "iltero.com/v1", "kind": "AssuranceEvents", "events": [...]}` (`iltero_schemas.models.common.event.EVENTS_FILE_KIND`), with the stage's events in the order the record lists them, written as its RFC 8785 canonical JSON (`iltero_schemas.models.common.event.events_file_bytes(events)`); `digest` is the digest of those bytes. Its evidence register entry has that digest, the bytes' `size_bytes` and `canonicalization: RFC8785`. `coverage.evaluations` counts their [combined verdicts](#how-evaluators-combine), one per assertion and subject, so it is at most `count`. |
| `assertions` | object | The index of the assertions the stage compiled: its path (`index`), `digest` and `count`. |
| `scanners` | object or null | The scanner reports the stage was given, and the scanner check mappings it read their results with (see below). `null` for a stage given no scanner report. |
| `served_exceptions` | object or null | The exceptions Iltero Platform served the stage, and the failed results they cover (see [A stage that applies served exceptions](#a-stage-that-applies-served-exceptions)). Set exactly at the stage that applies served exceptions of a run Iltero Platform opened (the `plan` stage of an `iac_change`, the `pre_deploy` stage of an `image_deploy`), even when it served none; `null` at every other stage and in a run the tool opened. |
| `values_known_after_deployment` | string or null | What the plan stage's gate does with a check that read a value the plan knows only after the deployment: `block` on it, or `postpone` it (see [Checks postponed until after the deployment](#checks-postponed-until-after-the-deployment)). Always `block` in a record of a run Iltero Platform opened. `null` at every other stage. |
| `postponed_checks` | list or null | The checks the plan stage postponed: a list exactly when it postpones, `null` otherwise. |
| `resource_redaction` | object or null | A redaction report, of kind `post_apply_resources`, of the values after the apply that the post-verify stage's settling checks read. `null` at every other stage, and at a post-verify stage that settles none. |
| `coverage`, `verdict`, `evidence_status` | object | The stage's own, in the shape of the record's. A stage's verdict has `computed_from: status_counts` and `stage: null`. |

A stage's `execution.bundle.trust_data_digest` (`iltero_schemas.models.common.car.ExecutionBundle`) names the trust
data the stage checked the served bundle's signature, and its scanner check mapping descriptor's, against: the digest
[`trust_data_digest`](#the-trust-data-a-stage-names) gives of the signing keys files the stage read, Iltero's file
alone or with an [operator trust file](#operatorsigningkeys). A stage that loads its project's own assertions checks
no signature, so it names none.

| Rule | Refused with |
| --- | --- |
| A stage that loads the server's bundle (`kind: server`) names a `trust_data_digest`. | "a stage that loads the server's bundle names the trust data it checked it against" (`SERVER_BUNDLE_WITHOUT_TRUST_DATA`) |
| A stage that loads its project's own assertions (`kind: local_bundle`) names `null`. | "a stage that loads its project's own assertions checks no signature, so it names no trust data" (`LOCAL_BUNDLE_WITH_TRUST_DATA`) |

The digest is the stage's claim. A [verification report](#verificationreport) compares it with the trust data its
reader holds, and lists every stage's in `stage_trust_data_digests`.

A stage keeps a commit review, or a marker, exactly where its input carries one, the `pre_deploy` stage of an
`iac_change` or an `image_deploy`. It keeps the `not_read_by_the_stage` marker exactly when none of its evaluations read
an input that carries a commit review. Otherwise it keeps the unknown marker when none of its events read values from
Iltero Platform, and when its `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` check could not read a commit review. It keeps
the review when that check passed or failed. Whether a stage whose events read values from Iltero Platform kept the
review or the marker its input held is decided by replaying that input. The rules are in `iltero_schemas.models.common.stages`:

| Rule | Refused with |
| --- | --- |
| The stage keeps a commit review or the marker exactly where its input carries one. | "the post_deploy stage keeps a commit review, or the unknown marker, exactly where its input carries one" (with the stage) |
| The stage evaluates `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` at most once. | "the pre_deploy stage evaluates ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED at most once, so it keeps one reading" |
| A stage keeps the `not_read_by_the_stage` marker exactly when none of its evaluations read an input that carries a commit review. | "the pre_deploy stage keeps the marker that it read no commit review exactly when none of its evaluations read an input that carries it" |
| Otherwise, a stage whose events read no values from Iltero Platform keeps the unknown marker. | "the pre_deploy stage keeps the unknown marker for its commit review when its results read no values from the server" |
| When an `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` event of the stage is `pass` or `fail`, the stage keeps the commit review it was decided from, not the marker. | "the pre_deploy stage keeps the commit review its ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED check decided from" |
| When that event is `unknown` with `not_supplied_by_the_server`, as for an image deploy with no accepted build, the stage keeps the marker. | "the pre_deploy stage keeps the unknown marker when its ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED check could not read a commit review" |
| The kept outcome is `reviewed` exactly when that event is `pass`. | "the pre_deploy stage's commit review is reviewed exactly when its ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED check passed" |
| A record of an `iac_change` keeps no `build_commit_not_verified_commit`, and one of an `image_deploy` no `source_commit_not_verified_commit`. | "a record of image_deploy keeps no commit review that is source_commit_not_verified_commit" (with the activity and outcome) |
| The review was decided no later than the stage's `reference_time`. | "the pre_deploy stage's commit review was decided no later than the stage's reference time" |
| `iac_change`: `head_commit` is the record's `subject.source.commit.sha`, except for `source_commit_not_verified_commit`, where it is not. | "the pre_deploy stage's commit review is of the record's source commit, unless it is source_commit_not_verified_commit, which names the verified commit" |
| `image_deploy`: the record has an accepted build, and the review's `head_commit` and `repository` are its `verified_commit` and `repository`. | "the pre_deploy stage's commit review is of the accepted build's verified commit and repository" |
| `image_deploy`: the outcome is `build_commit_not_verified_commit` exactly when `change.build.build_commit` is not `change.build.verified_commit`, `null` included. | "the pre_deploy stage's commit review is build_commit_not_verified_commit exactly when the accepted build's build_commit is not its verified_commit" |

A kept review is a `CommitReview`, so the [commit review](#commit-review)'s rules on its own fields hold for it too,
such as where it counts since and how many it counts.

A stage's `scanners` names the scanner reports it was given and the scanner check mappings it read their results
with. Each verdict a scanner's results gave is an event of the stage (see [Evaluations from a scanner's
results](#evaluations-from-a-scanners-results)):

| Field | Type | Meaning |
| --- | --- | --- |
| `scanner_check_mappings` | list | The [scanner check mappings](#scannercheckmapping) the stage applied: one or two (see below). |
| `scanner_requirements` | list | The groups of scanners the run requires, one scanner of each, as the record states them (a reader does not check them against any configuration), at most one group per scanner (see [How evaluators combine](#how-evaluators-combine)). Each group is a `ScannerRequirement` (`iltero_schemas.models.common.scanners`). |
| `reports` | list | Each scanner report the stage was given, 0 to 16, one per scanner: "one report per tool per stage" (see below). |
| `redacted_plan` | string | Where the stage kept the redacted plan its reports were read against, in the record's directory: the `path` of an entry of the evidence register that the plan's collector wrote (see [The files a stage sends with its record](#the-files-a-stage-sends-with-its-record)). A later stage may keep another plan beside it, such as the one it applied. |
| `local_exceptions` | object or null | The project's own exceptions file the stage applied to the results the scanned source suppressed: its `file_path`, `digest` and `copy_path` (see [A stage that applies the file](#a-stage-that-applies-the-file)). `null` when the project gave none. |

A `ScannerRequirement` has one field:

| Field | Type | Meaning |
| --- | --- | --- |
| `any_of` | list | The group's members: one or two of `checkov` and `trivy`, sorted, each once ("a scanner requirement names its scanners sorted, each once"). The group is met for a check when one of them whose checks are mapped to the assertion read the input. |

For example, `"scanner_requirements": [{"any_of": ["checkov", "trivy"]}]` requires Checkov or Trivy, and
`[{"any_of": ["checkov"]}, {"any_of": ["trivy"]}]` requires both.

| Rule | Refused with |
| --- | --- |
| The groups are sorted by their members. | "the scanner requirements are sorted by their members" |
| A scanner is a member of one group at most. | "a scanner is a member of one scanner requirement at most" |
| `scanners` keeps a report or names a group. | "a stage's scanners keep a report or name a scanner requirement" |
| Every group names only scanners of the record's activity (`scanner_tools` of its [activity](#change-types-and-activities)). | "the scanner requirements of the plan stage of an iac_change record may name only scanners of its activity: checkov, trivy" |

`Scanners.required_members` is every scanner a group names. Each one the stage was given no report of gives a
`scanner_not_run` evaluation. `scanner_requirements` is the writer's claim: a record that leaves a group out, together
with its evaluations and gaps, still holds together. A reader compares the groups with the ones its own policy
requires. `scanners` is `null` for a stage given no report and requiring none. Only a stage whose checks scanner
results decide keeps `scanners`: the `plan` stage of an `iac_change` record
(`stages_whose_checks_scanner_results_decide` of the record's [activity](#change-types-and-activities)). Every
other stage keeps `null`: "the post_deploy stage of an iac_change record keeps no scanner report".

Whether each group can ever be met is a check of a policy, not of a record:
`iltero_schemas.models.iac.scanner_requirements.scanner_requirement_problems(requirements, assertions, mappings)` lists
every group that can never be met, given the run's assertions and the scanner check mappings it applies (only the
mapping entries of the run's assertions count), as
`(where, what)` pairs at `scanner_requirements.<index>`. It is written for a server to apply when it saves an
environment's policy and when it opens a run, and for a tool to apply when it reads a project's settings. A record is
not refused for a group it lists, such as a group of Trivy alone.

The two problems weigh differently. A group mapped to nothing (`MAPS_NOTHING`) is a reason to refuse the policy or the
settings. A group that can never be met for an assertion is a warning for whoever sets the policy to confirm: the run
still goes ahead, and the record shows that check as not evaluated unless another scanner decides it.

| What | When |
| --- | --- |
| "names no scanner whose checks are mapped to any assertion of the run, so it requires nothing" (`MAPS_NOTHING`) | No member's checks are mapped to any assertion of the run. |
| "can never be met for `<assertion>` at the `<stage>` stage: every member mapped to it names resources only when they fail" | The assertion only scanners decide (`assert: null`), and every member mapped to it at that stage names resources only when they fail (`trivy`, `REPORTS_ONLY_FAILURES`), so it never gives a pass. One pair for each such assertion and stage. |

A scanner check mapping says which scanner checks decide which assertion. A stage that reads scanner reports applies
one of three lists:

| `origin` of each entry, in order | When |
| --- | --- |
| `[shipped]` | The mapping Iltero ships alone. |
| `[file, shipped]` | One mapping read from the project's own file, then the mapping Iltero ships. |
| `[served]` | The mapping Iltero Platform served the run alone. |

Any other list is refused: "a stage applies the scanner check mapping Iltero ships, with at most one of the project's
own listed first, or only the one the server served".

The project's mapping can decide only the project's own assertions, and the shipped mapping can decide only Iltero's
starter assertions, so no assertion is decided by both. A served mapping is applied alone. As a result, the
`provenance.scanner_checks.digest` of each scanner verdict matches exactly one scanner checks entry across the stage's
mappings. That is how a reader finds the entry, and the mapping, that decided a verdict.

Each entry of `scanner_check_mappings` (`ScannerCheckMappingUsed`) names one scanner check mapping by:

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | The scanner check mapping's `metadata.id`: upper-case segments joined by dots, at least two, at most 72 characters. A mapping read from a file (`origin: file`) has an id of its own namespace, not `ILT` or one starting `ILT` (`check_project_id`): "a project's own id has a namespace of its own, not ILT or one starting so". |
| `version` | string | The scanner check mapping's `metadata.version`: a semantic version `X.Y.Z`, at most 18 characters. |
| `origin` | string | `shipped` for the mapping this package ships, `file` for one read from a file, `served` for the mapping Iltero Platform served the run it opened. The writer sets it, not the scanner check mapping: it is the writer's claim. No mapping but the shipped one has the id `ILT.SCANNER_CHECKS.STARTER`: "only the shipped scanner check mapping is ILT.SCANNER_CHECKS.STARTER". |
| `file_path` | string or null | The path, in the project, of the file the mapping was read from, relative to the record's `subject.project_directory`, such as `payments.json` or `config/scanner-check-mapping.yaml`. It follows the project path rule, so a path outside the project, such as `../config/scanner-check-mapping.yaml`, is refused. Present exactly when `origin` is `file`: "a scanner check mapping read from a file names it, and no other mapping names one". |
| `digest` | digest | The digest of the scanner check mapping's canonical JSON as parsed, not of the file's bytes. A reader recomputes it from the copy at `copy_path`. |
| `copy_path` | string | Where the stage kept its copy of the scanner check mapping's canonical JSON, in the record's directory. The copy is an entry of the evidence register by this path and `digest`. |
| `assertions_mapped` | integer | How many assertions the mapping maps, the length of its `spec.assertion_mappings`, for every scanner and stage, from 0. |
| `descriptor_digest` | digest or null | The digest of the [signed descriptor](#scannercheckmappingdescriptor) Iltero Platform served the mapping in. |
| `key_id` | identifier or null | The key that signed that descriptor: its [`key_id`](#scannercheckmappingdescriptor). |
| `signature` | string or null | The descriptor's [`signature`](#scannercheckmappingdescriptor), the same value: the ES256 signature in base64url with no padding, 86 characters. |

`descriptor_digest`, `key_id` and `signature` are present exactly when `origin` is `served`: "a scanner check mapping
names its descriptor, signing key and signature exactly when it was served". A run applies only the scanner check
mapping fixed when Iltero Platform opened the run. A served mapping's `key_id` is the `key_id` of its stage's
`execution.bundle`: "a served scanner check mapping is signed by the key that signed its stage's bundle".

The key signs only the mapping's digest, the key id and the signing scope, so the kept copy of a served mapping, its
`key_id` and its `signature` rebuild the descriptor byte for byte. A reader with the kept files rebuilds it and checks
that its digest is `descriptor_digest`: "does not name the digest of the descriptor its copy, key id and signature
rebuild". A reader can then verify the signature offline, without asking Iltero Platform:

1. `iltero_schemas.scanner_check_mappings.iac.descriptor.kept_descriptor(copy, key_id=..., signature=...)` rebuilds
   the descriptor. `descriptor_digest(descriptor)`, in the same module, gives its digest.
2. [`read_scanner_check_mapping_descriptor(descriptor, key_id=..., keys=...)`](#reading-a-pinned-mapping-back), with
   the trust set as `keys`, gives the signed bytes (`signed`), the raw signature (`signature`) and the key (`key`).
3. The reader verifies the ES256 signature over `signed` with `key.public_key_der`. The package does not do the
   signature's mathematics.

A reader also checks that each scanner verdict's entry is in the stage's copy of the served mapping. The contract does
not compare the mapping's `key_id` with the stage bundle's, or check that its id is in Iltero's namespace: a run
applies only the mapping fixed when Iltero Platform opened it.

Each `reports` entry (`ScannerReport`):

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | `checkov` or `trivy`. |
| `tool_version` | identifier | The version the scanner wrote into its report. |
| `ran_by` | string | Who ran the scanner: `pipeline`, which gave the stage the report, or `iltero_cli`, the Iltero CLI, which ran the scanner itself on the runner (`iltero_schemas.models.common.scanners.PIPELINE` and `ILTERO_CLI`). It is the record's own claim: nothing in the record shows which program ran. A record of a run Iltero Platform opened keeps only reports the Iltero CLI ran: "a record of a run the server opened keeps only scanner reports the Iltero CLI ran". |
| `scanner_digest` | digest or null | The digest of the scanner the Iltero CLI ran: the scanner's program for Trivy, or the hash lock of its Python packages for Checkov. |
| `scanner_platform` | identifier or null | The platform of the runner the Iltero CLI ran the scanner on, in the words of the OPA evaluator's `limits.platform`, such as `linux-x86_64` or `linux-aarch64`; never the platform of an image the scanner scanned. |
| `python_version` | string or null | For a scanner installed as Python packages (`iltero_schemas.models.common.scanners.INSTALLED_AS_PYTHON_PACKAGES`: Checkov), the interpreter tag its packages were locked for: `cp`, the major and minor version, and `t` for a free-threaded build, such as `cp312` or `cp313t`. |
| `outbound_network` | string or null | Whether the scanner process could reach the network (`OutboundNetwork`). `blocked`: the operating system or a sandbox stopped every outbound connection of the scanner process and of every process it starts, name lookups and connections to the machine itself included. `not_blocked`: otherwise, even when the scanner's own options told it not to connect. The record's own claim; no rule refuses `not_blocked`. |
| `configuration_digest` | digest or null | The configuration digest of the [pinned run](02-conformance-vectors.md#the-pinned-scanner-runs) the Iltero CLI ran the scanner with: its arguments, its whole environment and the files it wrote, every path left as a placeholder. Its kept observations name the same. |
| `input_kinds` | list | What the scanner read, in the contract's words (`plan`, `deployed_resources`): sorted, each once ("input_kinds is sorted, each kind once"), at most 16 (`iltero_schemas.models.iac.stage_scanners.MAX_INPUT_KINDS`). When the Iltero CLI ran the scanner, the one input it gave the scanner, even when the scanner found nothing: "a report of a scanner the Iltero CLI ran names the one input it gave the scanner". When the pipeline ran it, the inputs its results cover. |
| `report_digest` | digest | The digest of the report as the stage kept it, redacted and canonical, the digest of an entry of the evidence register. That entry's `source` is the report as the pipeline gave it. Every evaluation from the report names it as its `input_digest`. |
| `observations` | string | Where the stage kept the [ScannerObservations](#scannerobservations) it read from the report, in the record's directory, the path of an entry of the evidence register. |
| `results_read` | integer | The results the observations hold, from 0. |
| `malformed_results` | integer | Results of the report the stage could not read because a value is not what the scanner writes there, from 0, as the observations' `malformed_results` counts them. Each decides nothing. |
| `redacted_results` | integer | Results of the report the stage could not read only because a value is hidden text, a redaction marker of type `string` whose `present` is `true`, from 0, as the observations' `redacted_results` counts them. Each decides nothing. |
| `results_about_other_inputs` | integer | Results about an input no scanner checks entry reads, such as a Checkov secrets scan, from 0, as the observations' `results_about_other_inputs` counts them. The scanner wrote them as it should; the stage does not read them, so each decides nothing. |
| `written_configuration_results` | integer | Results about the configuration as written, which no stage reads, from 0. They are left out of the observations' `results`. |
| `tool_parsing_errors` | integer or null | Files the scanner itself says it could not parse, from 0, or `null` when the scanner does not say (Trivy). A value above 0 means the scanner did not cover everything it was given; 0 does not show that everything was parsed. |
| `results_not_listed` | integer or null | Results the scanner's own summary counts that its report does not list, from 0, such as the passes Checkov leaves out when run with `--quiet`; `null` when the scanner writes no counts (Trivy). A value above 0 means the report is not read in full; 0 does not show that every check ran, only that every result the scanner counts is listed. |
| `redacted_values` | object | For each reason, how many redaction markers that stand for a value (`present: true`) the report holds as the stage kept it; `{}` when it holds none. Each key is a [redaction reason](#redaction-reasons) (`iltero_schemas.models.common.redaction.RedactionReason`), each count is at least 1, and at most 64 reasons are listed (`MAX_REDACTION_REASONS`). |

The fields from `tool` to `configuration_digest` are the report's run details
(`iltero_schemas.models.common.scanner_run_details.ScannerRunDetails`), the fields every record of a scanner run names.
`scanner_digest`, `scanner_platform`, `outbound_network` and `configuration_digest` are present exactly when `ran_by` is
`iltero_cli`, and `python_version` exactly when the Iltero CLI ran a scanner installed as Python packages; each is
`null` otherwise: "a scanner report names the digest, platform and configuration of what ran and whether it could reach
the network exactly when the Iltero CLI ran the scanner, and the Python version as well only for a scanner installed as
Python packages". Like `ran_by`, they are the record's own claim.

A verifier compares each report the Iltero CLI ran with the [pinned scanner
releases](02-conformance-vectors.md#the-pinned-scanner-releases) and the
[runs](02-conformance-vectors.md#the-pinned-scanner-runs) of the record's activity, using
`iltero_schemas.models.common.pinned_scanner.pinned_scanner_problems(car)`. It returns `(where, what)` pairs and refuses
nothing. `recorded_scanner_run_problems(car, activity, pin)`, in the same module, makes the same comparison against a
given scanner pin, and `scanner_run_problems(recorded, runs, pin)` compares one recorded run. Only a report that names a
`scanner_digest` and a `scanner_platform` is compared, whether or not an evaluation reads it; a report the pipeline ran
names neither. The same comparison applies to the run details of each [vulnerability scan](#vulnerability-scans) of an
image build, at `change.vulnerability_scans.scans.<index>.run_details`, and of each scan an image deploy's accepted
build [cites](#cited-vulnerability-scans), at `change.build.vulnerability_scans.<index>.scans.<index>.run_details`, when
the build ran them under the pin this package ships. The check compares what the record states with
the pin; it cannot show which program ran or how, neither digest covers the Python interpreter, the operating system
nor the Iltero CLI, and in a run the tool opened a report the Iltero CLI ran claims no more than one the pipeline ran.

| `where` | `what` |
| --- | --- |
| `stages.<stage>.scanners.reports.<index>.tool` | "names `<tool>`, which the scanner pin holds no release of"; nothing else of the report is compared |
| `stages.<stage>.scanners.reports.<index>.tool_version` | "is not the pinned `<tool>` release `<version>`" |
| `stages.<stage>.scanners.reports.<index>.scanner_platform` | "is not a platform the pinned `<tool>` release covers", or for Checkov "is not a platform and Python version the pinned checkov release covers" |
| `stages.<stage>.scanners.reports.<index>.scanner_digest` | "is not a digest the pinned `<tool>` release gives for its platform", or for Checkov "is not a digest the pinned checkov release gives for its platform and Python version" |
| `stages.<stage>.scanners.reports.<index>.input_kinds` | "is not one input kind a pinned `<tool>` run reads: ['plan']" |
| `stages.<stage>.scanners.reports.<index>.configuration_digest` | "is not the digest of the pinned `<tool>` run over what it read" |
| `stages.<stage>.scanners.reports.<index>.outbound_network` | "is not `<network>`, as the pinned `<tool>` run requires", for a run whose reviewed run names a network |

`redacted_values` says what the kept report file holds, not what the redaction policy did. A marker in a field the
[kept form](#the-report-a-stage-keeps) drops is not in the file, so it is not counted. A reader counts with
`iltero_schemas.models.common.redaction.redacted_value_counts`, which walks the object values and list items of the kept
report, never its keys and never the inside of a marker. A marker at a field the reader reads, such as a rule id or an
address, makes that result unreadable. A marker of hidden text counts it in `redacted_results`; any other marker, or
another value that is malformed, counts it in `malformed_results`.

A stage's redaction report (`redaction`, `iltero_schemas.models.common.redaction.RedactionReport`) says what the
stage's redaction hid, left unknown or exempted, by path. It holds no value.

| Field | Type | Meaning |
| --- | --- | --- |
| `policy` | object | The redaction policy that ran: `id`, `version` (identifiers) and `digest`. It is the record's `redaction_policy`, named by its digest (see [Redaction policy](#redaction-policy)). |
| `input` | object | What was redacted: `kind` and the `digest` of the redacted tree. At `pre_deploy` the tree is the parts the stage's evaluation inputs hold (see below). The `kind` is what the stage reads: `observation` at `plan`, `given_parts` at `pre_deploy`, `deployment` at `post_deploy`, `drift_check` at `post_verify` (`iltero_schemas.models.common.stages.REDACTED_INPUT_KIND`): "the pre_deploy stage's redaction report is of the parts it read". A post-verify stage's `resource_redaction` is of kind `post_apply_resources`: "the post-verify stage's resource redaction is of the values after the apply". |
| `redacted` | list | Each path the policy hid (`RedactedPath`): `path`; `reason`, one of the [redaction reasons](#redaction-reasons); and `value_change` (see Value changes below): `changed`, `unchanged` or `unknown` on a path under a resource change's `after` in the plan stage's report, and `null` on every other entry. |
| `unknown` | list | The paths of the values the tool knows only after the deployment, each written as the `known_after_deploy` marker. |
| `exempted` | list | Each path the project exempted from the policy (`ExemptedPath`): `path`, and `reason`, the project configuration's own words: one line of plain text, at most 1024 characters. |

At `post_deploy` and `post_verify` the record keeps the part the stage counts as it is, so the redaction report is of
that part and redacts nothing (`iltero_schemas.models.common.stages.STAGES_THAT_REDACT_NOTHING`). Its `input.digest` is
the stage's `coverage.subjects_in_scope.source_digest`, the digest of the record's `change.deployment` at `post_deploy`
and of its `change.drift_check` at `post_verify`: "the post_deploy stage's redaction report is of the part it counts".
Its `redacted`, `unknown` and `exempted` lists are empty: "the post_verify stage redacts nothing: the part it counts is
kept as it is".

At `pre_deploy` the report hides nothing: its `redacted`, `unknown` and `exempted` lists are empty ("the pre-deploy
stage's redaction report hides no value in the given parts its inputs hold"). Its `input.digest` is the digest of the
given parts the stage's evaluation inputs hold, as one JSON object keyed by part name
(`iltero_schemas.change_types.common.pre_deploy_given_parts.pre_deploy_given_parts_digest`). The parts are the server's
answers, or the unknown marker where the stage has none, and for an infrastructure change the apply job timing worked
out from them. Each value is the part as it stands in the input's canonical JSON, never left out and never
`null`. The parts are
those of the stage's input profile that are parts only Iltero Platform holds or the apply job timing
(`iltero_schemas.profiles.stage.pre_deploy_given_parts`): `evaluations`, `approvals`, `commit_review` and
`verified_source` for an image deployment, and those four with `apply_job_details` and `apply_job_timing` for an
infrastructure change. `apply_job_timing` is never the whole-part marker: it is an object whose values are markers where
the apply job's details or the approvals are.

A reader checks the digest when the stage kept a readable input (see
[Checking the kept evaluation inputs](#checking-the-kept-evaluation-inputs)). The check proves that the inputs agree
with each other and with the record's digest, and that the parts bound to the stage's kept copies (apply job details,
approvals, commit review) match them. It does not prove what the server served for `evaluations` or `verified_source`.

**Value changes.** In the plan stage's report, of what the plan stage observed, each `redacted` entry whose path lies
under a resource change's `after` names whether the value there changed (`value_change`,
`iltero_schemas.redaction.common.value_change`). A resource change is each item of `resources` and each related
resource's copy at `resources[i].related[k].resource`. The path is paired with the same relative path under that
change's `before` (`paired_before`): a list item is paired with the item at the same position under `before`, so an item
that moved reads as changed. Redaction (`iltero_schemas.redaction.common.apply.redact` with subject
`observation`) writes:

| `value_change` | When |
| --- | --- |
| `changed` | The paired path is hidden too, both values are present, and they differ. |
| `unchanged` | The paired path is hidden too, both values are present, and they are equal (RFC 8785 bytes). |
| `unknown` | The paired path is not hidden, either side is absent (a create, a delete, a list whose shape changed), the value is known only after the deployment, or the values have no canonical form. |

Every entry of one path names the same value change, and every other entry names `null`. The value change is the
statement of the program that redacted the plan stage's input: the record keeps neither value, so no reader can check
it later. Pairing is by path. `check_value_changes(report)` (`iltero_schemas.models.common.redaction`), which
the record's model calls for each stage's report and the post-verify stage's resource redaction, refuses any other use:

| Refused | Message |
| --- | --- |
| A value change in a report of anything but what the plan stage observed. | "only the redaction report of what the plan stage observed names a value change" |
| A value change off a path under a resource change's `after`, or none on such a path, in the plan stage's report. | "the redaction report of what the plan stage observed names a value change exactly on the paths under a resource change's after" |
| Two entries of one path naming different value changes. | "every entry of one path of a redaction report names the same value change" |
| `changed` or `unchanged` where the report does not list the paired path under `before`, or a path above it, as hidden. | "a redaction report says whether a value changed only where the paired value under before is hidden too" |
| `changed` or `unchanged` on a path the report's `unknown` list holds. | "a redaction report says whether a value changed only for a value known before the deployment" |

A path is a list of the object keys and list indexes from the redacted tree's root to one value, as the tree writes
them: `["resource_changes", 0, "change", "after", "password"]`. A key is text, kept as written: any characters, even
none, at most 64 KiB of UTF-8 (`iltero_schemas.models.common.fields.RawKey`). A reader escapes it to show it, control,
bidirectional and invisible characters included. An index is an integer from 0. A path is at most 64 steps long
(`MAX_REPORTED_PATH_DEPTH`), and each list holds at most 1,000,000 entries (`MAX_REPORTED_PATHS`).

| Rule | Refused with |
| --- | --- |
| Each list is in path order, then by reason, with no entry twice. Path order compares two paths step by step: at the first step where they differ, a list index comes before an object key, indexes compare as numbers and keys by Unicode code point; a path comes before the longer paths it starts (`iltero_schemas.models.common.redaction.path_order`). | "a redaction report lists each path in path order, then by reason, once" |
| No key on a listed path is [shaped like a credential](#keys-shaped-like-a-credential). | "a redaction report lists no path through a key shaped like a credential" |
| Each `reason` of `redacted` is a redaction reason. | Pydantic's message for a value outside the set, such as "Input should be 'declared_sensitive', ..." |

Each `evidence_refs` entry names one file in the record's directory:

| Field | Type | Meaning |
| --- | --- | --- |
| `ref_id` | identifier | The entry's id. |
| `media_type` | identifier | The file's media type, such as `application/json`. |
| `digest` | digest | The SHA-256 of the file's bytes. |
| `size_bytes` | integer | The file's size, from 0. |
| `path` | string | Where the file sits in the record's directory. |
| `collected_at` | timestamp | When the file was collected. |
| `collector` | object | The `tool` that produced the file and its `version` (identifiers). |
| `source` | object or null | The file as the pipeline gave it, before the record kept it (`EvidenceSource`): its `name`, a file name without directories, and its `digest`, a given file digest (see [Given file digests](#given-file-digests)). For a file kept as the pipeline gave it, `digest` is the entry's own `digest`. For a file kept redacted, it is keyed in a record of a run the server opened and `null` in a record of a run the tool opened. `source` is `null` for a file the tool wrote itself. |
| `canonicalization` | identifier or null | The canonical form the file's bytes are in, such as `RFC8785`, or `null`. |
| `redaction_policy` | object or null | The redaction policy that redacted the file's content, in the shape of a redaction report's `policy`: `id`, `version` and `digest`, those of the record's `redaction_policy`. `null` when no redaction policy ran over the file. A tool names the policy for every file it ran over, even when the policy hid nothing. For a file kept from the pipeline in an `image_build` or `image_deploy` record, `null` means the stored copy is the file as given: its `digest` equals `source.digest`. |

A redacted file can be a tool's output, such as the plan kept after redaction, or a file the record wrote, such as an
evaluation context. An entry's `digest` is of the file's bytes; a stage's `redaction.input.digest` is of the redacted
tree the report describes. The two are equal when the file holds that tree's canonical JSON, as the plan stage's
redacted plan does, which the evidence register finds by that digest.

A stage's `coverage.subjects_in_scope.excluded` lists the plan resources left out of the subjects in scope, at most
100,000:

| Field | Type | Meaning |
| --- | --- | --- |
| `plan_index` | integer | The resource's index in the plan's resource list, from 0. |
| `id` | string or null | The resource's address as the plan wrote it, kept as written whatever its characters, at most 64 KiB of UTF-8. `null` when it was redacted. |
| `reason` | string | `not_managed` (not managed by the configuration), `deposed` (an old copy a replacement set aside), `makes_no_outside_object` (creates nothing outside the IaC tool, such as a random value), `identity_redacted` or `identity_unnameable` (an identity redacted, or one that cannot be named). |

The contract decides each reason from the resource's own entry in the plan the stage kept, from the resources the
plan's configuration gives a provisioner, a command the IaC tool runs when it creates the resource, and from the
resource types the stage's assertions name (see below)
(`iltero_schemas.models.iac.plan_exclusions.exclusion_reason(tool, change, provisioners, named_types)`).
`iltero_schemas.models.iac.plan_coverage.plan_exclusions(tool, plan, named_types)` gives every exclusion of a plan, in
the plan's order. The reason is the first of these that holds:

| Order | `reason` | When |
| --- | --- | --- |
| 1 | `identity_redacted` | Any naming field holds a whole redaction marker (`__redacted: true`, `reason`, `present`, `type`; `iltero_schemas.models.common.redaction.RedactedMarker`), whatever the other naming fields hold. |
| 2 | `identity_unnameable` | A naming field is empty text, is longer than its limit, or holds a control character. |
| 3 | `not_managed` | The resource's `mode` is not `managed`. |
| 4 | `deposed` | The resource's `deposed` holds a value. |
| 5 | `identity_unnameable` | The resource's provider has no short name an assertion can target. |
| 6 | `makes_no_outside_object` | The resource's type creates no object outside the IaC tool, and no assertion of the stage names that type (see below). |

When none holds, the plan gives no reason to leave the resource out. A naming field that is absent or `null` is not
checked. A naming field that holds any other value that is not text, such as a number, a list, an object or part of a
marker, means the plan is not one a stage keeps: `exclusion_reason` raises `ValueError`, and a reader reports the
stage as one that "names a plan its reader cannot read".

Each IaC tool names its own naming fields (`iltero_schemas.models.iac.tools.variants.PLAN_NAMING`). For
`terraform`, the naming fields are `address` and `module_address`, at most 2,048 characters each, and `type` and
`provider_name`, at most 256 characters each. `provider_name` is the provider's source address: a host, a namespace
and a type, such as `registry.terraform.io/hashicorp/aws`. The provider's short name is the type, the last of the three
parts, such as `aws`; it must match `^[a-z][a-z0-9_-]*$` and be at most 32 characters. A source address that is not
three non-empty parts gives no short name, so the resource is `identity_unnameable`: the bare `aws` that Terraform 0.12
wrote, or `hashicorp/aws`, does not say whose provider it is.

A Terraform resource creates no object outside the tool when its provider's source address and its type are one of
these, and the configuration declares it with no provisioner
(`iltero_schemas.models.iac.tools.terraform.makes_no_outside_object`):

| Provider source address | Types |
| --- | --- |
| `registry.terraform.io/hashicorp/random`, `registry.opentofu.org/hashicorp/random` | Every type that starts with `random_`, such as `random_id` and `random_password` |
| `registry.terraform.io/hashicorp/time`, `registry.opentofu.org/hashicorp/time` | Every type that starts with `time_`, such as `time_rotating` |
| `registry.terraform.io/hashicorp/null`, `registry.opentofu.org/hashicorp/null` | `null_resource` |
| `terraform.io/builtin/terraform` | `terraform_data` |

The source address must match exactly: a `random_id` from `example.com/acme/random` stays in scope. Any resource can
carry a provisioner, and a provisioner can run any command, so a resource of these types is left out only when the
plan's `configuration` declares it with no provisioner: one with a provisioner, one in a module the configuration
leaves out, or one whose provisioner list is of another shape stays in scope. The contract reads the root module and
every module it calls, by the address the configuration writes, without instance keys (`configured_provisioners(plan)`).
A provisioner of a `removed` block is not read.

Such a resource stays in scope when one of the stage's assertions names its type: the type appears, with the
resource's provider short name, in the `resource_types` of a `{tool, provider, resource_types}` selector of the
assertion's target (see [TechnicalAssertion](#technicalassertion)). The assertions are every one the stage evaluates,
whatever result it reached, built-ins, rules written by hand in Rego and assertions an exception covers included. A
rule written by hand (`assertion_source: custom_rego`) names the target its [policy source](#policysource) entry
declares. `iltero_schemas.models.iac.plan_exclusions.named_resource_types_of_targets(tool, targets)` gives these
`named_types` from the targets, as (provider short name, type) pairs such as `("random", "random_password")`. An
assertion about `random_password` evaluates each such resource instead of finding no subject.

A resource left out as `makes_no_outside_object` is not checked. A `random_password`'s length or a `time_rotating`'s
schedule can still matter to the resources that use it; only an assertion that names its type reads it.

A resource excluded for its identity is also a gap whose `kind` is the exclusion's `reason` and whose `plan_index` is
the resource's, listed once, and every identity gap names such a resource: "the identity gaps name, once each, the
resources the scope excludes for their identity, by the same reason". A plan resource is excluded at most once: "a
plan resource is excluded once, for one reason".

A stage's `coverage.gaps` lists what is missing from what the stage evaluated. Each gap has one of six shapes,
chosen by its `kind`:

| `kind` | Other field | Meaning |
| --- | --- | --- |
| `plan_incomplete`, `plan_not_applyable` | `value`: `false` or the `not_reported_by_tool` marker | A plan flag that is not `true`. The kind names the flag (`plan_incomplete` for `complete`, `plan_not_applyable` for `applyable`) and `value` carries what the plan said: `false` means the plan said so, the marker means it did not say. |
| `identity_redacted`, `identity_unnameable` | `plan_index`: integer from 0 | A plan resource whose identity was redacted or cannot be named, by its index in the plan's resource list. |
| `deferred_changes`, `related_copies_omitted`, `unresolved_references`, `checked_after_deployment`, or a `not_evaluated` or `error` [status reason](#assuranceevent) | `count`: integer from 1 | How many of one thing are missing: what the plan left out, checks the plan stage [postponed until after the deployment](#checks-postponed-until-after-the-deployment), or combined verdicts the reason left without a decision (see below). |
| `state_not_read` | none | The state after the apply was not read, so no outcome of the apply was held to it (`StateNotReadGap`; see [When the state after the apply was not read](#apply-with-the-state-not-read)). |
| `evaluator_did_not_decide` | `engine`, `reason`, `count`: integer from 1 | How many of the stage's evaluations by one evaluator (`engine`, as its events name it) could not decide an assertion about a subject, where the subject's combined verdict does not count them, and why (`reason`, a `not_evaluated` or `error` [status reason](#assuranceevent)) (`EvaluatorDidNotDecideGap`; see below). |
| `provider_has_no_resource_kinds`, `provider_source_not_reviewed` | `provider_source`: identifier; `count`: integer from 1 | How many of the plan's resources in scope come from one provider source address, as the plan wrote it, that no check reaches as reviewed (`ProviderSourceGap`; see below). A resource the plan deletes or forgets is not counted, nor, in a `provider_has_no_resource_kinds` gap, one whose type an assertion of the stage names. |

A gap in a stage's own `coverage` names no `stage`: the field is left out or `null`. The record's combined `coverage`
names the stage each gap came from.

A stage lists, for each `not_evaluated` or `error` reason (`iltero_schemas.models.common.coverage.NO_DECISION_REASON_GAP_KINDS`),
one count gap whose `count` is the number of its [combined verdicts](#how-evaluators-combine) that are
`not_evaluated` or `error` and that the reason gave: the reasons of the evaluations that reached the verdict (an
engine in `decided_by`, with the verdict's status), each counted once per verdict
(`iltero_schemas.models.common.verdicts.no_decision_reason_counts`). A reason behind no such verdict is not listed.
The integrity checks recompute the counts from the events: "does not count, for each reason, the verdicts of the stage
that the reason left without a decision", at `stages.<stage>.coverage`.

A combined verdict can rest on an evaluation that could not decide and that the verdict does not count: OPA could not
run the assertion's rule while Checkov decided it, Trivy names no resource for a passing check, or a scanner did not
evaluate a check while OPA ended in error. The verdict stands, and the stage lists, for each evaluator and reason, one
`evaluator_did_not_decide` gap. Its `count` is the number of the stage's evaluations by that evaluator that are
`not_evaluated` or `error` with that reason, less those the subject's combined verdict counts: a verdict of the same
status, reached by that evaluator (its engine in `decided_by`). An evaluation beside a decided verdict, beside a
verdict without a decision that another evaluator reached, or beside one with another status is counted in the gap
(`iltero_schemas.models.common.verdicts.evaluator_did_not_decide_counts`; a writer builds the gaps, sorted by evaluator
and reason, with `evaluator_did_not_decide_gaps`). An evaluator and reason behind no such evaluation are not listed.

| Rule | Refused with |
| --- | --- |
| A stage lists each evaluator and reason once. | "a stage lists each evaluator and reason that did not decide once" |
| `reason` is a `not_evaluated` or `error` status reason (`NO_DECISION_REASON_GAP_KINDS`). | "reason is a reason an evaluation is not evaluated or in error" |
| The gaps are the counts the stage's events give, an integrity check at `stages.<stage>.coverage`. | "does not count, for each evaluator and reason, the evaluations that could not decide where the stage's verdict about the same assertion and subject reached a decision or decided nothing for another reason" |

A gap whose `reason` is an `error` reason gives the stage's evidence gaps: its evidence status `has_gaps` with
reason `required_policy_evaluation_failed` and the `detail`
`evaluator errors outweighed by another evaluator's verdict on the same assertion: <count>`, with the sum of those
gaps' counts. A stage with a combined verdict that is `error` keeps that verdict's detail instead,
`<n> of <evaluations> evaluations ended in an evaluator error`. A gap whose `reason` is a `not_evaluated` reason is
listed only: it changes neither the verdict nor the evidence status.

The kinds a count gap may name are
`iltero_schemas.models.common.coverage.COUNT_GAP_KINDS`. A coverage lists at most
`iltero_schemas.models.common.coverage.MAX_GAPS` gaps.

A provider source gap counts plan resources that no kind-scoped check reaches as reviewed. A kind-scoped check, one on
a `change` or `deployment` target, names resources by kind, from a provider's list of resource kinds
(`iltero_schemas.kinds.RESOURCE_KINDS`), and each IaC tool's kind table gives the provider's resource types their
kinds. A stage that counted the plan's resources (`counted_from: plan_resource_enumeration`) reads the provider source
address of each resource in scope and lists one gap for each kind and source address that has at least one resource
(`iltero_schemas.models.iac.plan_coverage.provider_source_gap_kind(tool, source)` gives the kind). The resources in
scope leave out the excluded ones and the ones the plan deletes or forgets (actions `["delete"]` or `["forget"]`,
`iltero_schemas.models.iac.plan_exclusions.leaves_scope`): a removed resource is no subject, so no check misses it.
A `provider_has_no_resource_kinds` gap also leaves out each resource whose type one of the stage's assertions names
(`named_types`, see above): the assertion that names it reaches it. A `provider_source_not_reviewed` gap still counts
such a resource, because checks that select by kind read it through a table that may not describe it. A replaced
resource, deleted and created again, is counted:

| `kind` | When | Example `provider_source` |
| --- | --- | --- |
| `provider_has_no_resource_kinds` | The provider's short name has no list of resource kinds, so no kind-scoped check can name its resources. | `registry.terraform.io/hashicorp/awscc` |
| `provider_source_not_reviewed` | The provider's short name has a list, but the source address is not one the kind table was reviewed against, such as a fork of the same name. Checks still reach its resources through the table, which may not describe them. | `example.com/acme/aws` |

The sources each kind table was reviewed against are
`iltero_schemas.models.iac.tools.terraform.REVIEWED_PROVIDER_SOURCES`: for `aws`,
`registry.terraform.io/hashicorp/aws` and `registry.opentofu.org/hashicorp/aws`. A writer builds the gaps with
`provider_source_gaps(tool, plan, excluded, named_types)`, sorted by `kind` and then by `provider_source`.

A source address names a publisher's namespace, not the program that ran: a provider mirror or a local override can
install any program under it. A provider source gap makes resources no check reaches as reviewed visible; it does not
change the verdict.

A reader recounts a stage's exclusions and provider source gaps from the redacted plan the stage kept, together with
the target of each rule the stage evaluated, when the stage keeps a scanner report or names a scanner requirement (see
[Evaluations from a scanner's results](#evaluations-from-a-scanners-results)). It reads each target from the kept
files' `assertions`: the assertion document the event names, or for a rule written by hand, the policy entry whose
digest is the event's assertion digest and whose assertion id, version and stage are the event's
(`iltero_schemas.models.iac.stage_assertions.stage_targets`). The targets decide which types stay in scope, so when the
kept files do not give one, the reader lists each such event as one that "names an assertion document that is not
given" and does not check or recount the stage's exclusions and gaps. For any other stage they are the writer's claim,
held only to the rules above.

| Rule | Refused with |
| --- | --- |
| A stage lists each `kind` and `provider_source` once, sorted by `kind` and then by `provider_source`. | "a stage lists each provider source once for each kind of gap, sorted by kind and source" |
| Only a stage that counted the plan's resources lists one. | "only a stage that counted the plan's resources lists a provider source gap" |
| A stage's provider source gaps count, together, at most its `subjects_in_scope.value`. | "a stage's provider source gaps count no more resources than it has in scope" |
| Each gap's `kind` is the one its `provider_source` gives (`check_provider_source_gaps`). | "the plan stage lists registry.terraform.io/hashicorp/aws as a provider with no resource kinds, which its source address does not give" |

A stage with a provider source gap has the evidence status `has_gaps`, with the reason the gap's `kind` names (see
[Verdict and evidence status](#verdict-and-evidence-status)).

The `state_not_read` gap:

- The `post_deploy` stage of an `iac_change` record lists it exactly when `change.deployment.apply.state` is the
  `state_not_read` marker, an integrity check: "does not match change.deployment.apply.state: one state-not-read gap
  exactly when the state after the apply was not read".
- A stage lists it at most once: "a stage lists the state not read once". No other stage lists it: "the plan stage
  lists the state not read, which only the post-deploy stage lists".
- A record of an activity whose `reads_a_state_after_the_apply` is `False` (see [Change types and
  activities](#change-types-and-activities)) refuses it: "the post_deploy stage lists the state not read, which a
  record of image_deploy never has".
- A stage that lists it has the verdict `incomplete` with reason `not_evaluated`, unless a required check failed, which
  makes it `not_met`. Its evidence status `has_gaps` with reason `state_not_read` and the `detail` `the state after the
  apply was not read, so no outcome of the apply was held to it`. Within the stage, an evaluator error's reason is
  listed before it.

Each `out_of_scope` entry names a `stage`, a `reason` and `declared_in`. The stages each reason can leave out are the
record's activity's (see [Change types and activities](#change-types-and-activities)). An `image_build` record leaves
out no stage. An `image_deploy` record can leave out only `post_verify`, for `project_config`, `environment_policy` or
`not_supported`; it may call it `not_supported` whatever the workload, since the workload may be of a kind no reader
reads. For `iac_change`:

| `reason` | Meaning | Stage it can leave out | `declared_in` |
| --- | --- | --- | --- |
| `project_config` | The project declared the stage out of scope. | `post_verify` | The project file that says so, by its `path` and its `digest`. |
| `environment_policy` | The environment policy of the environment Iltero Platform opened the run for does not require the stage. Iltero Platform holds the policy; the record does not name it. | `pre_deploy` or `post_verify`, in a record whose `run.opened_by` is `server`; never `pre_deploy` for a production environment | `null` |
| `needs_the_server` | The stage reads what only Iltero Platform supplies, and the tool opened the run on its own. | `pre_deploy`, in a record whose `run.opened_by` is `local`, which must leave that stage out for this reason | `null` |
| `not_supported` | The record's IaC tool cannot run the stage. | `post_verify`, for a tool with no drift reader (`iltero_schemas.change_types.not_supported_by(tool)` gives the stages a tool cannot run). A tool with a drift reader (`iltero_schemas.models.iac.drift_check.TOOLS_WITH_DRIFT_READER`: `terraform`) runs every stage, so none. | `null` |

A record's `change.drift_check` says what two readings of the unit's deployed resources found. After the apply, the
pipeline asks the IaC tool to read every resource its state holds back from the cloud, twice, through a
refresh-only plan: a plan that reads the resources and changes nothing. A resource has drifted when a reading finds
it changed or gone since the apply wrote it. The second reading, the latest, is taken at least
`minimum_interval_seconds` after the first, and what differs in it has drifted. A resource that differed in the first
reading but not in the latest is listed apart, and the check does not say why. Neither reading writes the state, so
both compare the resources with the state the apply wrote.

| Field | Type | Meaning |
| --- | --- | --- |
| `run_id` | UUID | The run the readings were taken for: the record's `run.id`. |
| `change_digest` | digest | The change the readings were taken for: the record's `change.digest`. A drift check of another change is an integrity failure: "change.drift_check.change_digest is not change.digest". |
| `tool`, `tool_version` | string, identifier | The IaC tool that took the readings, the one that applied the deployment, and its version. |
| `resources_read` | integer | The managed resources of the state, which each reading read, from 0 to 100,000. |
| `first_reading_at`, `second_reading_at` | timestamp | When each reading was taken, by the time the tool wrote into it. |
| `first_reading_digest`, `second_reading_digest` | given file digest or null | Each refresh-only plan's bytes as the tool wrote them, which the record never keeps: keyed in a record of a run the server opened, `null` in a record of a run the tool opened (see [Given file digests](#given-file-digests)). Both are named or neither is: "the drift check names the digests of both readings, or of neither". When named, the two differ: "the two readings are two refresh-only plans, so their digests differ". |
| `minimum_interval_seconds` | integer | The least time the readings had to be apart, from 1 to 86,400 (a day). |
| `differences` | list | Each resource that differed from the apply in the second reading: its `address` and its `difference`, `changed` (its values changed) or `deleted` (it is no longer there). Sorted by address, each once, at most 100,000. |
| `differences_count` | integer | The number of `differences`, which an assertion compares. |
| `first_reading_only_differences` | list | Each resource that differed in the first reading but not in the latest, for a reason the check does not give: its `address` and its `difference` as the first reading found it. Sorted by address, each once, at most 100,000. No address is also in `differences`. |

The drift check keeps addresses only: no attribute value, and no copy of either reading. It reports what the
pipeline that ran the apply saw, and nothing about resources outside the state or attributes the tool does not read
back.

Key rules:

- Every path in the record is relative to the record's directory, except the project paths: `units_file.path`, each
  unit's `directory` in it, `out_of_scope[].declared_in.path`, `scanners.local_exceptions.file_path` and a scanner check
  mapping's `file_path`. These are relative to the project's directory, `subject.project_directory`, so following one
  never leaves the project. Paths to files the record keeps stay inside the record's directory. A project path
  (`ProjectPath`) holds no `.` or `..` part, no empty part, no `\`, no leading `/` and no `:` (a Windows drive or file
  stream), at most 1024 characters: "must be a relative path inside the project, with no '..', '.', empty part, ':' or
  leading '/'". A directory (`DirectoryPath`), `subject.project_directory` or a unit's `directory`, is exactly `.` for
  the directory it is relative to, or a path by the same rule, so never one with a leading `./` or a trailing `/`: "must
  be '.' or a relative path with no '..', '.', empty part, ':' or leading '/'". An empty value is refused with "at least
  1 character". In both, each part, in its compatibility form (NFKC), holds no separator or colon, look-alike ones
  included, and is not only dots and spaces, which Windows drops from the end of a name: "must name each part plainly:
  not only dots and spaces, and with no character that looks like a separator or a colon". A path in the record's
  directory is plain names joined by `/`, at most 6 deep and 1024 characters, each name using only letters, digits,
  `.`, `_`, `@` and `-`, and never `.` or `..`. No two `evidence_refs` entries share a `ref_id`; two that share a
  `path` name one file, with the same digest, size, media type and canonicalization.
  The names of these paths fit an audit package. A package keeps a record's files under `runs/<run id>/`, so a path in
  the record's directory is refused when it holds a name Windows reserves for a device (`con`, `nul`, `com1`, ...),
  with or without an extension: "must not hold a name Windows reserves for a device"; when a name ends in a dot: "must
  not hold a name that ends in a dot"; or when, placed under `runs/` and a 36-character run id, it does not fit a ustar
  archive name (at most 100 bytes, or split at a `/` into at most 155 bytes before it and at most 100 after it): "must
  fit a file name of an audit package once placed under the run's folder: at most 100 bytes, or split at a '/' into at
  most 155 bytes before it and at most 100 after it". Two cited paths in any of the record's path fields are refused
  when they differ only by letter case ("a record cites two paths that differ only by letter case") and when one lies
  inside another ("a record cites a path that lies inside another path it cites"). A record as uploaded, read with its
  integrity checks, cites only files inside a folder of its own unit's folder `units/<unit>/`, none named `car.json` in
  any letter case directly in it, for a record of the unit `root`: "a record cites only paths that start 'units/root/',
  its own unit's folder, not 'run-statement.json'", "a record cites nothing named 'car.json', in any letter case,
  directly in its unit's folder, as the record itself is, so 'units/root/car.json' is refused" and "a record cites only
  paths inside a folder of 'units/root/', not 'units/root/x.json'". A
  packaged record cites the package's own paths and is read without those three checks.
- `subject.project_tree.id` is the git tree id of `subject.project_directory` at `subject.source.commit.sha`: git's
  id of the names, file modes and contents of every file git tracks under that directory, so a record is written only
  for a project directory git tracks at the commit. It is the writer's reading: the contract cannot check it, and a
  reader with the repository reads it again with `git rev-parse <commit>:<project_directory>/` (the trailing `/` makes
  git refuse a path that names a file), or `git rev-parse <commit>^{tree}` when the project directory is `.`. It covers
  only the files git tracks under the directory at the commit:

  | Not covered | Such as |
  | --- | --- |
  | Files not committed | Uncommitted changes, untracked files and ignored files. A run from a checkout with uncommitted changes still names the commit's tree, not what was on disk. |
  | Files outside the directory | A shared module referenced by a relative path such as `../modules`, a remote or registry module, the target of a symbolic link. |
  | Anything that is not a project file | Variables, state and tool versions. |
  | The files of a submodule | A submodule inside the project directory is covered only by the commit it points at. |

  Two records of the same repository and project directory that name the same tree come from commits whose project
  files are the same. That says nothing about the files on disk when each run ran, and does not make their changes the
  same: what a record checks is its change, by its [checked content](#checked-content). Tree ids compare only between
  records of the same repository and project directory.
- Each entry of the evidence register has its own name (`ref_id`): "no two entries of the evidence register share a
  name". Two entries may name one `path` only when they name one file, as a record package, which keeps each file by
  its digest, writes them: the same `digest` ("no two entries of the evidence register name one file by different
  digests"), and the same `size_bytes`, `media_type` and `canonicalization` ("two entries of the evidence register
  that name one file name it by the same size, media type and canonicalization"); their `source`, `collected_at` and
  `redaction_policy` may differ. A record package rewrites every path field of the record to where it keeps the file:
  each entry's `path`, each stage's `events.path` and `assertions.index`, and the `copy_path`, `observations` and
  `redacted_plan` of its scanner files and its copies of the exceptions it applied. It keeps each entry's `ref_id`,
  `digest` and every other field, so a packaged record passes every reader check the record it was packaged from
  passes. The rewrite is the contract's own ([A packaged record](#a-packaged-record)), so a reader can rebuild the
  record a run statement names.
- These files that a record's stages and events name are entries of its evidence register
  (`iltero_schemas.models.common.register.check_register`):

  | File | Matched by | Refused with |
  | --- | --- | --- |
  | Each stage's events file | Its `path` and `digest`, on an entry with `canonicalization: RFC8785` | "the plan stage's events file is an entry of the evidence register", or "the plan stage's events file is kept as canonical JSON (RFC8785)" |
  | Each stage's assertion index | Its `index` and `digest` | "the plan stage's assertion index is an entry of the evidence register" |
  | Each stage's copy of each scanner check mapping it applied | Each `scanners.scanner_check_mappings` entry's `copy_path` and `digest` | "the evidence register lists the copy of each scanner check mapping the plan stage applied" |
  | What a stage read from each scanner report | The report's `observations` path | "the observations the plan stage read from its checkov report are an entry of the evidence register" |
  | Each scanner report as the stage kept it | The report's `report_digest`, on an entry that names a `source` and a `redaction_policy` and was collected as that scanner's report (`collector.tool` is the report's `tool`). Every such entry names one pipeline file by its `source.name`. In a record of a run the server opened, every such entry names one keyed `source.digest`. In one the tool opened, none names a digest. | "the checkov report the plan stage kept is an entry of the evidence register, redacted from the file the pipeline gave" |
  | The input every event was evaluated over | Its `provenance.input_digest` | "the input every event was evaluated over is an entry of the evidence register" |
  | What the plan stage redacted | Its `redaction.input.digest`, on an entry that names a `redaction_policy` | "what the plan stage redacted is an entry of the evidence register that names the redaction policy" |
  | Each stage's copy of the project's exceptions file | `scanners.local_exceptions.copy_path` and `digest`, on an entry that names the file as its `source` (`source.name` is the file name of `file_path`, without its directories, and `source.digest` is `digest`) and have no `redaction_policy` and no `canonicalization`: the copy is the file's bytes, unredacted and as the project wrote them | "the plan stage's copy of the project's exceptions file is an entry of the evidence register, copied byte for byte from the file it names" |
  | Each stage's copy of the exceptions Iltero Platform served it | `served_exceptions.copy_path` and `digest`, on an entry of its own (no events file, assertion index or scanner file) with `canonicalization: RFC8785`, `source: null` and no `redaction_policy` | "the plan stage's copy of the exceptions the server served it is an entry of the evidence register of its own, kept as canonical JSON (RFC8785) and not copied from a file the pipeline gave" |

  The scanner files are tied to where they came from:

  | Rule | Refused with |
  | --- | --- |
  | The register entry of the copy of a project's scanner check mapping names the file the mapping was read from as its `source`, with `source.name` equal to the last part of that entry's `file_path`, the file's name. The register entry of the copy of the shipped or the served mapping has no `source`. | "in the evidence register, the copy of a project's scanner check mapping names the file it was read from, and the copy of the shipped or the served mapping names no file" |
  | Each scanner file a stage keeps (each scanner check mapping copy, its observations, the entry of each kept report, and the copy of the project's exceptions file) is an entry of its own: never another scanner file, nor any stage's events file or assertion index. The digest of a kept report or of its observations is never the `input_digest` of an evaluation that stands on no scanner's result. | "each scanner file a stage keeps is an entry of its own, not a file the record names for another part" |
  | The observations were read from the file the report was kept from: every observations entry names a `source` with the kept report's `source.name`. In a record of a run the server opened, its `source.digest` is the kept report's too, and neither is `null`. In a record of a run the tool opened, the observations also name their report by its `report_digest`. | "the observations the plan stage read from its checkov report were read from the file that report was kept from" |

  In an `iac_change` record whose post-deploy stage has reported, the apply log the deployment was read from is an
  entry too: exactly one entry collected by the apply tool's apply log reader
  (`iltero_schemas.models.iac.tool_names.APPLY_COLLECTORS`: `terraform_apply` for `terraform`), with a `source` and a
  `redaction_policy`. Otherwise: "the apply log the deployment was read from is one entry of the evidence register,
  collected by terraform_apply and kept redacted". In a record of a run the server opened, that entry's `source.digest`
  is `change.deployment.apply.source.digest`, and neither is `null`: "in a record of a run the server opened, the apply
  log's entry of the evidence register names the keyed digest the deployment names".
- A record redacts under one policy, the one it writes out in `redaction_policy`
  (`iltero_schemas.models.common.stages.check_structure`, whatever the validation context). The record rebuilds that
  policy (see [Redaction policy](#redaction-policy)), and every stage's `redaction.policy`, every
  `resource_redaction.policy` and every `evidence_refs[].redaction_policy` that is not `null` names its `id`, `version`
  and `digest`: "every stage and every redacted evidence file name the redaction policy the record writes out, by its
  digest". The digest tells apart two policies that share an `id` and `version`.
- The first expected stage is the activity's first stage (`plan` for `iac_change` and `image_build`, `pre_deploy` for
  `image_deploy`): "a record starts at its plan stage", or "a record starts at its pre_deploy stage". `runtime` is never
  a stage of a record. Every stage of the activity is either expected or listed once in `out_of_scope`, with a reason
  that can leave it out, so an `iac_change` record always expects `plan` and `post_deploy`, and an `image_deploy` record
  `pre_deploy` and `post_deploy`. A stage left out by `project_config` names the declaring file in `declared_in`; any
  other stage is refused: "a project can leave out only the post-verify stage", for an `iac_change` or an `image_deploy`
  record alike. A stage that is not one the activity's `not_supported(record)` names is refused as `not_supported`, in a
  record of any activity: "the post-verify stage is supported for this record: expect it, or say who leaves it out",
  naming the first such stage. A stage left out by `environment_policy` that the activity's policy may not leave out is
  refused: "an environment's policy can leave out only the pre-deploy and post-verify stages" for `iac_change`, "an
  environment's policy can leave out only the post-verify stage" for `image_deploy`; and only a record of a run Iltero
  Platform opened may name that reason: "only a run the server opened has an environment policy that leaves a stage
  out". A record of a run Iltero Platform opened for a production environment (`subject.environment.production` is
  `true`) expects its `pre_deploy` stage, for an infrastructure change where approvals are read: "a record for a
  production environment expects its pre-deploy stage".
- A record of a run the tool opened leaves out, as `needs_the_server`, every stage its activity says needs the server
  (`stages_that_need_the_server`: `pre_deploy` for `iac_change`, whose approvals and commit review only Iltero Platform
  supplies; none for `image_build` and `image_deploy`): "a run the tool opened leaves the pre-deploy stage out of scope
  as needing the server: only the server supplies what that stage reads". No other stage is left out for that reason:
  "only the pre-deploy stage needs the server", or "no stage of this activity needs the server". A record of a run
  Iltero Platform opened leaves no stage out as `needs_the_server`: "only a run the tool opened leaves a stage out as
  needing the server: a run the server opened supplies what every stage reads".
- A stage's verdict follows from its own counts, and the record's is the stage verdict that wins by a fixed order (see
  [Verdict and evidence status](#verdict-and-evidence-status)). A stage counts no more checks as postponed than it
  left unknown: "a stage counts no more checks as checked_after_deployment than it left unknown".
- A stage's evaluations are about one kind of subject, one its assertions can target, and the stage counts its subjects
  by that kind (`iltero_schemas.models.common.stages.scope_counted_from`): the plan stage enumerates the plan's resources
  (`counted_from: plan_resource_enumeration`); a change counts as its one unit (`change_unit`, with the record's
  `change.digest` as its `source_digest`); a deployment counts as its one unit (`deployment_unit`), with the digest of
  the record's `change.deployment` as its `source_digest` at `post_deploy`, and of its `change.drift_check` at
  `post_verify`; a build's artifact counts as its one unit (`artifact_unit`), with the digest of the record's
  `change` as its `source_digest`. Only the plan stage enumerates the plan's resources. A `post_verify` stage's
  evaluations about a resource settle postponed checks and are not counted as its subject kind: it still counts the
  deployment. A stage with no evaluations
  counts by the one kind its change type's assertions can target, so a `post_verify` stage with none counts the
  deployment. A stage that counts a change, a deployment or an artifact has exactly one subject in scope, none
  removed by the plan and none excluded. The record's combined coverage counts what its first stage counts: the
  plan's resources, a build's one artifact, or an image deploy's one change.
- A stage evaluates each assertion once per subject and evaluator: no two events share a stage, an `assertion.id`,
  a `subject.key` and an evaluator engine. Otherwise the record is refused: "a stage evaluates an assertion once per
  subject and evaluator". An assertion is evaluated by one stage only ("an assertion is evaluated by one stage
  only"), except that the `post_verify` stage evaluates again the plan-stage assertions whose checks it settles.
- `enforcement_mode` is the mode the stage's gate ran in. With `advisory` enforcement, a failed or undecided check does
  not stop the pipeline; a missing check, or a check whose evaluator failed, always does. The Iltero CLI also exits with
  a failure on any result other than `pass` or `not_applicable` of a check in `checks_enforced_in_advisory_mode`. Only
  the plan and pre-deploy stages can be `advisory`; a stage after the deployment is always `enforcing`. In a run Iltero
  Platform opened, Iltero Platform's policy sets it; otherwise it is the tool's choice. It is the writer's claim; only
  the CI job's own result shows what the pipeline did.
- `checks_enforced_in_advisory_mode` is a list at the plan and pre-deploy stages and `null` at every stage after the
  deployment: "the `<stage>` stage names the checks it enforces in advisory mode exactly when it comes before the
  deployment". Both stages before the deployment name the same list: "the stages before the deployment name the same
  checks enforced in advisory mode". The list is sorted, names each check once and holds every check the activity always
  enforces in advisory mode (`enforced_in_advisory_mode`: the five [checks of the apply job](#the-checks-of-the-apply-job)
  and the re-plan check of an `iac_change`, none for an image build or deploy). The record only names the checks the
  Iltero CLI stops on when the stage runs in advisory mode: it is the writer's claim, and a listed check the stage does
  not evaluate has no effect. In a run Iltero Platform opened, the administrator's policy may add checks, for example
  `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` and
  `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` to an image deploy; Iltero Platform checks, when an
  administrator sets the policy, that each listed check is required at a stage before the deployment, which the
  contract cannot. In a local run the list is exactly the activity's. Each rule has its own message: "a record names its
  checks enforced in advisory mode sorted by id, each once, and `<id>` is not after the id before it"; "a record names
  every check its activity always enforces in advisory mode: `<id>` is missing"; "a local run enforces exactly the
  checks its activity always enforces in advisory mode, not `<id>`".
- A stage that could not read an input, such as the state of a unit it reads from, lists each replaced input once in
  `coverage.substituted_inputs`: `kind: upstream_state` and the input's `source`, the tool's address of the input (for
  a Terraform configuration, its module path and data source, with no instance key). A stage lists at most 256, sorted
  by `source` by Unicode code point; a record lists at most 256 across its stages. Its verdict still follows its
  evaluations, and its evidence status lists `upstream_state_unavailable`, after any reason that comes earlier in
  `GAP_REASON_PRECEDENCE`.
- A `met` verdict on a stage that lists `substituted_inputs` is a verdict on the placeholder plan, not on the change:
  a gate reads `evidence_status` with the verdict.
- The plan stage lists one plan-flag gap for each plan flag that is not `true`, with the plan's flag as its `value`,
  in kind order: `plan_incomplete` before `plan_not_applyable`. A plan-flag gap in any other stage is refused.
- A plan stage with a `plan_incomplete` gap has an evidence status that `has_gaps` with reason `plan_not_complete`,
  and its verdict still follows its evaluations. The `detail` is `the plan says it is incomplete` (`value: false`) or
  `the plan does not say it is complete` (the marker). It is listed after an evaluator error's reason and before
  `upstream_state_unavailable`. A `plan_not_applyable` gap leaves the evidence status as it is: Terraform marks a plan
  that changes nothing as not applyable.
- A record whose state after the apply was not read has no `drift_check` and no `post_verify` stage: "post-verify
  needs the identities the state after the apply gives, and the state after the apply was not read". Its
  `all_expected_stages_reported` field is `true` only when `post_verify` is out of scope, and its `evidence_status`
  stays `has_gaps`, listing `state_not_read` for `post_deploy`. Only `required_policy_evaluation_failed` comes before
  it. The post-deploy stage's `state_not_read` gap and `change.deployment.apply.state` show it too.
- A record's `change.drift_check` names the record's run (`run_id`) and the IaC tool that applied the deployment
  (`change.deployment.apply.source.tool`). Its first reading is no earlier than the `post_deploy` stage's
  `observed_at`, nor than the end of the apply (`change.deployment.apply.timing.ended_at`, when the apply's timing
  is known). A first reading written without a fraction of a second (`2026-10-29T02:28:13Z`) is compared with the
  whole second each of these fell in; one written with a fraction, even `.000`, is compared exactly. The `post_verify`
  stage's `observed_at` is no earlier than its second reading, and the second reading is at least
  `minimum_interval_seconds` after the first, to the nanosecond.
- `resources_read` equals the number of managed resources the record's identities list (`change.identity.resolved` and
  `change.identity.unresolved`), and every `differences[].address` and `first_reading_only_differences[].address` is one
  of their addresses. `differences_count` equals the number of `differences`, no address is in both lists, and the two
  lists together hold at most `resources_read` entries. `first_reading_digest` and `second_reading_digest`, when named,
  differ.
- The model runs the integrity checks: it recomputes every value a reader can recompute and refuses a record whose value
  differs. They cover the change digest and the digests bound to it (the pre-deploy stage's
  `coverage.subjects_in_scope.source_digest`, each approval of a change and `change.drift_check.change_digest`), the
  counts from events, each stage's verdict and evidence status, the plan stage's plan-flag gaps, the post-deploy stage's
  `state_not_read` gap (see the gap's rules above), the status each built-in check must have, the combined top level and
  the record's id. The record's `metadata.uuid` is the one its `run.id` and `unit` give, or "is not the id of the
  record's run and unit" at `metadata.uuid`. A stage's `events.count` is the number of its events, or "does not count
  the stage's events" at `stages.<stage>.events`. A stage's `events.digest` is the digest of the bytes
  `events_file_bytes` gives for its events, or "is not the digest of the stage's events" at
  `stages.<stage>.events.digest`; when it is, the register entry of the events file has their size, or "is kept in the
  register at another size than its events" at `stages.<stage>.events`. These events-file problems are listed after
  every other. A stage's `coverage.evaluations` is the number of its [combined verdicts](#how-evaluators-combine), or
  "does not count one evaluation per assertion and subject of the stage", and its `coverage.status_counts` count their
  statuses, or "does not count the combined statuses of the stage's evaluations", and its
  `coverage.failed_checks_excepted` counts the failed checks its served exceptions cover in full (see [Verdict and
  evidence status](#verdict-and-evidence-status)), or "does not count the failed checks the exceptions the stage names
  cover in full", and its `coverage.evaluator_status_counts` count each evaluator's own statuses, or "does not count,
  for each evaluator, the statuses of the evaluations it gave", and its count gaps of the reasons verdicts were left
  without a decision and its `evaluator_did_not_decide` gaps (see the gaps above), all at `stages.<stage>.coverage`. An
  event's `status_reason` is `state_not_read` only in an `iac_change` record whose state was not read, at `post_deploy`;
  otherwise it is an integrity failure at `events.<index>.evaluation.status_reason`: "names a state not read the record
  does not". In an `iac_change` record, an `unknown` `ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES_EVALUATED_PLAN`
  event's `status_reason` is `rendered_plan_not_sent` exactly when the `pre_deploy` stage's apply job's details hold
  `{"outcome": "not_sent"}` as `rendered_plan`; otherwise it is an integrity failure at
  `events.<index>.evaluation.status_reason`: "is not rendered_plan_not_sent, what the apply job's details give", or "is
  rendered_plan_not_sent, but the apply job's details name a rendered plan" ("…, but the stage kept no apply job's details"
  when the stage kept the unknown marker). An `unknown` `ILT.IAC.CHANGE.CONTENT.REPLAN_HAS_SAME_ACTIONS_AS_EVALUATED_PLAN`
  event's `status_reason` is `replan_not_compared` exactly when `change.replan_check` is `{"outcome": "not_compared"}`;
  otherwise it is an integrity failure at `events.<index>.evaluation.status_reason`: "is not replan_not_compared, what
  the record's re-plan check gives", or "is replan_not_compared, but the record names a re-plan it compared" ("…, but
  the record names no re-plan" when it names none). In an `iac_change` record,
  `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN` must be `pass` exactly when `change.deployment.plan`
  has the evaluated plan's `digest`, `artifact_digest` and `artifact_digest_source`, and `fail` otherwise;
  `ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT_AFTER_APPLY` must be `pass` exactly when `change.drift_check.differences_count` is
  0, and `fail` otherwise; each of the five [checks of the apply job](#the-checks-of-the-apply-job) must have the status
  `apply_job_check_statuses` gives for the details and approvals the `pre_deploy` stage kept, and the [re-plan
  check](#the-re-plan-check) the status `replan_check_status` gives. An event of any of these
  checks whose status is one a policy answers with (`pass`, `fail`, `unknown` or `not_applicable`,
  `iltero_schemas.models.common.event.POLICY_STATUSES`) and not the recomputed one is an integrity failure at
  `events.<index>.evaluation.status`: "is not fail, what the record's change gives". An event that is `not_evaluated` or
  `error` decides nothing and is not compared. The `image_deploy` checks are recomputed the same way (see [The
  `image_deploy` body](#the-image_deploy-body)). The change digest problems come first, so a forged `change.digest` is
  refused as `change.digest is not the digest of the change type, unit, environment and plan`. A reader that reports
  integrity failures itself sets `SKIP_INTEGRITY_CHECKS` (`iltero_schemas.models.common.car`) to `True` in the
  validation context (any other value is ignored), then calls `iltero_schemas.models.common.stages.integrity_problems`,
  which returns every problem as a `(where, what)` pair. An approval of another run is refused whatever the context.
  Every reader of a record, with or without that key, calls
  [`kept_file_problems`](#checking-a-record-against-its-kept-files), which makes these checks and the checks of the
  files the stages kept: the model alone does not check those files.
- A record of a run the tool opened (`run.opened_by: local`) names no Iltero Platform bundle, no
  evaluation from one, no values from Iltero Platform, and no stage `reference_time` from it (`source: server`). It
  applies no scanner check mapping Iltero Platform served (`origin: served`): "a record of a run the tool opened
  applies no scanner check mapping the server served". In a record of a run Iltero Platform opened, every stage that
  names a bundle names the bundle it served: "a stage of a run the server opened that names a bundle names the
  server's bundle" (`iltero_schemas.models.common.provenance.SERVER_RUN_STAGE_OF_ANOTHER_BUNDLE`). Every
  stage's `coverage.assertions_required.origin` is `server_pinned` exactly when Iltero Platform opened the run
  (`run.opened_by: server`): "stages.plan: counts its assertions as server_pinned exactly when the server
  opened the run". In a record of a run Iltero Platform opened for an activity whose run is a change
  run (`run_type: change`), `subject.environment` names the environment the run was opened for. A build run belongs
  to no environment, whoever opened it. Either way the record is the writer's own (see
  [What checking offline establishes](#what-checking-offline-establishes)).
- A record that names an environment says whether it is production, as `true` or `false`, exactly when Iltero
  Platform opened its run, and holds the unknown marker `{"__unknown": true, "reason": "not_supplied_by_the_server"}`
  when the tool opened it: a tool cannot know Iltero Platform's environment policy. Otherwise the record is refused:
  "a record names whether its environment is production exactly when the server opened its run, and holds the
  unknown marker when the tool opened it". In a record of a run Iltero Platform opened, the value can be compared
  with the production flag of the environment Iltero Platform opened the run for.
- In a record of a run the tool opened, an `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` event is never `pass`, `fail` or
  `not_applicable`, and when it is `unknown` its `status_reason` is `not_supplied_by_the_server`. An event that was not
  evaluated or that ended in `error` is accepted. Otherwise the record is refused:
  "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED is unknown with reason not_supplied_by_the_server, never pass, fail or
  not_applicable, on a run the tool opened: only a server that opened the run reviews its commits".
- In a record of a run Iltero Platform opened, an `ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED` event that is `pass` or
  `fail` read its reply from Iltero Platform (`provenance.served_by: server`):
  "ILT.COMMON.CHANGE.SOURCE.COMMITS_REVIEWED passes or fails only on values read from the server".
- A record of a run Iltero Platform opened evaluates only assertions from Iltero Platform's bundle: every event's
  `provenance.assertion_source` is `server_bundle`, so it evaluates no hand-written Rego, no assertion of the
  project's own and no copy of this package's starter assertions. Otherwise the record is refused: "a record of a run
  the server opened evaluates only assertions from the server's bundle: no hand-written Rego, no project's own
  assertion and no copy of this package's".
- Every stage of a record of a run Iltero Platform opened that reads scanner reports applies only the scanner check
  mapping Iltero Platform served (`[served]`): "a record of a run the server opened applies only the scanner check
  mapping it served".
- In a record of a run Iltero Platform opened, a stage takes its reference time from Iltero Platform
  (`reference_time.source: server`) only where its activity binds a signed time to it
  ([`server_reference_times`](#comparing-a-record-with-its-run-statement)): the `plan` and `pre_deploy` stages of an
  `iac_change`, the `plan` stage of an `image_build` and the `pre_deploy` stage of an `image_deploy`. Otherwise the
  record is refused: "the `<stage>` stage of an `<activity>` record never takes its reference time from the server: only
  a stage its activity binds a signed server time to does".
- A record of a run Iltero Platform opened postpones no check until after the deployment: no stage's
  `values_known_after_deployment` is `postpone`, so its plan stage blocks on a value the plan knows only after the
  deployment. Otherwise the record is refused: "a record of a run the server opened postpones no check until after the
  deployment: its plan stage blocks on a value known only after the deployment".
- Every event's `provenance.checked_content` is the record's [checked content](#checked-content): "every event names
  the content the record's change checked". Every event's `evaluation.activity` is the record's `change.activity`:
  "every event names the record's activity".
- In an `iac_change` or `image_deploy` record, `change.digest` is the [change digest](#the-change-digest) of the
  record's change type, its `unit`, its environment's name (`subject.environment.name`, `null` when
  `subject.environment` is `null`) and its checked content. Approvals bind to it. An
  `image_build` record has no change digest.
- A record's `subject.unit` is its `unit`. When `units_file` is set, the record's `unit` is one of its units' names:
  "the record's unit is one of the units its units file declares".
- Across records, which the contract does not check and a reader does: the records of one run share `run.id`, name the
  same `subject.project_directory` and `subject.source.commit`, and every one of them names the same `units_file`, or
  every one names `null`. The run has a record for each declared unit when the records' units are the names in
  `units_file.units`. The units file is the writer's copy: records cannot show a run with no record at all, or a units
  file the writer left out or shortened. A reader can compare the record's digest with the file at the record's
  commit. The digests also differ when the writer read uncommitted changes or git converted the file on checkout, so
  a mismatch alone does not show the record is wrong.
- A stage's `coverage.assertions_required.required_assertion_digest` is the digest of the assertions it was required to
  evaluate, whether or not each was evaluated: as the project's files gave them (`origin: project_files`), or as Iltero
  Platform set them for the run (`origin: server_pinned`). The integrity checks recompute it:
  `assertions_required.value` is the stage's assertion index count (`assertions.count`), or "is not the count the stage
  gives its assertion index"; and, for a stage not cut short (`coverage.truncated.value: false`), the count and the
  digest are those of the `(id, version, digest)` set of the stage's events, or "does not describe the assertions of the
  stage's events", both at `stages.<stage>.coverage.assertions_required`. The digest and count describe the stage's
  events and its assertion index; a writer that leaves out a required assertion and its events still agrees with itself.
  A check the plan stage postponed is required of the plan stage: the `post_verify` stage's set leaves out the
  assertions it evaluates to settle one. What a stage was required to evaluate is shown only against the project's
  assertion files at `source_commit`, or the set Iltero Platform pinned for the run.
- These rules establish consistency only: a record alone cannot prove that Iltero Platform opened its run; only the
  [run statement](#run-statement) the server signs does (see
  [What checking offline establishes](#what-checking-offline-establishes)).
- `compiler.contract_digest` is the SHA-256 over the sorted `path,hash` lines of the wheel's `RECORD` entries for the
  package's own files. `iltero_schemas.distribution.installed_identity()` returns it for the installed package. An
  editable install has none.

### Verdict and evidence status

Each stage, and the record, gives two separate answers. The verdict says what the stage's required checks came to.
The evidence status lists every reason the evidence behind that verdict has gaps. A required check is one assertion
the stage was required to evaluate about one subject in scope. An assertion that ran and found no subject in scope
counts as evaluated: it had no check to make. A stage's verdict is about all of its required checks; an event's
status, and the [combined verdict](#how-evaluators-combine) for one assertion and subject, are about one check.

The verdict words describe the stage's required checks only. They never say that a framework control is met or that
anything is compliant: a record says what was checked and how it came out; it never establishes compliance with a framework.

- **Models:** `iltero_schemas.models.common.coverage.Verdict`; `iltero_schemas.models.common.evidence_status.EvidenceStatus`
  and its `GapReason` items, with the reason constants and `GAP_REASON_PRECEDENCE`
- **Functions:** `iltero_schemas.models.common.coverage.stage_outcome(coverage)` gives a stage's verdict and evidence
  status; `iltero_schemas.models.common.stages.record_outcome(car)` gives the record's.
  `iltero_schemas.models.common.coverage.required_checks_missing(coverage)` says why a stage did not make every
  required check, and `every_required_check_made(coverage)` is false when it did not or when it lists the
  `state_not_read` gap.

The rule reads these coverage counts. A combined verdict reached a result when it is neither `not_evaluated` nor
`error`.

| Field | Type | Meaning |
| --- | --- | --- |
| `assertions_required` | object | `value`, how many assertions the stage was required to evaluate; `origin` (`project_files` or `server_pinned`); and `required_assertion_digest`, the digest of that set (see the key rules). |
| `assertions_evaluated` | integer | How many required assertions reached a result, including one that ran and found no subject in scope (`not_applicable`). |
| `subjects_evaluated` | integer | How many distinct subjects some required assertion reached a result about. |
| `subjects_per_assertion` | object | For each required assertion the stage has events for, keyed `<id>@<version>`, how many distinct subjects it was evaluated about: 0 when it found no subject in scope. A required assertion with no event has no entry. A stage counts subjects only for the assertions it was required to evaluate, so a post-verify stage counts none for the checks it settles: "the plan stage counts subjects only for the assertions it was required to evaluate" (with the stage). |
| `failed_checks_excepted` | integer | How many failed checks, each one assertion about one subject, a [served exception](#a-stage-that-applies-served-exceptions) covers in full: every `fail` event of the check is one of the stage's `served_exceptions.excepted_failures`, and every other event of it is `pass` or `not_applicable`. At most the `fail` count of `status_counts`. 0 at a stage that applies no served exceptions. |

The integrity checks recompute the three counts from the stage's events, where a stage's required assertions are its
assertions less those a `post_verify` stage evaluates to settle [postponed
checks](#checks-postponed-until-after-the-deployment) (`iltero_schemas.models.common.stage_counts.evaluated_counts`). A
count that differs is reported at `stages.<stage>.coverage`: "does not count the assertions and subjects the stage's
evaluations reached a result for, or the subjects each required assertion was evaluated about".

A verdict has these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `value` | string | `met`, `not_met`, `undecided` or `incomplete` (see the table below). |
| `reason` | string or null | For an `incomplete` verdict, why the stage could not make every required check: `not_evaluated` or `evaluator_failed`. For a `not_met` verdict whose every failed check a served exception covers in full, `every_failure_excepted`. `null` otherwise. |
| `computed_from` | string | `status_counts` for a stage's verdict, taken from its own counts. `stage_precedence` for the record's, taken from one of its stages. |
| `stage` | stage or null | The stage the record's verdict was taken from. `null` for a stage's own verdict. |

A stage's verdict follows from its own coverage. The first row that holds gives it:

| `value` | `reason` | When |
| --- | --- | --- |
| `not_met` | `null` | A required check failed that no served exception covers in full: the `fail` count of `status_counts` is more than `failed_checks_excepted`. |
| `incomplete` | `not_evaluated` | The stage did not make every required check: a required assertion has no evaluation, a required check is `not_evaluated`, or the list of evaluations was cut short (`truncated.value` is `true`). Or it lists the `state_not_read` gap. |
| `incomplete` | `evaluator_failed` | An evaluation ended in an evaluator error: `status_counts` counts at least one `error`. |
| `undecided` | `null` | A required check could not be decided: the stage left more checks `unknown` than its `checked_after_deployment` gaps count. |
| `not_met` | `every_failure_excepted` | Required checks failed, and served exceptions cover every one in full: `status_counts` counts at least one `fail`, and `failed_checks_excepted` counts them all. |
| `met` | `null` | Every required check passed, did not apply, or was postponed until after the deployment. |

A `met` stage includes three cases a reader should know about. A stage none of whose required assertions found a subject
in scope, and a stage that was required to evaluate no assertion, are `met`, and each lists its own evidence reason
(`no_resource_in_scope_for_any_check`, `no_assertion_required`). The first is listed only when no required assertion
found a subject: one assertion that does not apply to the plan, beside others that do, is not a gap. A check postponed
until after the deployment counts as decided later, not undecided: the plan stage lists it in `postponed_checks`, and
the record lists `checks_postponed_until_after_the_deployment` until a `post_verify` stage settles it.

A `not_met` verdict with `every_failure_excepted` means the failed checks did not pass: their events stay `fail`, and
the stage names each failed result in `served_exceptions.excepted_failures`. A stage gives this reason only when
nothing else is open, so a stage whose failures are all excepted but which left a check undecided, or did not make
every required check, is `undecided` or `incomplete`. These failures are never excepted:

- a failure about a subject with no resource address in the plan, or of a [built-in assertion](#assuranceevent): no
  served exception covers it;
- a failed check that another evaluator left `unknown`, ended in `error` or did not evaluate: it is not covered in
  full, so the stage stays `not_met` with no reason;
- a check postponed until after the deployment that fails at `post_verify`: only the plan stage applies served
  exceptions.

A project's own exception never gives this reason: the result it names stays `not_evaluated` with
`suppressed_in_source` (see [LocalExceptions](#localexceptions)). The reason says nothing about whether an exception
was justified, or about compliance. A tool may let a gate proceed on it; that is the tool's own policy, not a pass.

The record's verdict is the stage verdict that comes first in this ranking (`VERDICT_RANKING`):

1. `not_met`, with no reason;
2. `incomplete`, `not_evaluated`;
3. `incomplete`, `evaluator_failed`;
4. `undecided`;
5. `not_met`, `every_failure_excepted`;
6. `met`.

A failure no exception covers, a check not made and a check not decided, at any stage, are never hidden by another
stage's excepted failures. On a tie, the earliest stage in `expected_stages` wins. The record's verdict keeps that stage's
`value` and `reason`, with `computed_from: stage_precedence` and the stage's name in `stage`. For example, a record
whose plan stage is `met`, whose `pre_deploy` stage is `undecided` and whose `post_deploy` stage is `incomplete` is
`incomplete`, naming `post_deploy`.

A failed check no exception covers is never hidden by a check that was not made, and a check that was not made is
never hidden by a failure. Failures served exceptions cover stay visible whatever the verdict: in the `fail` count of
`status_counts`, in `coverage.failed_checks_excepted` and in `served_exceptions.excepted_failures`. A plan stage with
three failures and one required check not evaluated is `not_met`, and its evidence lists `required_checks_not_evaluated`
with the detail `1 of 15 required checks were not evaluated`.

`VERDICT_RANKING` puts a missing check before an evaluator error, while `GAP_REASON_PRECEDENCE` puts an evaluator
error first. They do different jobs: the first picks the one reason an `incomplete` verdict carries, and the second
only orders the reasons the evidence status lists. Both causes stay visible.

The Iltero CLI turns a verdict into its own process exit code; the record holds no exit code.

An evidence status has these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `value` | string | `whole`, or `has_gaps` exactly when `reasons` lists at least one reason. |
| `reasons` | list | Every reason the evidence has gaps, at most 60 (`MAX_GAP_REASONS`): sorted by `GAP_REASON_PRECEDENCE`, then, for one reason, in stage order. Each reason and stage is listed once. The first is the leading reason (`EvidenceStatus.leading_reason`); none is hidden behind it. |

Each `reasons` item has these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `reason` | string | One of the reasons in the table below. |
| `stage` | stage or null | The stage the reason holds for. `null` in a stage's own status. In a record's status, every reason names its stage, except `checks_postponed_until_after_the_deployment`, which holds for the record and names none. |
| `detail` | string | One plain sentence about what was found, 1 to 1,024 characters. |

The reasons, in the order of `GAP_REASON_PRECEDENCE`:

| `reason` | Holds when | `detail` |
| --- | --- | --- |
| `required_policy_evaluation_failed` | An evaluation ended in an evaluator error, even one another evaluator's verdict on the same assertion and subject outweighed. | `<n> of <evaluations> evaluations ended in an evaluator error`, or, when only outweighed errors hold, `evaluator errors outweighed by another evaluator's verdict on the same assertion: <count>` |
| `state_not_read` | The stage lists the `state_not_read` gap: the state after the apply was not read. | `the state after the apply was not read, so no outcome of the apply was held to it` |
| `expected_stage_not_reported` | A record only: an expected stage did not report, though a later expected stage did, such as an approval stage that never ran before the deployment. A stage the run has not reached yet is not listed. | `the <stage> stage did not report, though a later stage did` |
| `required_checks_not_evaluated` | The stage did not make every required check, whatever its verdict. The first that holds gives the detail. | `<n> of <m> required assertions have no evaluation` (fewer `subjects_per_assertion` entries than `assertions_required.value`); `<n> of <m> required checks were not evaluated` (the `not_evaluated` count of the stage's `evaluations`); `the list of evaluations was cut short` |
| `checks_postponed_until_after_the_deployment` | A record only: checks its plan stage postponed were not settled, since no `post_verify` stage has reported. | `1 check postponed until after the deployment was not settled`, or `<count> checks postponed until after the deployment were not settled` |
| `plan_not_complete` | The plan stage lists a `plan_incomplete` gap. | `the plan says it is incomplete` (`value: false`), or `the plan does not say it is complete` (the `not_reported_by_tool` marker) |
| `upstream_state_unavailable` | The stage lists `coverage.substituted_inputs`: it read placeholders for inputs it could not read. | `upstream inputs replaced with placeholders: <count>` |
| `plan_resources_excluded_for_their_identity` | The coverage lists identity gaps: plan resources left out of scope because their identity was redacted or cannot be named (`identity_redacted`, `identity_unnameable`). It does not change the verdict. | `1 plan resource was left out of scope for its identity`, or `<n> plan resources were left out of scope for their identity` |
| `provider_has_no_resource_kinds` | The coverage lists a `provider_has_no_resource_kinds` gap: resources in scope come from a provider with no list of resource kinds, so no kind-scoped check reaches them. It does not change the verdict. | `<count> plan <resource or resources> in scope from <sources> provider <source or sources> with no resource kinds a check can name`, with the sum of the gaps' counts and the number of gaps, such as `3 plan resources in scope from 2 provider sources with no resource kinds a check can name` |
| `provider_source_not_reviewed` | The coverage lists a `provider_source_not_reviewed` gap: resources in scope come from a source other than those the provider's kind table was reviewed against. It does not change the verdict. | `<count> plan <resource or resources> in scope from <sources> provider <source or sources> no reviewed kind table describes`, such as `1 plan resource in scope from 1 provider source no reviewed kind table describes` |
| `no_resource_in_scope_for_any_check` | No required assertion had a subject in scope: every `subjects_per_assertion` entry is 0. Listed only when none had one. | `no required assertion had a subject in scope` |
| `no_assertion_required` | The stage was required to evaluate no assertion: `assertions_required.value` is 0. | `the stage was required to evaluate no assertion` |

A record's evidence status lists every reason of every stage, each naming its stage, and the two reasons only a record
holds (`iltero_schemas.models.common.record_coverage.record_evidence_status`). For example, a record of a run Iltero
Platform opened whose `plan`, `post_deploy` and `post_verify` stages reported without its `pre_deploy` stage is
`has_gaps` with `expected_stage_not_reported` for `pre_deploy`. Every cause also stays in the stage's `coverage`: its
gaps, its substituted inputs and its counts.

A reader reads the verdict and the evidence status together. Only an evaluator error, a state not read and a required
check not made can change the verdict, and the evidence status lists them even when a failure makes the verdict
`not_met`. Every other reason leaves the verdict as the checks gave it: a stage that read placeholders can be `met`,
which is a verdict on the placeholder plan, not on the change, and its evidence lists `upstream_state_unavailable`. A
record whose evidence is `whole` can still be waiting for later stages (`all_expected_stages_reported` is `false`).

| Rule | Refused with |
| --- | --- |
| A verdict names a `reason` exactly when its `value` is `incomplete`, or `not_met` with every failure excepted: its `value` and `reason` are one row of `VERDICT_RANKING`. | "a verdict names its reason exactly when it is incomplete, or not_met with every failure excepted" |
| `failed_checks_excepted` is at most the `fail` count of `status_counts`. | "a stage counts no more failed checks as excepted than it has failed checks" |
| A stage that applies no served exceptions (`served_exceptions: null`) counts no failure as excepted. | "a stage that applies no served exceptions counts no failure as excepted" |
| A stage's `failed_checks_excepted` is what `iltero_schemas.models.common.verdicts.excepted_failure_count` gives for its events and its `excepted_failures`, an integrity check. | "does not count the failed checks the exceptions the stage names cover in full" at `stages.<stage>.coverage` |
| A verdict names a `stage` exactly when `computed_from` is `stage_precedence`. | "a verdict names its stage exactly when it was taken from a stage" |
| The evidence `has_gaps` exactly when `reasons` is not empty. | "the evidence has gaps exactly when the status lists a reason" |
| `reasons` follow `GAP_REASON_PRECEDENCE`. | "the reasons are in the order of GAP_REASON_PRECEDENCE" |
| Each reason is listed once per stage. | "each reason is listed once for each stage it holds for" |
| A stage's verdict is the one its counts give, an integrity check. | "is not the verdict the stage's counts give" at `stages.<stage>.verdict` |
| A stage's evidence status is the one its counts give, an integrity check. | "is not the status the stage's counts give" at `stages.<stage>.evidence_status` |
| The record's `coverage`, `verdict` and `evidence_status` are what `record_outcome` gives, an integrity check. | "is not the record's stages combined" at the field |
| `all_expected_stages_reported` is `true` exactly when the stages that reported are the expected stages. | "all_expected_stages_reported is true exactly when every expected stage has reported" |

### Each evaluator's own counts

A stage's `coverage.evaluator_status_counts` counts each evaluator's own results before they
[combine](#how-evaluators-combine), keyed by engine: `opa`, `checkov`, `trivy`, or `none` for evaluations no evaluator
ran, such as `no_subject_in_scope`, `evaluator_unavailable` and `no_scanner_report`. `none` is not an evaluator. Each
value names every status with a count, one per assertion and subject the evaluator evaluated, so the counts add up to
the stage's events (`events.count`), not to `evaluations`. A member of a scanner requirement that gave no report is
counted under its own name, as `not_evaluated` (`scanner_not_run`). An engine that gave no evaluation is not listed,
and a stage with no events has `{}`. The record's coverage sums each evaluator over the stages that name it.

- **Model:** `iltero_schemas.models.common.coverage.Coverage`
- **Function:** `iltero_schemas.models.common.stage_counts.evaluator_status_counts(events)` gives the counts for a
  stage's events. A writer uses it, and the integrity checks recompute the counts with it.

Read these counts with care:

- The verdict reads only `status_counts`. These counts decide nothing.
- An unmet scanner requirement cancels other evaluators' passes, so an evaluator's own passes can sit beside a combined
  `pass` count of 0 (see the example in [How evaluators combine](#how-evaluators-combine)).
- A scanner's counts are the results of its report as the stage kept it, not Iltero's own finding.
- In a stage whose list of evaluations was cut short (`truncated.value: true`), an evaluator that is not listed may
  still have run.
- The `not_evaluated` and `error` counts include the evaluations behind the stage's `evaluator_did_not_decide` gaps.
  Do not add the two together.

| Rule | Refused with |
| --- | --- |
| Each evaluator's counts name every status. | "each evaluator's status counts name every status: pass, fail, unknown, not_applicable, not_evaluated, error" |
| An evaluator is listed only when it gave an evaluation. | "an evaluator's status counts are listed only for an evaluator that gave an evaluation" |
| Each key is a known engine. | The key's type, with a message that contains "Input should be 'opa' or 'none'" |
| A stage's counts are what `evaluator_status_counts` gives for its events, an integrity check. | "does not count, for each evaluator, the statuses of the evaluations it gave" at `stages.<stage>.coverage` |
| The record's counts are each evaluator's summed over the stages that name it, an integrity check. | "is not the record's stages combined" at `coverage` |

### Evaluations from a scanner's results

A scanner, such as Checkov or Trivy, is a program of its own: the pipeline runs it, or the Iltero CLI runs it on the
runner (the report's `ran_by`). The plan stage of
an `iac_change` keeps, for each scanner report it was given, the report in the contract's kept form (see [The report a
stage keeps](#the-report-a-stage-keeps)), the [ScannerObservations](#scannerobservations) it read from it, and the plan
it evaluated, and it keeps a copy of each [scanner check mapping](#scannercheckmapping) it applied. For each assertion a
mapping maps that the stage evaluates, and each of that assertion's scanner checks entries whose tool's report the stage
kept, the stage gives every subject in scope one evaluation from that scanner's results, beside the assertion's own
evaluation when it has a rule. The stage's verdict for the assertion and subject [combines](#how-evaluators-combine)
them. The subjects in scope are the ones the stage's events name and, for an assertion that only scanners decide, every
managed resource of the plan of one of the target's resource types that the plan does not delete or forget and that the
stage's coverage does not exclude for its identity or as one that creates no object outside the tool
(`identity_redacted`, `identity_unnameable` or `makes_no_outside_object` in `coverage.subjects_in_scope.excluded`,
matched by `plan_index`; `iltero_schemas.models.iac.scanner_scope.plan_scope`). A
[deposed object](#deposed-objects-terraform) shares the address of the live resource that replaces it, so only the live
resource gives the paths the plan knows only after the deployment.

By default a scanner check mapping is a lookup table, never a requirement: a scanner whose report the stage was not
given adds no evaluation, and a check mapped nowhere is kept in the observations as evidence, never turned into a
verdict. An assertion that only scanners decide, for which no report the stage was given has mapped checks, is
`not_evaluated` with `no_scanner_report`.

A scanner requirement (`scanners.scanner_requirements`) makes a missing report a gap. Each member of a scanner
requirement whose report the stage was not given gives each subject its mapped checks cover, the same subjects in scope
as for a kept report, one evaluation: `not_evaluated` with `scanner_not_run`
(`iltero_schemas.models.iac.scanner_evaluator.SCANNER_NOT_RUN`), even when another member of its group met it. Its
evaluator names the scanner with `version: null`, its `provenance.input_digest` is `null`, it names no result address,
unknown path or failed check, all its `rule_ids` are undecided, and it names its `scanner_checks`. It is that member's
gap when its group [combines](#how-evaluators-combine). Beside a group another member met, it is an evaluation that
could not decide, like any other, listed as an `evaluator_did_not_decide` gap where the combined verdict does not
already count it.

#### The report a stage keeps

A stage keeps each scanner report in the contract's kept form: a new document that holds only the fields the tool's
reader reads, plus each check's title and severity and, for Checkov, the reason the scanned source gives for skipping
a check. `iltero_schemas.models.iac.scanner_reports.readers.kept_report(tool, report)` gives it, through the tool's
`kept_checkov` or `kept_trivy`, which `SCANNER_REPORT_READERS` registers beside the tool's reader. The kept form reads
into the same observations as the whole report. It keeps no field that holds the plan's values, file paths, source
lines, secrets or rendered source.

| Tool | Fields kept |
| --- | --- |
| `checkov` | For each framework (the report, or each entry of a list of them): `check_type`; of `summary`, only `checkov_version` and the counts `parsing_errors`, `passed`, `failed` and `skipped` (not `resource_count`); and, of `results`, only `passed_checks`, `failed_checks` and `skipped_checks`. For each of their results: `check_id`, `check_name`, `severity`, `resource_address`, `resource`, `check_result.result`, `check_result.evaluated_keys`, `check_result.suppress_comment` and `connected_node.resource_address`. A summary with no framework (see [ScannerObservations](#scannerobservations)) is kept as it is: its five counts and `checkov_version`. |
| `trivy` | `Trivy.Version`, and for each entry of `Results`: `Type`, and for each entry of its `Misconfigurations`: `ID`, `Title`, `Severity`, `Status` and `CauseMetadata.Resource`. |

A kept field holds its value only when the value has the kind the reader reads:

- A string or `null` is kept as written, and so is an integer for each count of a Checkov `summary` and a list of
  strings for `evaluated_keys`.
- A whole redaction marker (`iltero_schemas.models.common.redaction.RedactedMarker`, checked by `is_redaction_marker`)
  is kept as written, wherever it stands in place of a kept value, an object, a list or a name in `evaluated_keys`. A
  stage keeps a report in its kept form and then redacts it, so a kept and redacted report is its own kept form. The
  reader refuses most markers in place of an object or a list (see [Hidden objects, lists and
  counts](#hidden-objects-lists-and-counts)).
- A value the reader reads only for its shape, a list or Trivy's `Trivy` object, that is not of that shape is kept as
  `null` when it is `null`, and otherwise as `true` or `false`, its truth, never as text. These are each of Checkov's
  result lists, and Trivy's `Trivy`, `Results` and `Misconfigurations`, and a whole Trivy report that is not an
  object. An `evaluated_keys` that is not a list of strings and redaction markers is kept the same way.
- An object the reader reads that is `null` is kept as `null`. Any other value there that is not an object is kept as
  its truth, never as `null`, so the reader never reads it as absent. This holds for a list entry, a Checkov framework,
  `summary`, `results`, `check_result` or `connected_node`, and a Trivy `CauseMetadata`.
- Any other value is kept as its truth. The reader reads it the same way, and it holds none of the tool's text.
- A field the report leaves out stays out of the kept form.

The reader only counts the results of a Checkov framework whose `check_type` is the word for the configuration as
written (`terraform`), is neither text nor a redaction marker, or names no input a scanner checks entry reads, such as a
secrets or Dockerfile scan. Each such result keeps only its `check_result` and `connected_node`, each as written when it
is `null` or a redaction marker and as its truth when it is not an object. An object `check_result` keeps only its
`evaluated_keys`, as its truth; an object `connected_node` is kept as `{}`. A result that is not an object is kept as
`null` when it is `null` and as its truth otherwise. That is just enough for the kept framework to be counted, and read,
the same way as the one given. A framework whose `check_type` is a redaction marker is kept like one the reader reads,
since each of its results is counted as redacted or malformed by what it holds.

The evidence register entry of a kept report names, in `source`, the file the pipeline gave, whole: by its keyed digest
in a run the server opened, and by its name alone in a run the tool opened (see [Given file digests](#given-file-digests)).

#### How a scanner's results decide a subject

A result is about a resource only when its address names exactly one resource of the plan the stage evaluated. Each
tool writes addresses its own way, and the rule for each is exact, never a guess by name
(`iltero_schemas.models.iac.scanner_addresses`). Results are resolved against every managed resource instance of the
plan, whatever its action (`plan_resource_addresses`).

| Tool | Address it writes | Resolves when |
| --- | --- | --- |
| `checkov` | The plan's own address, such as `module.db.aws_db_instance.main`. | The plan has that address. |
| `trivy` | The resource's type and name without its instance key; inside a module, followed by `_` and the MD5 digest of the module path, such as `aws_db_instance.main_<MD5 of "module.db">`. | Exactly one resource of the plan is written that way. Resources made by `count` or `for_each` share one address, so a result about one of them is `ambiguous`. |

A result that resolves to no resource gives the reason: `not_in_plan`, `ambiguous`, or `no_address` when the tool
wrote none.

A result is about the subject when its plan address is the subject's own (`subject_match: exact_address`), or the
address of a resource whose configuration refers to the subject in the same module instance (`plan_configures`, such
as an S3 bucket's public access block, read from the plan's own configuration by
`iltero_schemas.models.iac.plan_relations.plan_configures`). Only results of the entry's `input_kind` count. For a
scanner version the entry's `tool_version_constraint` does not admit, every subject is `not_evaluated` with
`scanner_version_not_allowed`.

Next, the stage asks whether the report says anything about the entry's checks, for a report it read in full: no
`malformed_results`, no `redacted_results`, no `results_about_other_inputs`, no `tool_parsing_errors` and no
`results_not_listed`
([`ScannerObservations.read_in_full`](#scannerobservations)). A report the stage could not read in full falls to the
rows below, which give `unknown` with `scanner_report_incomplete`.

- For a tool that names a resource only when a check fails (`trivy`, `REPORTS_ONLY_FAILURES`), a report that holds no
  result, passed, failed or skipped, of any check the entry names, of the entry's `input_kind`, says nothing about any
  subject of the entry. Every subject is `not_evaluated` with `no_result_of_the_mapped_checks`
  (`iltero_schemas.models.iac.scanner_evaluator.NO_RESULT_OF_THE_MAPPED_CHECKS`). When this leaves Trivy's scanner
  requirement unmet, since no other member read the input, it cancels every pass and `not_applicable` beside it, so a
  check no other evaluator failed or left unknown is not evaluated, and the stage's evidence lists
  `required_checks_not_evaluated`. Trivy's silence about one subject
  therefore depends on the rest of the report: when it holds any result of the entry's checks, even a pass about no
  resource, the subject is `not_evaluated` with `tool_reports_only_failures`, which cancels nothing.
- For a tool that reports passes (`checkov`), a report read in full that holds no result at all (no `results` and no
  `written_configuration_results`, such as Checkov's summary with no framework) shows the tool checked nothing. Every
  subject is `not_evaluated` with `no_result_in_the_report`
  (`iltero_schemas.models.iac.scanner_evaluator.NO_RESULT_IN_THE_REPORT`), with all its checks undecided. When this
  leaves Checkov's scanner requirement unmet, it cancels every pass and `not_applicable` beside it, as for Trivy above;
  for a Checkov no group names, or whose group another member met, it cancels nothing, so another evaluator's pass
  stands and the stage lists an [`evaluator_did_not_decide` gap](#change-assurance-record-car) for `checkov` with
  `no_result_in_the_report`. A Checkov report that holds results about other resources leaves a subject it is silent
  about `unknown` with `not_reported_by_tool`. A Checkov report run with `--quiet` whose checks all passed lists no
  result but counts its passes, so it is not read in full: every subject is `unknown` with `scanner_report_incomplete`,
  not `no_result_in_the_report`. That reason is not a member's gap, so it cancels nothing, even for a Checkov a scanner
  requirement names: like any `unknown`, it keeps every other evaluator's pass from standing, and a required check it
  leaves `unknown` makes the stage `undecided`, not `incomplete`, unless another check makes it `not_met` or
  `incomplete`.

Otherwise the first row that holds gives the verdict (`iltero_schemas.models.iac.scanner_verdicts.scanner_verdicts`):

| Status | `status_reason` | When |
| --- | --- | --- |
| `fail` | none | A mapped check failed for the subject. |
| `unknown` | `scanner_result_unresolved` | A mapped check failed for an `ambiguous` address the tool writes for the subject: the failure may be about it. |
| `unknown` | `scanner_result_unresolved` | A mapped check failed for no resource of the plan at all: the tool wrote no address (`no_address`), or one the plan does not hold (`not_in_plan`). The failure may be about the subject, so neither a suppression nor a tool's silence explains it. |
| `not_evaluated` | `suppressed_in_source` | The scanned source asked the tool to skip a mapped check for the subject, and nothing else is left open: the stage read the whole report (no `malformed_results`, `redacted_results`, `results_about_other_inputs`, `tool_parsing_errors` or `results_not_listed`), no other result about the subject is a word that is not a decision, and every mapped check without a decision is suppressed too or, for a tool that names a resource only when a check fails (`trivy`), has no result. Otherwise the rows below decide. |
| `unknown` | `scanner_report_incomplete` | A mapped check gave a word that is not a decision for the subject. |
| `unknown` | `scanner_report_incomplete` | The report holds results the stage did not read: results with a malformed value (`malformed_results`), results whose only unread values are hidden text (`redacted_results`), or results about an input no scanner checks entry reads (`results_about_other_inputs`); or the tool says it could not parse files (`tool_parsing_errors`); or the tool's summary counts results the report does not list (`results_not_listed`, such as Checkov run with `--quiet`). This one reason covers all five; the report's counts say which applies. A result not read or an unparsed file may hide a failure; a result counted but not listed is about no resource the report names, so a subject with no listed failure may have passed, been skipped or not been checked. This holds for every tool, before the rows about a check with no result. A failure the report lists still fails its subject, by the first row. |
| `not_evaluated` | `tool_reports_only_failures` | A mapped check has no result for the subject, from a tool that names a resource only when a check fails (`trivy`), and the report holds at least one result of a mapped check. A pass of such a tool that names the subject's resource counts as no result for it. |
| `unknown` | `not_reported_by_tool` | A mapped check has no result for the subject, from a tool that reports passes. |
| `unknown` | `known_after_deploy` | Every mapped check passed, but a key a result read, or a path of the entry's `paths_read`, reaches a value the plan knows only after the deployment. |
| `unknown` | `scanner_result_unresolved` | Every mapped check passed, but a mapped check failed for an `ambiguous` address the tool writes only for other resources, or a passing result about two resources names a second one the stage could not find. |
| `pass` | none | Every mapped check passed for the subject. |

A tool's word is a decision only as `TOOL_DECISIONS` lists it, and a suppressed result is never one.

##### Trivy

Trivy 0.72.0 reads any JSON file with a `format_version` and a `terraform_version` as a plan (`{"Target": ".", "Type":
"terraformplan"}`), and the `terraform show -json` output of an applied state has both. Without
`--include-non-failures`, Trivy lists only failures, so a clean plan leaves no result even when Trivy checked every
resource: its evaluations under the shipped mapping (`ILT.SCANNER_CHECKS.STARTER`, whose Trivy checks are `AWS-0014`,
`AWS-0016`, `AWS-0080`, `AWS-0107` and `AWS-0180`) are then `no_result_of_the_mapped_checks`. With it, Trivy also lists
some checks as passed, about no resource, even when it read no resource: an empty plan and a state file each give the
same 51 such checks, such as `AWS-0019`, `AWS-0056`, `AWS-0123` and `AWS-0140`, and `AZU-` and `GCP-` checks, none of
them in the shipped mapping. No Trivy release up to 0.76.2 writes a passed check with the resource it passed: it writes
one pass per check per input file, about no resource, and a single failure of the check removes that pass. A Trivy pass,
even one that names a resource (an edited report, or a release that changed its output), never decides a subject. It
counts as a result of the entry's check, so the report is not `no_result_of_the_mapped_checks`, and it counts as no
result about the resource it names: a subject Trivy names no failure for is `not_evaluated` with
`tool_reports_only_failures`, with empty `result_addresses`, and a failure about it still fails it. An entry that names
one of those always-listed checks never gets `no_result_of_the_mapped_checks`, so for such an entry the rule shows
nothing about what Trivy read, and a scanner requirement of Trivy then leaves another evaluator's pass standing. For
the shipped mapping, a result of the entry's checks shows that Trivy read a plan with resources those checks cover,
not that it read this plan.

A scanner requirement of Trivy alone (`{"any_of": ["trivy"]}`) means a report from a version the entry allows was given,
holding results of the entry's checks. It never means Trivy passed each resource. Trivy's silence
(`tool_reports_only_failures`) is not a gap. For an assertion only scanners decide, such a group never gives a pass, so
`scanner_requirement_problems` lists the group for each such assertion (see [Change Assurance Record
(CAR)](#change-assurance-record-car)).

The contract reads only Trivy's JSON report (`trivy config --format json`): an object with `Trivy.Version` and a
`Results` list. It does not read SARIF, which writes passes as error-level results, or CycloneDX, which carries no
misconfigurations. Neither has a `Trivy` object, so `read_trivy` refuses both: "the trivy report names no version of
the tool".

#### What the record holds

The model refuses a record that breaks one of these rules
(`iltero_schemas.models.iac.scanner_results.check_scanner_results`):

| Rule | Refused with |
| --- | --- |
| The stage kept a report of the evaluation's scanner, unless the evaluation is `scanner_not_run`. | "the plan stage kept the trivy report an evaluation from trivy's results reads" |
| Only a member of one of the stage's scanner requirements that the stage kept no report of is `scanner_not_run`. | "only a member of a scanner requirement of the plan stage that kept no report of it is scanner_not_run" |
| The evaluation names that report's `report_digest` as its `input_digest`. | "an evaluation from trivy's results names as its input the trivy report the plan stage kept" |
| The evaluator's `version` is the report's `tool_version`. | "an evaluation from trivy's results names the version of trivy that wrote the report the plan stage kept" |
| In a stage where a scanner report names the `scanner_platform` it ran on, every report that names a platform and every policy evaluator's `limits.platform` name the same one (`iltero_schemas.models.common.stage_platform.check_one_platform_per_stage`). | "every scanner report and evaluation of the plan stage that names the platform it ran on names the same one" |
| The mapping named as shipped (`origin: shipped`), when the stage applies it, is the one this package ships, `iltero_schemas.scanner_check_mappings.SHIPPED_MAPPING`: the same `id`, `version`, `digest` (`SHIPPED_MAPPING_DIGEST`) and `assertions_mapped`. | "the plan stage's scanner check mapping named as shipped is the one this package ships" |
| A scanner verdict on an assertion from Iltero Platform's bundle (`assertion_source: server_bundle`) needs the served mapping among the stage's scanner check mappings. A reader with the kept files works out the entry that decided it from the stage's kept copy of that mapping. | "a scanner verdict on an assertion from the server's bundle comes from the scanner check mapping the server served" |
| A scanner verdict on an Iltero starter assertion (`assertion_source: contract_starter`) names a scanner checks entry of the shipped mapping (`SHIPPED_SCANNER_CHECKS`), and the shipped mapping maps that assertion (`SHIPPED_MAPPING_ASSERTIONS`). | "a scanner verdict on an Iltero starter assertion comes from a scanner checks entry in the mapping Iltero ships" |
| A scanner verdict on one of the project's own assertions needs a project's mapping among the stage's scanner check mappings, and names no scanner checks entry of the shipped mapping. | "a scanner verdict on one of the project's own assertions comes from a scanner checks entry in the project's own mapping" |

#### The check a reader runs

The scanner check mappings, the observations, the report, the plan, the assertion documents and the policy entries of
rules written by hand are files the record keeps, not part of the record, so the model cannot check them alone.
`iltero_schemas.models.iac.scanner_result_problems.scanner_evidence_problems(car, files)` does, on a record whose structure
holds; a reader calls it through [`kept_file_problems`](#checking-a-record-against-its-kept-files). `files` is a
`KeptFiles` (`iltero_schemas.models.common.kept_files`), each file as read from its JSON or YAML, except the exceptions
files, the evaluation inputs, the post-verify stage's resource identities document, the build tool's metadata file,
the served bundle tarballs and the files of an image build's vulnerability scans and raw index, which are given as
their bytes, unparsed, so the contract checks their digest and reads them one way for every reader:

| Field | Keyed by |
| --- | --- |
| `scanner_check_mappings` | The `copy_path` of each entry of the stage's `scanners.scanner_check_mappings`. |
| `observations` | Each report's `observations` path. |
| `reports` | Each report's `report_digest`. For an image build, the `digest` of the register entry of each kept report its [vulnerability scans](#vulnerability-scans) name (`report_evidence_ref`); for an image deploy, the `digest` of each kept report its accepted build [cites](#cited-vulnerability-scans); each value is the report's bytes. |
| `plans` | The digest of the plan as the stage kept it, redacted (`ScannerObservations.kept_plan_digest`, the digest of the one plan of the evidence register). |
| `assertions` | The digest of each assertion document (`AssertionRef.digest`), or for a rule written by hand in Rego, of its policy source entry (`digest_of(entry)`). |
| `local_exceptions` | The `digest` of each stage's `scanners.local_exceptions`; each value is the bytes of the stage's copy. Read by [`local_exception_problems`](#a-stage-that-applies-the-file). |
| `served_exceptions` | The `digest` of each stage's `served_exceptions`; each value is the bytes of the stage's copy. Read by [`served_exception_problems`](#checking-the-kept-copy). |
| `inputs` | The digest each evaluation names its input by (`provenance.input_digest`); each value is the bytes of the stage's copy. Read by [`kept_input_problems`](#checking-the-kept-evaluation-inputs). |
| `identities` | The `digest` of the register entry of the resource identities document the post-verify stage kept; each value is the bytes of the stage's copy. Read by [`post_verify_identities_problems`](#checking-the-kept-post-verify-identities). |
| `build_metadata` | The `digest` of the register entry of the build tool's metadata file an image build kept, the one its `build_commit.evidence_ref`, or else its tag's `read_from_evidence_ref`, names; each value is the file's bytes. Read by `kept_build_metadata_problems`. |
| `served_bundles` | The `digest` of the register entry of each served bundle tarball a stage kept; each value is the tarball's bytes. Read by [`served_bundle_problems`](#checking-the-kept-served-bundles). |
| `platform_manifests` | The `digest` of the register entry of each platform image's manifest an image build's scans name (`platform_manifest_evidence_ref`), or an image deploy's accepted build cites; each value is the manifest's bytes. Read by [`image_scan_problems`](#checking-the-scans-against-the-kept-files). |
| `package_counts` | The `digest` of the register entry of each package counts document an image build's Grype scans name (`package_counts_evidence_ref`), or an image deploy's accepted build cites; each value is the document's bytes. Read by `image_scan_problems` and `cited_scan_problems`. |
| `vulnerability_database_metadata` | The `digest` of the register entry of each Trivy database's kept metadata an image build's scans name (`metadata_evidence_ref`); each value is the document's bytes. Read by `image_scan_problems`. |
| `image_indexes` | The `digest` of the register entry of the raw index an image build names (`index_evidence_ref`); each value is the index's bytes. Read by `image_scan_problems`. |

For each stage that keeps `scanners`, it reads the copy of each scanner check mapping, then each report's observations,
rebuilt from the kept report and plan by the tool's reader, then every evaluation the mappings and those observations
give, and the `scanner_not_run` evaluation of each member of a scanner requirement that gave no report. When the stage
kept no report, it reads the subjects in scope from the redacted plan its `scanners.redacted_plan` names. It returns
`(where, what)` pairs. Among them:

| Where | What | Meaning |
| --- | --- | --- |
| `stages.<stage>.scanners.scanner_check_mappings.<n>` | "is not given", "is not a scanner check mapping", "does not name its copy's digest", "does not name the copy's id, version and number of assertions mapped", "is a project's mapping in Iltero's namespace, or one that decides an assertion of it" | The copy of the mapping at position `<n>` of the list, counted from 0, does not hold. Every copy that does not hold is listed, and no other problem of the stage. |
| `stages.<stage>.scanners` | "keeps no one plan its scanner reports can be read against" | The evidence register holds no entry at the path `scanners.redacted_plan` names. Reports are read against that entry only. |
| `stages.<stage>.scanners.reports.<index>` | "names observations that are not the ones its report and plan give", "does not count what its observations hold" (`results_read`, `malformed_results`, `redacted_results`, `results_about_other_inputs`, `written_configuration_results`, `tool_parsing_errors` or `results_not_listed`), and the other report problems | The observations, the report or the plan do not hold. The report's evaluations are not checked further. |
| `stages.<stage>.scanners.reports.<index>` | "names observations of another report" | The kept observations name another `tool`, `tool_version`, `ran_by`, `configuration_digest`, `report_digest` or `input_kinds` than the report entry. The report's evaluations are not checked further. |
| `stages.<stage>.scanners.reports.<index>` | "keeps more of its scanner's report than the contract keeps" | The kept report is not its own [kept form](#the-report-a-stage-keeps): the canonical bytes of what `kept_report` gives for it are not the report's. |
| `stages.<stage>.scanners.reports.<index>` | "does not count, for each reason, the redacted values the report the stage kept holds" | `redacted_values` is not what `redacted_value_counts` gives for the kept report. It is checked wherever the kept report is checked, after its kept form. |
| `stages.<stage>.coverage.subjects_in_scope.excluded.<n>` | "leaves out a resource for a reason the plan the stage kept does not give" | The plan does not say of the resource at the exclusion's `plan_index` what the exclusion says (`iltero_schemas.models.iac.scanner_scope.exclusion_holds`): the plan has no resource there; the exclusion's `id` is not the address the plan wrote there, when that address is text, or is not `null`, when it is not; or the exclusion's `reason` is not exactly the one the plan gives for that resource, with the types the stage's assertions name (see the order of reasons under `coverage.subjects_in_scope.excluded` in [Change Assurance Record (CAR)](#change-assurance-record-car)). Every exclusion is checked, against the plan the stage kept, for a stage that keeps a scanner report or names a scanner requirement and whose kept files give the document or policy entry of every rule it evaluated. |
| `stages.<stage>.coverage.subjects_in_scope.excluded` | "is not what the plan it counted leaves out" | Every exclusion holds, but the list is not the one `plan_exclusions` gives for the plan the stage kept and the types the stage's assertions name, for example because a resource the plan leaves out is missing. |
| `stages.<stage>.coverage.gaps` | "does not list the provider source gaps the plan it counted gives" | Every exclusion holds, but the stage's provider source gaps are not the ones `provider_source_gaps` gives for the plan the stage kept and the types the stage's assertions name (`iltero_schemas.models.iac.plan_coverage.plan_coverage_problems`). |
| `stages.<stage>.scanners` | "names in a scanner requirement a scanner that gave no report, but the plan it kept is not given" | The stage kept no report, a member of one of its scanner requirements gave none, and its plan is not among the files. |
| `stages.<stage>.scanners` | "keeps a checkov report that gives an evaluation the record lacks" | A subject in scope has no evaluation from that scanner. |
| `stages.<stage>.scanners` | "names trivy in a scanner requirement, and trivy's missing report gives an evaluation the record lacks" | A subject in scope has no `scanner_not_run` evaluation from a member of a scanner requirement that gave no report. |
| `stages.<stage>.scanners` | "maps an assertion at a stage it is not evaluated at" | A scanner checks entry's stage is not one of the assertion's stages. |
| `events.<index>.evaluation` | "is not the verdict its scanner's results give" | The status or reason differs from the verdict above. |
| `events.<index>.evaluation` | "is not evaluated although a kept report decides it" | A `no_scanner_report` evaluation where a kept report has mapped checks. |
| `events.<index>.evaluation` | "is no_scanner_report although its stage names trivy in a scanner requirement" | A `no_scanner_report` evaluation of an assertion to which a member of a scanner requirement that gave no report has mapped checks. |
| `events.<index>.provenance.evaluator` | "does not name the checks, resources and unknown paths its verdict rests on" | `result_addresses`, `unknown_paths`, `failed_rule_ids` or `undecided_rule_ids` differ. |
| `events.<index>.provenance.evaluator` | "names other checks, or another match, than its scanner checks entry" | `rule_ids` or `subject_match` differ from the entry's. |
| `events.<index>.provenance.scanner_checks` | "names no scanner checks entry of its stage's scanner check mappings", "names a scanner checks entry of another assertion", "names a scanner checks entry of another tool or stage", "names another scanner checks entry than its scanner check mappings give it" | The digest does not lead to the scanner checks entry, in any of the stage's scanner check mappings, that decides this assertion, tool and stage. |
| `events.<index>.assertion` | "names an assertion document that is not given" | No valid document with the event's digest, id and version was given, or for a rule written by hand, no policy entry with the event's digest, assertion id, version and stage. Listed for every event of the stage, whatever its result; the stage's exclusions and gaps are then not checked. |
| `events.<index>.assertion` | "is a rule written by hand, which no scanner check mapping maps" | A scanner check mapping maps the event's assertion, but the document the kept files give for it is the policy entry of a rule written by hand in Rego. Listed for each such event of the stage whose document is given. |

The vectors in `scanner_evidence/iac/local_run_scanned/` give the complete list of cases.

#### What these checks establish

Together, the record's rules, `scanner_evidence_problems` and `local_exception_problems` establish that each
evaluation from a scanner's results is the verdict the kept report, read against the kept plan, gives the subject
under the scanner checks entry its stage kept, that every subject in scope has one, and that each suppressed result
names the exception the kept exceptions file gives it. They do not establish:

- that the scanner ran, or that the kept report is what the scanner wrote: the record says who ran it (`ran_by`), and
  the writer redacts and keeps the report;
- that the Iltero CLI ran the scanner, or which program it ran: `ran_by` and the report's `scanner_digest`,
  `scanner_platform` and `outbound_network` are the record's own claim, and no reader verifies them. Like the OPA
  evaluator's pinned binary, they are at best claimed by the record. In a run the tool opened, `iltero_cli` claims no
  more than `pipeline`;
- that the scanner read the plan the record names: the report is the record's own claim. Under the shipped
  mapping, a Trivy report with a result of an entry's checks shows only that Trivy read some plan with resources those
  checks cover; for an entry that names a check Trivy lists whatever it read, it shows nothing (see
  [Trivy](#trivy));
- that the scanner version is genuine: it is the version the report states;
- that a Checkov report that checked nothing came from a plan that changes nothing: the summary does not say why
  nothing was checked, so it may come from a run set up wrongly;
- that every check ran: `results_not_listed` is Checkov's own count, and 0 shows only that every result its summary
  counts is listed. A check left out of the run by a command-line filter, such as `--skip-check`, is in neither the
  counts nor the lists;
- that the mapped checks of a scanner check mapping read from a file decide the assertion they are mapped to: such a
  mapping is the project's own word, not this package's;
- that anyone outside the project approved an exception: the exceptions file is the project's own word, naming who
  the project says approved each one;
- that an exception was in force when the scanner ran: it is judged at the stage's `reference_time`, which is only as
  trustworthy as its `source` (a [verification report](#verificationreport)'s `reference_time` property).

All of this is the writer's claim, whatever trust level a verifier assigns the record: a run statement does not
sign the scanners' reports.

### Checks postponed until after the deployment

A plan-stage check that read a value the plan knows only after the deployment is `unknown` with `known_after_deploy`.
The plan stage's `values_known_after_deployment` says what its gate does with such a check: `block` on it, or
`postpone` it (`iltero_schemas.models.iac.postponed_checks`). A postponed check is settled at `post_verify`, where the
same assertion is evaluated for the same subject over the resource's values after the apply, as Terraform's state
holds them, with `plan` naming the plan it was postponed from. Those values are the IaC tool's own knowledge after the
apply, not a reading of the cloud: a settled check never stands for a running state.

A check may be postponed only when its verdict at plan is unknown for that reason alone: the assertion's own rule,
which OPA runs, left a value of `resource.after` unsettled, its `when` guard settled, and every other evaluator of it
passed or left it unknown for the same reason. Its assertion has a rule, is about a resource at `plan`, and reads only
what a `post_verify` input about a resource holds (`postponable`).

Each `postponed_checks` item:

| Field | Type | Meaning |
| --- | --- | --- |
| `assertion` | object | The assertion's `id`, `version` and document `digest`. |
| `subject_key` | digest | The subject's key. |
| `path` | string | The path the rule could not settle, as the rule names it, such as `resource.after.storage_encrypted`: `resource.after.` and then letters, digits, `_`, `.` and `-`, at most 1,024 characters. |
| `plan_digest` | digest | The plan the check was evaluated over: the plan stage's checked content. |

The rules (`check_postponed_checks`):

| Rule | Refused with |
| --- | --- |
| The plan stage, and only it, names `values_known_after_deployment`. | "the plan stage, and only it, says what its gate does with a value known after deployment" |
| A stage lists `postponed_checks` exactly when it postpones. | "a stage lists postponed checks exactly when it postpones them" |
| Only the plan stage counts `checked_after_deployment` gaps. | "only the plan stage counts checks as checked_after_deployment" |
| The plan stage lists only checks it may postpone, each once. It may list fewer: a check left off the list stays `unknown` at plan and holds its gate. | "the plan stage lists, once each, only checks it may postpone" |
| A postponed check names the plan and path of the evaluation it postpones. | "a postponed check names the plan and the path of the evaluation it postpones" |
| A check is postponed only in a record that expects `post_verify`. | "a check is postponed only in a run that includes post-verify, which settles it" |
| The plan stage's `checked_after_deployment` gaps count its postponed checks. | "the plan stage counts its postponed checks as checked_after_deployment" |
| Each evaluation about a resource at `post_verify` (`settles_a_postponed_check`) settles one postponed check of the same assertion and subject, once, over the plan it was postponed from: the assertion's own rule, which OPA runs, decides it, or, when no evaluator could run, it is `not_evaluated` with no evaluator (`provenance.evaluator: null`). | "a resource evaluation at post-verify settles, once, a check the plan stage postponed" and "a postponed check is settled over the plan it was postponed from" |
| A record whose `post_verify` stage reported settles every postponed check. | "a record that reached post-verify settles every check its plan stage postponed" |
| A record with postponed checks and no `post_verify` stage has an evidence status that lists `checks_postponed_until_after_the_deployment`, with no stage (`open_postponed_checks` counts them), an integrity check. | "is not the record's stages combined" at `evidence_status` |
| Only `post_verify` keeps a `resource_redaction`, and it keeps one exactly when it settles a check. | "only the post-verify stage redacts values after the apply" and "the post-verify stage reports what it redacted of the values its settling checks read" |

The plan stage's verdict treats its postponed checks as decided later (see [Verdict and evidence
status](#verdict-and-evidence-status)): a postponed check does not make the stage `undecided`.
`postponed_check_problems(car, files)`, with a `KeptFiles`, checks the list against the files the plan stage kept; a
reader calls it through [`kept_file_problems`](#checking-a-record-against-its-kept-files). It lists, at
`stages.plan.postponed_checks.<index>`, each postponed check whose assertion document is not given ("names an assertion
document that is not given") or may not be postponed ("postpones a check whose condition reads what post-verify does
not hold"), and each whose path the kept plan does not leave unknown on the subject's resource ("postpones a check on a
value the plan it kept does not leave unknown"). It needs the one plan the evidence register keeps: without it, it
returns "names checks of a plan the record does not keep" at `stages.plan.postponed_checks`.

### Checking the kept evaluation inputs

An evaluation input is the [AssuranceContext](#assurancecontext) the policy evaluator read for one evaluation. Each
stage keeps every input it evaluated, and each evaluation names its input by `provenance.input_digest`. The model does
not read the inputs. `kept_input_problems(car, inputs)` (`iltero_schemas.models.common.kept_inputs`) does: `inputs`
holds the bytes of each kept input, unparsed, keyed by its digest (`KeptFiles.inputs`). A reader of an `iac_change`
record calls it through [`kept_file_problems`](#checking-a-record-against-its-kept-files). A reader of an
`image_build` or `image_deploy` record calls it directly with the inputs its stages kept, as well as
`iltero_schemas.models.common.stages.integrity_problems`.

For every evaluation that names an input and is not a scanner's (`provenance.scanner_checks` is `null`), it checks that
the input (the first five in `iltero_schemas.models.common.kept_input_reader.read_kept_input`):

- is at most 16 MiB (`MAX_INPUT_BYTES`, 16,777,216 bytes), checked before its digest;
- is kept: given by its digest, and its bytes have that digest;
- nests at most 64 deep (`MAX_JSON_DEPTH`), checked on its bytes before they are parsed; a deeper one is not an input;
- is canonical JSON;
- is a valid `AssuranceContext`;
- is about the record's environment: its `organization_scope.environment` equals the record's `subject.environment`,
  the same name, `production` value and `allowed_pipeline_definitions`, or `null` for both;
- is about the record's change: where the input's `change` carries a `digest`, it is the record's `change.digest`;
- carries the apply job's details its stage kept: where the input carries `apply_job_details`, its `apply_job_details` and
  `approvals` equal the stage's `apply_job_details` and `approvals`;
- carries the commit review its stage kept: where the input carries a `commit_review`, it equals the stage's
  `commit_review`;
- names the files the record keeps redacted, or never keeps, in the form of who opened the record's run: the apply
  log's digest in its `deployment`, and the two readings' digests in its `drift_check`, are keyed in a record of a run
  the server opened and `null` in one the tool opened (see [Given file digests](#given-file-digests));
- names the state in the form of who opened the record's run: the state's digest in its `deployment` is keyed in a
  record of a run the server opened, and the digest of the redacted state in one the tool opened (see
  [State digests](#state-digests));
- is about the record's deployment: where the input carries a `deployment`, it equals the record's
  `change.deployment`;
- is about the drift check the post-verify stage counts: where the input carries a `drift_check`, its digest
  (`iltero_schemas.canonical.digest_of`) is the post-verify stage's `coverage.subjects_in_scope.source_digest`;
- names only reports the record's build names: each `tests` item matches a `change.reports` entry by `file_digest`, the
  `source.digest` of that entry's file, and by `format` and `image_digest`.

It reads each distinct input once, and returns one `(where, what)` pair at `events.<index>.provenance.input_digest`
for each evaluation whose input fails a check, with the message of the first check it fails:

| What | Constant |
| --- | --- |
| "names an evaluation input larger than an input may be (16777216 bytes)" | `INPUT_TOO_LARGE` |
| "names an evaluation input the stage did not keep, or one whose bytes have another digest" | `INPUT_NOT_GIVEN` |
| "names an evaluation input not kept as canonical JSON" | `INPUT_NOT_CANONICAL` |
| "names a kept file that is not an evaluation input" | `NOT_AN_INPUT` |
| "names an evaluation input about another environment than the record's" | `ANOTHER_ENVIRONMENT` |
| "names an evaluation input about another change than the record's" | `ANOTHER_CHANGE` |
| "names an evaluation input whose apply job's details or approvals are not the ones its stage kept" | `ANOTHER_APPLY_JOB` |
| "names an evaluation input whose commit review is not the one its stage kept" | `ANOTHER_COMMIT_REVIEW` |
| "names an evaluation input whose digests of files the record keeps redacted, or never keeps, do not have the form of who opened the run" | `GIVEN_FILE_DIGESTS_OF_ANOTHER_RUN` |
| "names an evaluation input whose state digest does not have the form of who opened the run" | `STATE_DIGEST_OF_ANOTHER_RUN` |
| "names an evaluation input about another deployment than the record's" | `ANOTHER_DEPLOYMENT` |
| "names an evaluation input whose drift check is not the one the post-verify stage counts" | `ANOTHER_DRIFT_CHECK` |
| "names an evaluation input whose re-plan check is not the record's" (a `pre_deploy` input whose `replan_check` is not `change.replan_check`) | `ANOTHER_REPLAN_CHECK` |
| "names an evaluation input that names a test report the record's build does not name" | `REPORT_NOT_KEPT` |
| "names an evaluation input that does not hold every part a pre-deploy stage is given" (a `pre_deploy` input) | `PRE_DEPLOY_INPUT_LACKS_A_GIVEN_PART` |

It also returns problems of the stage rather than of one evaluation, at `stages.pre_deploy.redaction.input.digest`, when
the pre-deploy stage kept a readable input (see the stage redaction report above):

| What | Constant |
| --- | --- |
| "the pre-deploy stage's evaluation inputs do not all hold the same given parts" | `PRE_DEPLOY_INPUTS_HOLD_DIFFERENT_GIVEN_PARTS` |
| "the pre-deploy stage's redaction report names a digest that is not the digest of the given parts its evaluation inputs hold" (given only when the inputs agree) | `PRE_DEPLOY_GIVEN_PARTS_DIGEST_NOT_OF_THE_INPUTS` |

For example, a record of a run Iltero Platform opened whose `subject.environment` is
`{"name": "production", "production": false}` fails `ANOTHER_ENVIRONMENT` at every evaluation whose kept input holds
`{"name": "production", "production": true}`.

### Checking the kept post-verify identities

After the deployment, the post-verify stage of an `iac_change` record reads the deployment's resources back with a
refresh-only plan, the drift check's second reading. It may keep the [resource identities](#resourceidentities) it read
from that plan beside the record. It keeps them only as the evidence register entry named
`post_verify/resource-identities.json` (its `ref_id`, `POST_VERIFY_IDENTITIES_REF_ID`), wherever that entry's path is,
and only a record whose post-verify stage has reported holds an entry of that name. The model refuses any other record
that holds one (`check_post_verify_identities_entry`): "only a record whose post-verify stage has reported keeps a file
where that stage keeps its resource identities". The record never keeps the refresh-only plan, so the document names
the state it read by a [state digest](#state-digests): in a record of a run Iltero Platform opened, the keyed digest of
the plan's bytes; in a record of a run the tool opened, the digest of the plan's `prior_state`, the state the plan read,
as the record's redaction policy leaves it. The model does not read the document.
`post_verify_identities_problems(car, change, files)` (`iltero_schemas.models.iac.post_verify_identities`) does,
with the document's bytes, unparsed, keyed by its register entry's digest (`KeptFiles.identities`). A reader calls it
through [`kept_file_problems`](#checking-a-record-against-its-kept-files). A record whose register holds no such entry
has no problem here.

It checks that the document:

- is kept: given by its register entry's digest, and its bytes have that digest;
- is a JSON document that reads as a valid `ResourceIdentities`;
- is about the record's unit: its `unit` is the record's `unit`;
- was read from a refresh-only plan: `sources.read_from` is `refresh_plan`;
- names no applied plan: `sources.plan` is `null`;
- was read by the tool that applied the deployment: `sources.state.tool` is the record's
  `change.deployment.apply.source.tool`;
- names the state it read in the form of who opened the record's run: `sources.state.digest` is not keyed in a record
  of a run the tool opened, and keyed in one Iltero Platform opened. In a record of a run the tool opened, nothing
  compares `sources.state.digest` with the record: the record keeps neither the refresh-only plan nor a digest of
  either reading;
- in a record of a run Iltero Platform opened, names the drift check's second reading: `sources.state.digest` equals
  `change.drift_check.second_reading_digest`.

It returns one `(where, what)` pair at `evidence_refs.<index>`, the document's register entry, for each check the
document fails. A document that is not given or cannot be read is not checked further, and the second reading is
compared only when the digest has the run's form:

| What | Constant |
| --- | --- |
| "is the post-verify stage's resource identities document, and the files given do not hold it with the digest the entry names" | `IDENTITIES_NOT_GIVEN` |
| "is the post-verify stage's resource identities document, and it is not a resource identities document the contract can read" | `IDENTITIES_NOT_READABLE` |
| "is the post-verify stage's resource identities document, and it is about a unit other than the record's" | `ANOTHER_UNIT` |
| "is the post-verify stage's resource identities document, and it does not say it was read from a refresh-only plan" | `NOT_READ_FROM_A_REFRESH_ONLY_PLAN` |
| "is the post-verify stage's resource identities document, and it names an applied plan, which identities read from a refresh-only plan never name" | `APPLIED_PLAN_NAMED` |
| "is the post-verify stage's resource identities document, and it names a tool other than the one that applied the deployment" | `ANOTHER_TOOL` |
| "is the post-verify stage's resource identities document, and it names the state it read by a keyed digest, where a record of a run the tool opened names it by the digest of the state as its redaction policy leaves it" | `STATE_NAMED_BY_A_KEYED_DIGEST_IN_A_TOOL_RUN` |
| "is the post-verify stage's resource identities document, and it does not name the refresh-only plan it was read from by its keyed digest, as a record of a run the server opened does" | `REFRESH_ONLY_PLAN_NOT_NAMED_BY_A_KEYED_DIGEST` |
| "is the post-verify stage's resource identities document, and the refresh-only plan it names is not the drift check's second reading" | `NOT_THE_SECOND_READING` |

### Checking the kept served bundles

A stage that ran over the bundle Iltero Platform served (`execution.bundle.kind: server`) keeps the bundle's tarball as
an entry of the evidence register. A reader finds the entry by the stage's `execution.bundle.tarball_digest`, taking the
stage's own entry, named `<stage>/bundle.tar.gz` (`SERVED_BUNDLE_REF_ID`), first when stages share one tarball; that
entry, when the register holds one, names the stage's tarball. No check reads the entry's path.
`served_bundle_results(car, bundles, keys, verify)` (`iltero_schemas.models.common.kept_bundles`) checks it, for a
record of any change type, given:

- the kept tarballs, by their register entry's digest (`KeptFiles.served_bundles`);
- the trust set `keys`: `iltero_schemas.trust.SIGNING_KEYS` for a real reader, or the set
  [`trusted_keys`](#combining-the-operators-keys-with-ilteros) gives with an operator trust file; the conformance
  vectors use their development keys, `iltero_schemas.vectors.vector_signing_keys.vector_signing_keys()`, which no
  shipped trust set holds;
- `verify`, the reader's signature check (`iltero_schemas.trust.SignatureCheck`): called with a key's
  SubjectPublicKeyInfo DER bytes, the signed bytes and the raw 64-byte `r‖s` signature, it returns whether the ES256
  signature verifies. This package holds no cryptography, so the reader supplies it, for example over the Python
  `cryptography` library.

It reads each tarball back with [`read_signed_bundle`](#reading-a-pinned-bundle-back), under the key the stage names. A
tarball it refuses is a problem, never an error. It returns a `ServedBundleResults`: its `problems`, and
`verified_stages`, the stages whose bundle read back under a key the trust set holds and has not revoked, with its
signature verified, its content and allowlist digests the stage's, and every module its events ran held. A reader calls
`served_bundle_problems(car, bundles, keys, verify)`, its problems alone, through
[`kept_file_problems`](#checking-a-record-against-its-kept-files), which takes the same `keys` and `verify`.

It checks that:

- each stage that ran over the served bundle keeps its tarball as an entry with the stage's
  `execution.bundle.tarball_digest`, and the tarball is given with that digest;
- the tarball reads back under the stage's `key_id`: the trust set holds that key, for signing check definitions, the
  tarball holds its manifest, signatures file and assertion modules only, the manifest's revision is the digest of its
  metadata, and the signed bytes cover exactly its files under that key;
- the key is not revoked (`SigningKey.can_verify`), the signature verifies under it (`verify`), and the content digest
  and the allowlist digest (`execution.bundle.capabilities_digest`) the stage names are the ones the signed manifest
  gives (its `revision`, and `metadata.iltero.capabilities_digest`);
- each event that ran over a served bundle (`provenance.bundle.kind: server`) names its stage's: the same
  `tarball_digest`, `content_digest` and `key_id`, in a stage that ran over a served bundle;
- each such event's assertion is a module of the stage's kept tarball (`<id>.rego`), whose digest is the event's
  `provenance.compiled_digest`. The event model requires an event of a built-in assertion that the policy engine
  evaluated to name its compiled digest; any event here that names none is listed, since no module digest matches it.

It returns one `(where, what)` pair for each check that fails. A tarball that is not kept, not given or not read back
is not checked further:

| Where | What | Constant |
| --- | --- | --- |
| `evidence_refs.<index>` | "is the stage's served bundle entry, and its digest is not the tarball digest the stage names" (the entry named `<stage>/bundle.tar.gz`) | `ANOTHER_TARBALL` |
| `stages.<stage>.execution.bundle` | "names a served bundle, and the evidence register holds no entry with the digest of its tarball" | `BUNDLE_NOT_IN_THE_REGISTER` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the files given do not hold it with the digest the entry names" | `TARBALL_NOT_GIVEN` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the trust set given holds no key with the id the stage names" | `KEY_NOT_IN_THE_TRUST_SET` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the key the stage names is not for signing assertion bundles" | `KEY_OF_ANOTHER_PURPOSE` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the revision its manifest names is not the digest of its metadata" | `REVISION_NOT_THE_METADATA` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the key the stage names is revoked" | `KEY_REVOKED` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and its signature does not verify under the key the stage names" | `SIGNATURE_NOT_VALID` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the content digest the stage names is not the one its signed manifest gives" | `ANOTHER_CONTENT_DIGEST` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the allowlist digest the stage names is not the one its signed manifest gives" | `ANOTHER_CAPABILITIES_DIGEST` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and the bytes it signed do not cover exactly its files under the key the stage names" | `SIGNATURE_NOT_COVERING_THE_FILES` |
| `evidence_refs.<index>` | "is the stage's served bundle tarball, and it is not a bundle tarball the contract can read" (any other refusal of the bundle reader) | `TARBALL_NOT_READABLE` |
| `events.<index>.provenance.bundle` | "is not the served bundle the stage ran over" | `ANOTHER_BUNDLE` |
| `events.<index>.assertion.id` | "names an assertion that has no module in the stage's kept bundle" | `MODULE_NOT_IN_THE_BUNDLE` |
| `events.<index>.provenance.compiled_digest` | "is not the digest of the module the stage's kept bundle holds for the event's assertion" | `ANOTHER_MODULE` |

### Checking a record against its kept files

The model checks a record's structure and, unless `SKIP_INTEGRITY_CHECKS` is set, every value it can recompute from
the record alone. The rest of what a record claims rests on the files its stages kept.
`kept_file_problems(car, files, keys, verify)` (`iltero_schemas.change_types.common.kept_file_problems`) makes every
check a reader makes of a record of any change type, given its kept files, the trust set `keys` its served bundles are
read back under and the reader's signature check `verify` (see [Checking the kept served
bundles](#checking-the-kept-served-bundles)), and returns the `(where, what)` pairs of each, in this order. The plan
digest check, the post-verify identities check and the re-plan recount run for an `iac_change` record only, and the
build metadata check for an `image_build` record only:

| Function | What it works out again |
| --- | --- |
| `iltero_schemas.models.common.stages.integrity_problems(car)` | Every value the record can recompute from itself, such as its digests, counts, verdicts and evidence statuses. |
| `ACTIVITIES[car.change.activity].kept_scanner_report_problems(car, files)` | What the record says of the scanner reports its stages kept, as its [activity](#change-types-and-activities) checks them: for an `iac_change` record, each scanner verdict (`iltero_schemas.models.iac.scanner_result_problems.scanner_evidence_problems`, see [The check a reader runs](#the-check-a-reader-runs)); for an `image_build` record, its vulnerability scans (`iltero_schemas.change_types.image.vulnerability_scan_problems.image_scan_problems`, see [Checking the scans against the kept files](#checking-the-scans-against-the-kept-files)); for an `image_deploy` record, the scans its accepted build cites (`iltero_schemas.change_types.image.cited_scan_problems.cited_scan_problems`, see [Cited vulnerability scans](#cited-vulnerability-scans)). |
| `iltero_schemas.models.iac.exception_evidence.local_exception_problems(car, files)` | Each project exception a suppressed result names (see [A stage that applies the file](#a-stage-that-applies-the-file)). |
| `iltero_schemas.models.iac.exception_evidence.served_exception_problems(car, files)` | The failed results the exceptions Iltero Platform served cover (see [Checking the kept copy](#checking-the-kept-copy)). |
| `iltero_schemas.models.iac.postponed_checks.postponed_check_problems(car, files)` | The checks the plan stage postponed (see [Checks postponed until after the deployment](#checks-postponed-until-after-the-deployment)). |
| `iltero_schemas.models.common.kept_inputs.kept_input_problems(car, files.inputs)` | Each evaluation input, against the record's environment and change (see [Checking the kept evaluation inputs](#checking-the-kept-evaluation-inputs)). |
| `iltero_schemas.models.iac.plan_digests.kept_plan_digest_problems(car, change, files)` | In a record of a change made with an IaC tool, of a run the tool opened, the evaluated plan's and the applied plan's digests, against the redacted plans the record keeps (see [Plan digests](#plan-digests)). |
| `iltero_schemas.models.iac.post_verify_identities.post_verify_identities_problems(car, change, files)` | In a record of a change made with an IaC tool, the resource identities document the post-verify stage kept, against the run and its drift check (see [Checking the kept post-verify identities](#checking-the-kept-post-verify-identities)). |
| `iltero_schemas.models.iac.replan_recount.replan_recount_problems(car, change, files)` | In a record of a change made with an IaC tool, the evaluated side of its re-plan check, against the redacted plan the plan stage kept (see [Recounting the re-plan check](#recounting-the-re-plan-check)). |
| `iltero_schemas.models.common.kept_bundles.served_bundle_problems(car, files.served_bundles, keys, verify)` | The served bundle each stage kept, against the trust set, its signature, the stage and its events (see [Checking the kept served bundles](#checking-the-kept-served-bundles)). |
| `iltero_schemas.change_types.image.kept_build_metadata.kept_build_metadata_problems(car, build, files)` | In an image build record, the build tool's metadata file it kept, against the image, the tag and the build commit (see [The build's commit](#the-builds-commit)). |
| `iltero_schemas.redaction.iac.sent_documents.kept_document_redaction_problems(car, files)` | Each document a stage sends with its record, against the record's redaction policy (see [Checking a redacted document](#checking-a-redacted-document)). |

Every reader of a record calls it, on a record whose structure holds
(`iltero_schemas.models.common.stages.check_structure`), read with or without `SKIP_INTEGRITY_CHECKS`, with the
[`KeptFiles`](#the-check-a-reader-runs) its stages kept, its trust set and its signature check. It must not trust the
record while the list holds any problem. An empty list means every check a reader can make holds, a verdict whose every
failure is excepted and the signature of each kept served bundle included. What only
Iltero Platform confirms, such as whether a kept copy is what it served, stays unchecked (see
[What checking offline establishes](#what-checking-offline-establishes)).

`iltero_schemas.models.iac.scanner_event_digests.scanner_event_digests(car, files, stage)` gives the scanner verdicts
one stage decided from files that hold, by event digest. It decides only `stage`, from the files that stage kept: it
returns the problems of `scanner_evidence_problems` and `served_exception_problems` for that stage alone (each takes an
optional `only` stage), and, only when there is none, a `frozenset` of the [`event_digest`](#assuranceevent) of each
event of the stage a scanner decided. Problems in other stages do not affect it. When the stage has any problem it gives
no digest at all, so no scanner verdict of a stage whose files do not hold can be matched. A digest names an event's
content only, not its run: a reader matches it only against events of the same run, unit, stage and attempt as the
record, and counts each digest once. Exceptions from a project's own files are not checked here, since a record of a run
Iltero Platform opened names none. Call it on a record whose structure holds.

### Redaction policy

Redaction hides credentials and other sensitive values in everything a record keeps, such as a plan, a scanner report
or an evaluation input, before the record keeps it. A redaction policy is the set of rules that decides what is
hidden. Each hidden value becomes a [redaction marker](#assurancecontext) that says why it was hidden and what type it
had, so an assertion that reads it is `unknown` rather than silently false. The record writes the policy out in
`redaction_policy` (`iltero_schemas.models.common.redaction.RedactionPolicyDocument`), so a reader rebuilds it and its
digest:

```json
{
  "id": "iltero.redaction",
  "version": "1",
  "additional_paths": ["tags.owner"],
  "exempt_paths": [{"path": "ingress[*].cidr_blocks", "reason": "The network checks read the allowed ranges."}]
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | identifier | `iltero.redaction` (`iltero_schemas.redaction.common.policy.POLICY_ID`). |
| `version` | identifier | `1` (`POLICY_VERSION`): the version of the policy's rules and of `redact`, the function that applies them. |
| `additional_paths` | list | The paths the project hides beyond the built-in rules, each a configured path (see below). At most 64 (`MAX_POLICY_PATHS`), in Unicode code point order, each once. |
| `exempt_paths` | list | The paths the project keeps (`ExemptPathRule`): `path`, a configured path, and `reason`, the project configuration's own words: one line of plain text, 1 to 1024 characters. At most 64, in code point order of their `path`, each path once. |

A configured path names an attribute of a resource, such as `tags.owner` or `ingress[*].cidr_blocks`: names of letters,
digits, `_` and `-`, joined by dots, each optionally followed by `[*]` (any list index) or `[n]` (index `n`), at most
256 characters (`MAX_POLICY_PATH_LENGTH`, `CONFIGURED_PATH_PATTERN`). It applies under each anchor: a path where a
tool's output starts a resource's values, such as a resource's values before and after the change in a plan, or a
value the tool declared sensitive whole, such as a sensitive output's or root variable's value. It matches
a value whose path from the anchor has exactly its steps, and applies nowhere else, such as a plan's configuration
block.

The built-in policy (`iltero_schemas.redaction.common.policy.BUILT_IN_REDACTION_POLICY`) is the rules with no
additional and no exempt path. A project's policy is the built-in policy with its own paths.

The policy's digest is the digest of its whole rule set: every word list, pattern and number its rules read, and its
additional and exempt paths (`RedactionPolicy.as_dict()`, `RedactionPolicy.digest`). The record's `redaction_policy`
holds only the paths; the contract supplies the rest for the record's `version`. Two policies with the same paths have
the same digest, whatever order the project's configuration wrote them in.

| Rule | Refused with |
| --- | --- |
| The record names the policy this contract defines: `id` `iltero.redaction`, `version` `1`. | "the record names a redaction policy this contract does not define: it defines iltero.redaction version 1" |
| Each list is in code point order, each path once. | "the record's redaction policy lists each additional and each exempt path once, in order" |
| Every stage's report and every redacted evidence file names the rebuilt policy's `id`, `version` and `digest`. | "every stage and every redacted evidence file name the redaction policy the record writes out, by its digest" |
| A record of a run Iltero Platform opened (`run.opened_by: server`) exempts no path. | "a record of a run the server opened exempts no path from its redaction policy" |

A record of a run Iltero Platform opened therefore names a policy that holds at least the built-in rules. The
additional paths are the ones the pipeline wrote.

`iltero_schemas.redaction.common.policy` gives the policy in code:

| Name | What it does |
| --- | --- |
| `RedactionPolicy(additional_paths, exempt_paths)` | A policy. It sorts both lists into code point order, and raises `ValueError` when a path is named twice ("a redaction policy names each additional and each exempt path once") or past the limits above. |
| `policy_from_document(document)` | Rebuilds the policy a record writes out, with the first two refusals above. |
| `RedactionPolicy.document()` | The policy as a record writes it out. |
| `RedactionPolicy.identity()` | The `id`, `version` and `digest` a stage's report and an evidence file name. |
| `RedactionPolicy.exempt_reason(path)` | The reason of the first exempt path, in code point order, that matches a path from where a resource's values start, or `None`. |
| `RedactionPolicy.also_exempting(paths)` | The policy with more exempt paths. A build tool uses it when it checks a file it keeps as the pipeline gave it, to let through one list: the ids of the build's secrets, in its own metadata file, or at `predicate.invocation.parameters.secrets` in the decoded statement of the build's attestation when that statement says it is SLSA (Supply-chain Levels for Software Artifacts) provenance 0.2 (`predicateType` `https://slsa.dev/provenance/v0.2`) written by BuildKit (`predicate.buildType` `https://mobyproject.org/buildkit@v1`). The list holds at most 64 entries, each only an `id` of 1 to 128 letters, digits, `_`, `.` or `-` that starts with a letter or digit, and an optional boolean `optional`, and the tool still checks each id like any other value. The tool adds these paths only when the project's policy neither exempts the list's path nor hides it or anything inside it, since an exempt path is applied before a hidden one. Those paths hide nothing, so they are never part of the policy a record names, and no reader redacts the kept file again or looks in it for values to hide. Statements of SLSA provenance 1.0 get no such allowance. |

`iltero_schemas.redaction.common.apply.redact(tree, marks, policy, *, subject, anchors, known_sensitive)` applies a
policy to a tree and returns a copy of it with its report (`Redacted`); the tree itself is not changed. `marks` are
what the tool itself says about a value (`iltero_schemas.redaction.common.marks.Mark`): that it is sensitive, or known
only after the deployment. `anchors` are the paths where each resource's values start. `known_sensitive` are strings
the tool marked sensitive elsewhere in its output. For a Terraform or OpenTofu plan,
`iltero_schemas.redaction.iac.terraform.plan_marks_and_anchors(plan)` reads the marks and anchors from the plan
itself (see [Terraform marks and anchors](#terraform-marks-and-anchors)).

#### Redaction reasons

A hidden value's reason is one of nine (`iltero_schemas.models.common.redaction.RedactionReason`). The first five are
the tool's own marks (`SensitiveMarkReason`); the last four are the policy's rules (`PolicyRuleReason`).

| Reason | The value |
| --- | --- |
| `declared_sensitive` | The tool declared it sensitive. |
| `provider_configuration` | A setting of a provider's configuration, hidden whatever it looks like. |
| `provisioner_configuration` | A provisioner's settings, hidden whatever they look like. |
| `unplanned_configuration` | The configuration of a resource with no instance in the plan, which has no flags to say which of its values are sensitive. |
| `field_not_read` | A field the reading of a workload does not use, which can hold a container's environment values, its arguments, or text another tool or the container wrote. |
| `sensitive_value_reuse` | A string that equals or holds a string of at least 8 characters (`REUSE_MIN_CHARS`) the tool declared sensitive. Providers copy values, such as a sensitive tag into `tags_all`, without copying the mark. |
| `configured_path` | A value at one of the policy's additional paths. |
| `deny_key` | A value whose key, or the name written beside it, looks like a credential's, or text that assigns one, such as `DB_PASSWORD=...`. |
| `value_shape` | A string with a credential's shape, whatever its key. |

#### The order the rules apply in

`redact` reads the tree from its root. At each value, the first rule that applies decides, and a hidden object or list
is replaced whole:

| Order | When | What redaction does |
| --- | --- | --- |
| 1 | The value is a whole redaction marker or `known_after_deploy` marker. | Keeps it as it is, and never looks inside it. An object that only resembles a marker is read like any other. |
| 2 | The tool marks the value as known only after the deployment. | Writes the `known_after_deploy` marker and lists the path in `unknown`, adding the marker where the tree leaves the value out. A sensitive mark at the same path is still listed in `redacted`. |
| 3 | The tool marks the value as sensitive. | Hides it, with the mark's reason. |
| 4 | The value is a string that holds a string the tool declared sensitive. | Hides it: `sensitive_value_reuse`. |
| 5 | The value sits at an exempt path. | Keeps it and lists the path in `exempted`, with the reason of the first matching exempt path in code point order. The rules below do not apply to it; the values inside an exempted object or list still go through every rule. |
| 6 | The value sits at an additional path. | Hides it: `configured_path`. |
| 7 | Its key, or a name written beside it, looks like a credential's, and the value is a string or holds one; or it is a string that holds `NAME=...` where `NAME` looks like a credential's key. | Hides it: `deny_key`. A number, a boolean or `null` under such a key is kept. |
| 8 | The value is a string with a credential's shape. | Hides it: `value_shape`. |

Nothing a project configures overrides the tool's marks or the reuse of a marked value. When a parent is hidden, the
tool's marks on values inside it are still listed in `redacted`, each with its own reason.

A key looks like a credential's when its words hold a credential word (`password`, `secret`, `token` and the others in
`CREDENTIAL_WORDS`), end in `key` after a word that says whose key it is (`access_key`, `api_key`), or hold `key`
before a word that says how it is written (`key_pem`). A key is split into words at separators and where a lowercase
letter or digit meets an uppercase one; each word is lowercased, loses a trailing number and is made singular. A key
whose last word names something about a credential is not one: `password_length`, `secret_arn`, `token_ttl`
(`IDENTIFIER_WORDS`). A name written beside a value is the name in an object such as
`{"name": "DB_PASSWORD", "value": "..."}`: the pairs are `name` and `value`, `key` and `value`, `optionname` and
`value`, and `parameterkey` and `parametervalue`, compared in lower case (`NAMED_VALUE_PAIRS`). The lists are in
`iltero_schemas.redaction.common.credentials`, and `iltero_schemas.redaction.common.words` gives the tests:
`key_is_denied`, `names_by_value_key`, `assigns_a_credential` and `matching_shape`.

The credential shapes (`VALUE_SHAPES`), found anywhere inside a string:

| Shape | What it matches |
| --- | --- |
| `aws_access_key_id` | `AKIA`, `ASIA`, `ABIA` or `ACCA` followed by 16 uppercase letters or digits. |
| `private_key_block` | `-----BEGIN ... PRIVATE KEY-----`. |
| `jwt` | A JSON Web Token: `eyJ` and three parts of at least 10 token characters joined by dots, where no token character comes before it. |
| `url_credentials` | A URL with a user name and password, `scheme://user:password@`. |
| `github_token` | A GitHub token: `ghp_`, `gho_`, `ghu_`, `ghs_` or `ghr_` and 36 letters or digits, or `github_pat_` and at least 22 more characters. |
| `slack_token` | `xoxb-`, `xoxa-`, `xoxp-`, `xoxr-` or `xoxs-` and at least 10 more characters. |
| `google_api_key` | `AIza` and 35 more characters. |
| `authorization_header` | `Bearer` or `Basic`, in any case, white space and at least 16 token characters. |
| `iltero_token` | `ilt_`, `itk_` or `irt_` and at least 16 more characters. |
| `embedded_assignment` | A credential word, such as `password`, `secret`, `token` or `api_key`, followed by `=` or `:` and a value. |

Every test takes time in proportion to the length of the text it reads. The vector `redaction/policy.json` holds the
built-in policy's whole rule set as canonical bytes, every list and pattern included (see
[Conformance vectors](02-conformance-vectors.md#vector-folders)).

#### Keys shaped like a credential

A marker can stand for a value, never for a key. So an object key that is itself shaped like a credential cannot be
hidden: one that holds a credential shape, or `NAME=...` where `NAME` looks like a credential's key. A key's words
alone never count: `password` is a name, not a secret
(`iltero_schemas.redaction.common.words.key_is_shaped_like_a_credential`).

`redact` refuses such a tree, and a mark on a path through such a key, with `RedactionError`. The message names only
the path to the object that holds the key, never the key: "an object key at tags is shaped like a credential, and no
marker can stand for a key" (`the root` for a key of the tree's root). An object hidden whole is not looked inside, so a
key under it is not refused. `redact` also raises `RedactionError` when one of its lists would pass 1,000,000 paths:
"redaction touched more than the 1000000 paths one report lists".

#### Terraform marks and anchors

`plan_marks_and_anchors(plan)` reads a plan as `terraform show -json` writes it, or as redaction left it: redaction keeps
every flag, key and address it does not hide, so both give the same marks. A section of the wrong shape is read as
absent. A resource of `planned_values` or `prior_state`, child modules included, that names no `sensitive_values` is
refused with `RedactionError`, since Terraform writes the key for every resource: "every resource names its sensitive
values, as the tool writes them; the resource at planned_values.root_module.resources[0] names none". So is one whose
`sensitive_values` holds anything but objects, lists and booleans: "the sensitive values of the resource at
planned_values.root_module.resources[0] hold only objects, lists and booleans". The plan's reader stays lenient about
the other sections, as every reader reads a kept plan again; the state's reader below is strict, since the record keeps
no copy of the state.

`redact_plan` refuses a plan as the tool wrote it, before reading it, when it already holds what only redaction writes:
a digest of the redacted plan could not tell that object from a value redaction hid. A kept, redacted plan holds the
markers redaction wrote and is never checked this way: its readers (`plan_marks_and_anchors`,
`redacted_plan_digest_of_kept`, the check of a redacted document) read it as it is.

| Refused | Message |
| --- | --- |
| An object anywhere in the plan with a `__redacted` or `__unknown` key, whole marker or lookalike (`iltero_schemas.redaction.common.planted_markers.refuse_planted_markers`). | "the plan holds an object at resource_changes[0].change.after.input that a reader could take for a redaction or unknown marker, which only redaction writes"; a path is named up to its first key shaped like a credential ("at or under …"), each key cut to its first 256 characters (`MAX_LISTED_KEY_LENGTH`) |

- **Marks.** `true` in a tree of flags (`before_sensitive`, `after_sensitive`, `sensitive_values`,
  `config_sensitive`) marks the value at that path and everything under it `declared_sensitive`; `after_unknown` and
  `config_unknown` mark it known only after the deployment. Sensitive variables, outputs and module inputs, and the
  configuration's expressions of an attribute the plan flags sensitive in any instance, are `declared_sensitive`.
  Every provider setting is `provider_configuration`, every provisioner's expressions `provisioner_configuration`, and
  every expression of a configured resource with no instance in the plan (`count = 0`, or left out by `-target`)
  `unplanned_configuration`.
- **Anchors.** The `before` and `after` of each entry of `resource_changes`, `resource_drift` and `deferred_changes`,
  each action invocation's `config_values`, and each resource's `values` in `planned_values` and `prior_state`, child
  modules included. Also the `value` of each sensitive output in `planned_values` and `prior_state`, the `before` or
  `after` of an entry of `output_changes` its flags mark in whole or in part, and the `value` of each sensitive root
  variable. Every string inside a value the tool declared sensitive under an anchor, whatever its type, is hidden
  wherever else it appears.

`state_marks_and_anchors(state)` reads a state as `terraform show -json` prints it, with the same walk as a plan's
`prior_state`: each resource's `sensitive_values` marks its `values`, a deposed object (an entry with a `deposed_key`)
by its own flags, child modules included, and each output with `sensitive: true` marks its `value`. The anchors are
each resource's `values` and each sensitive output's `value`. A state is read only in the shape Terraform writes, and
any other is refused with `RedactionError`:

| Refused | Message |
| --- | --- |
| A state that is not an object. | "a state is a JSON object" |
| Another top-level key, named in the message when it is letters, digits and `_`, at most 64 characters, and not shaped like a credential. | "a state holds no top-level key other than format_version, terraform_version, values and checks; it holds resource_changes" |
| `values` not an object, or holding another key, named as a top-level key is. | "the values of a state are an object", "the values of a state hold no key other than root_module and outputs; they hold checks" |
| `outputs` not an object of objects. | "the outputs of a state are an object of outputs, each an object" |
| An output whose `sensitive` is missing or not a boolean. | "every output of a state says whether it is sensitive, true or false" |
| A module that is not an object, `resources` that are not a list of objects, `child_modules` that are not a list. | "the module at values.root_module of the state is an object", "the resources of the module at values.root_module of the state are a list of objects", "the child modules of the module at values.root_module of the state are a list" |
| `sensitive_values` holding anything but objects, lists and booleans, at any depth. | "the sensitive values of the resource at values.root_module.resources[0] hold only objects, lists and booleans" |
| Modules nested deeper than the reader's walk reads. | "the state nests deeper than its reader reads" |
| A resource with no `sensitive_values`. | "every resource names its sensitive values, as the tool writes them; the resource at values.root_module.resources[0] names none" |
| An object anywhere in the state with a `__redacted` or `__unknown` key, whole marker or lookalike, before redaction (`iltero_schemas.redaction.common.planted_markers.refuse_planted_markers`). | "the state holds an object at values.root_module.resources[0].values.input that a reader could take for a redaction or unknown marker, which only redaction writes"; a path is named up to its first key shaped like a credential ("at or under …"), each key cut to its first 256 characters (`MAX_LISTED_KEY_LENGTH`) |

A state with no `values`, or no `terraform_version`, holds nothing and is read as empty. A top-level `checks` is accepted
with any value and never read: `redact_state` drops it before the reader runs (`STATE_KEYS_NOT_READ`), and a key of the
same name deeper in the state is content.

`iltero_schemas.models.iac.tools.terraform.configured_address(address)` gives an address as the configuration writes
it, without instance keys:
`module.a["k"].aws_x.y[0]` gives `module.a.aws_x.y`.

### Checking a redacted document

A reader that receives a redacted document, such as a kept plan or a scanner report, can apply the policy's rules to it
again. `iltero_schemas.redaction.common.problems.redaction_problems(policy, document, *, marks, anchors)` lists each
value a rule would still hide, and each object that holds a key shaped like a credential. A whole redaction or unknown
marker is never looked inside; any other value is read, including one left where the tool flags a value known only after
the deployment, since the unknown marker is what belongs there. It returns `RedactionProblems`:

| Field | Meaning |
| --- | --- |
| `problems` | The first 100 problems (`MAX_LISTED_PROBLEMS`), in path order, then by `at` and `rule`. Each is a `RedactionProblem`: `path`, `at` and `rule`. |
| `count` | How many problems it found in all. |

| `RedactionProblem` field | Meaning |
| --- | --- |
| `path` | The path of the value, or of the object that holds the key. A key on it longer than 256 characters is cut to its first 256 (`MAX_LISTED_KEY_LENGTH`). |
| `at` | `value`: the value at `path` would be hidden. `key`: the object at `path` holds a key shaped like a credential, whose text is never given. |
| `rule` | The reason redaction would give, or `credential_shaped_key` for `at: key`. |

The check never looks inside a whole marker. It lists an object that holds a key shaped like a credential once, and
does not read the values under that key. It raises `RedactionError` for a document nested deeper than 64 levels: "the
tree nests deeper than the 64 levels a check reads".

It applies again the rules that read the document alone (`RECHECKED_RULES`): `configured_path`, `deny_key`,
`value_shape` and `credential_shaped_key`, and the tool's marks the reader of the document's kind gives:
`declared_sensitive`, `provider_configuration`, `provisioner_configuration` and `unplanned_configuration`. It cannot
apply again (`NOT_RECHECKED_REASONS`):

- `sensitive_value_reuse`: a copy of a value the tool marked sensitive. The marked value is no longer in the document,
  so the check cannot know what to look for.
- `field_not_read`: no reader of these documents gives that mark.

It cannot find a key whose text is a secret without a credential's shape, nor a secret no rule recognizes. An empty
result says only that these rules find nothing to hide; it does not prove that the document holds no secret.

For an `iac_change` record, `iltero_schemas.redaction.iac.sent_documents` checks each of the
[files a stage sends with its record](#the-files-a-stage-sends-with-its-record) against the record's
`redaction_policy`, with the marks and anchors the stage redacted it with, read from the document itself
(`document_marks_and_anchors(name, tool, document)`):

| Document | Marks | Anchors |
| --- | --- | --- |
| `redacted_plan` | Those the plan reader of the record's IaC tool gives (`plan_marks_and_anchors` for `terraform`). | Those the same reader gives. |
| `scanner_report` | None. | The report's root, or each item of a report that is a list, as a tool that ran several times writes, such as Checkov once for each framework. |
| `scanner_observations` | None. | None: the observations were read from a report already redacted, so a configured path does not apply to them. |

| Function | What it does |
| --- | --- |
| `sent_document_problems(car, stage, entry, data)` | Checks `data`, received as the register `entry` that `stage` sends. It reads the bytes with [`read_sent_document`](#reading-a-sent-document) and raises its `SentDocumentError`, or "the document is not one the stage sends with its record" for any other entry. It raises `RedactionError` for a document nested too deep, or a plan its tool's reader refuses. Returns `RedactionProblems`. |
| `kept_document_redaction_problems(car, files)` | Checks each sent document `files` holds, and returns `("evidence_refs.<index>", "holds a value or a key the record's redaction policy would hide")` for each one with a problem, `("evidence_refs.<index>", "nests deeper than a check of what its redaction policy would hide reads")` (`NESTS_TOO_DEEP`) for one nested too deep to check or for its tool's reader to read, and `("evidence_refs.<index>", "is a plan whose flags for sensitive values its tool's reader refuses to read")` (`MARKS_NOT_READ`) for a plan its tool's reader refuses, such as one with a resource that names no `sensitive_values`. [`kept_file_problems`](#checking-a-record-against-its-kept-files) calls it. A document `files` does not hold is a problem of the checks that read it. |

Call both on a record whose structure holds (`check_structure`).

### Comparing a re-plan

`iltero_schemas.redaction.iac.replan.replan_differences(tool, evaluated_plan, replan, policy)` compares a re-plan with
the plan the plan stage evaluated, both as the tool wrote them, by the resources each would act on. It is a pure
function and returns `ReplanDifferences`.

What it compares. The tool's reader (`iltero_schemas.models.iac.tools.variants.PLANNED_RESOURCE_READERS`; for
`terraform`, `planned_resources` over `resource_changes`) lists every managed resource change (`mode: managed`)
whose actions are not only `no-op`, and every one that imports (`change.importing` set) or moves (`previous_address`
set) a resource, including resources the plan stage left out of scope. Each is keyed by its address and, for a deposed
object, its deposed key, and compared on the tool's ordered action words (`["delete", "create"]` is not
`["create", "delete"]`), whether it imports and whether it moves. Nothing else is compared: no data source, no output,
no attribute value. A pass says nothing about attribute values, plain or hidden.

| Field | Meaning |
| --- | --- |
| `evaluated_plan_resources`, `replan_resources` | How many resources each plan lists for the comparison. |
| `differences` | Each resource object the two plans do not act on alike (`ReplanDifference`): its `address`, its `deposed_key` (`null` for a current object) and its `difference`: `added`, the re-plan changes a resource the evaluated plan did not change; `removed`, the reverse; `actions_changed`, its actions, its import or its move differ. |
| `evaluated_plan_timestamp`, `replan_timestamp` | The top-level `timestamp` the tool wrote into each plan. |

The differences are sorted: plain addresses first, by address and deposed key (`""` for none); markers after them, by
`difference`, then deposed key, then the position of the resource change in the plan that lists it (the re-plan for
`added`, the evaluated plan otherwise). The first three are the order a re-plan check lists its differences in
(`iltero_schemas.models.iac.replan_check.difference_sort_key`); the position only orders markers that tie on them.
Each difference is the model `ReplanDifference` of the [re-plan check](#the-re-plan-check). Both plans are redacted
by `policy` with `redact_plan`.
An address is the redaction marker when that side's redacted plan hides it, or hides the resource change or the whole
list that holds it, whole (either side for `actions_changed`), or when it holds a string a tool declared sensitive in
either plan (reason `sensitive_value_reuse`; a sensitive string shorter than 8 characters, `REUSE_MIN_CHARS`, is not
looked for). No value, action list or plan copy is
kept, and no redaction report is written for the re-plan.

Refused with `ValueError`:

| Refused | Message |
| --- | --- |
| A tool with no reader. | "no reader of the resource changes a plan would act on for this tool" |
| A plan with no `timestamp`. | "a plan names the time the tool wrote it in its timestamp" |
| `resource_changes` that is not a list. | "the resource changes of a plan are a list" |
| An entry, or its `change`, that is not an object. | "each resource change of a plan, and its change, is an object" |
| An address, mode, previous address, deposed key or action word that is not text. | "a resource change names its address, mode, previous address, deposed key and actions as text" |
| A deposed key other than eight lowercase hexadecimal characters. | "a deposed key is eight lowercase hexadecimal characters" |
| One key twice in one plan. | "a plan names each resource object once" |
| More than 100,000 compared resources in one plan (`MAX_RESOURCES`). | "a plan lists at most 100000 resources it acts on" |
| A plan `redact_plan` refuses, such as one that already holds a redaction or unknown marker. | Its message (see [Terraform marks and anchors](#terraform-marks-and-anchors)) |

### Change types and activities

A change type is the kind of thing a change changes. An activity is one kind of work a single record describes; a
change type is made of one or more activities. A record's `change` is the body of its activity, named by
`change.activity`, and a record of any other activity is refused. The contract knows two change types:

| Change type | What it changes | Activities |
| --- | --- | --- |
| `iac_change` | Infrastructure, through an IaC tool, whichever tool. | `iac_change` |
| `image_release` | A container image, built once and released to environments. | `image_build`: the build of the image. `image_deploy`: the deployment of a built image to one environment. `external_image_scan`: the scan of an image another party built, such as a vendor's, in no environment. |

`iltero_schemas.models.common.change_type` names them (`IAC_CHANGE_TYPE`, `IAC_CHANGE_ACTIVITY`, `IMAGE_RELEASE_TYPE`,
`IMAGE_BUILD_ACTIVITY`, `IMAGE_DEPLOY_ACTIVITY`, `EXTERNAL_IMAGE_SCAN_ACTIVITY`), and `CHANGE_TYPE_OF` gives the
change type of each activity. Each activity declares how its records are checked
(`iltero_schemas.change_types.ACTIVITIES`, and the change types in `CHANGE_TYPES`):

| Declaration | `iac_change` (`iltero_schemas.change_types.IAC_CHANGE`) | `image_build` (`iltero_schemas.change_types.IMAGE_BUILD`) | `image_deploy` (`iltero_schemas.change_types.IMAGE_DEPLOY`) | `external_image_scan` (`iltero_schemas.change_types.EXTERNAL_IMAGE_SCAN`) |
| --- | --- | --- | --- | --- |
| `run_type` | `change`: a run of a project's unit in an environment. | `build`: a run that builds an artifact, in no environment. | `change`. | `scan`: a run that scans an artifact another party built, in no environment. |
| `stages` | `plan`, `pre_deploy`, `post_deploy`, `post_verify`, in the order they run. A record starts at the first. | `plan` only: the image is produced and checked before any deployment uses it. | `pre_deploy`, `post_deploy`, `post_verify`: the image was checked when it was built, so the record starts where the change is approved. | `plan` only, as for `image_build`. |
| `project_may_leave_out` | `post_verify`: whether a change is approved before its apply is the environment's policy, never the project's. | None. | `post_verify`. | None. |
| `environment_policy_may_leave_out` | `pre_deploy`, `post_verify`. | None. | `post_verify`. | None. |
| `stages_that_need_the_server` | `pre_deploy`: the approvals and the commit review it reads come only from Iltero Platform. | None. | None. | None. |
| `not_supported(record)` | `post_verify` when the record's IaC tool has no drift reader; none for `terraform`. | None. | `post_verify`, whatever the record: the workload may be of a kind no reader reads, such as one a cloud's own service runs. | None. |
| `required_documents` | The record at every stage, and the [resource identities](#resourceidentities) document (`resource_identities`) at `post_deploy` as well. A record whose state after the apply was not read names no identities; the `post_deploy` stage must still keep the document. | The record at `plan`. | The record at every stage. | The record at `plan`. |
| `named_documents(record)` | In a run Iltero Platform opened, for each stage that reads scanner reports, the [files it sends with its record](#the-files-a-stage-sends-with-its-record): `redacted_plan`, `scanner_report` and `scanner_observations`. None for a run the tool opened, or for a record whose stages read no scanner report. | At `plan`, `image_index`, the raw index, only when the change's `index_evidence_ref` names one, by its `ref_id` in `evidence_refs`. In a run Iltero Platform opened, also the files of its [vulnerability scans](#vulnerability-scans): `image_scanner_report`, each kept report, `platform_manifest`, each platform image's manifest once, and `package_counts`, each package counts document, in the order of the scans. A stage never has to keep the build tool's metadata file or the reports `reports` names. | None. | As `image_build`: `image_index` only when the change names a raw index, and, in a run Iltero Platform opened, the files of its [vulnerability scans](#vulnerability-scans). |
| `documents_a_stage_may_send` | `redacted_plan`, `scanner_report` and `scanner_observations` at `plan`: every document a stage may send beyond its required documents, which `named_documents` may name, whatever the record. | `image_index`, `image_scanner_report`, `platform_manifest` and `package_counts` at `plan`. | None. | `image_index`, `image_scanner_report`, `platform_manifest` and `package_counts` at `plan`. |
| `server_reference_times` | `plan`, bound to `token_issued_at`; `pre_deploy`, bound to `reply_issued_at` (see [Comparing a record with its run statement](#comparing-a-record-with-its-run-statement)). | `plan`, bound to `token_issued_at`. | `pre_deploy`, bound to `reply_issued_at`. | `plan`, bound to `token_issued_at`. |
| `upload_tokens_name_a_unit` | `true`: every upload token names a unit, so every refused record in a [run statement](#run-statement) names one. | `false`: a refused record names its own unit only when the run's units hold it, and otherwise none. | `false`, as for `image_build`. | `false`, as for `image_build`. |
| `checked_content` | The record's plan (see [Checked content](#checked-content)). | The record's image. | The record's image. | The record's image. |
| `input_parts_of_the_record(record, stage)` | At `pre_deploy`, `replan_check`: each kept input carries the record's `change.replan_check` (see [Checking the kept evaluation inputs](#checking-the-kept-evaluation-inputs)). | None. | None. | None. |
| `carried_out_matches_checked` | `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN` at `post_deploy`. | `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` at `plan`. | `ILT.IMAGE.DEPLOYMENT.CONTENT.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE` at `post_deploy`. | None: the scan changes nothing, so no check ties its evaluations to what was carried out. A verifier shows that check as not applicable (`plan_apply_match` is `not_assessed`, `not_in_activity`), never as passed, and no report property stands on the missing check. Only an activity whose `run_type` is `scan` may name none. |
| `always_evaluated` | The five [checks of the apply job](#the-checks-of-the-apply-job) and the [re-plan check](#the-re-plan-check) at `pre_deploy` (`PRE_DEPLOY_BUILT_INS`), `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN` at `post_deploy`, `ILT.IAC.DEPLOYMENT.DRIFT.NO_DRIFT_AFTER_APPLY` at `post_verify`. | `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` at `plan`. | `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` at `pre_deploy`, `ILT.IMAGE.DEPLOYMENT.CONTENT.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE` at `post_deploy`, `ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE` at `post_verify`. | None: the `plan` stage evaluates no built-in assertion, and a record that evaluates one of another activity is refused. |
| `expected_statuses(record)` | The status each built-in check must have: the five checks of the apply job from the details the `pre_deploy` stage kept, the re-plan check from those details and `change.replan_check`, `APPLIED_PLAN_MATCHES_EVALUATED_PLAN` from the deployment, `NO_DRIFT_AFTER_APPLY` from the drift check. | None. | `BUILD_ACCEPTED_FOR_ENVIRONMENT` and `EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` from the record's build and accepted external image, `REPORTED_IMAGE_MATCHES_CHECKED_IMAGE` and `RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE` from its deployment and reading. | None. |
| `enforced_in_advisory_mode` | The five checks of the apply job and the re-plan check. | None. | None. | None. |
| `reads_a_state_after_the_apply` | `True`: its records read the IaC tool's state after the apply, which can go unread (see [When the state after the apply was not read](#apply-with-the-state-not-read)). | `False`. | `False`. | `False`. |
| `scanner_tools` | The scanners its records may name: `checkov` and `trivy` (`iltero_schemas.models.iac.scanner_tools.IacScannerTool`). | `grype` and `trivy` (`iltero_schemas.models.image.scanner_tools.ImageScannerTool`). | `grype` and `trivy`. | `grype` and `trivy`. |
| `stages_that_keep_scanner_reports` | `plan`: the only stage that keeps scanner reports. | `plan`, which keeps the [vulnerability scans](#vulnerability-scans). | `pre_deploy`, which keeps the scans its accepted build [cites](#cited-vulnerability-scans). | `plan`, which keeps the [vulnerability scans](#vulnerability-scans). |
| `kept_scanner_report_problems(record, files)` | Each scanner verdict, against the files its stages kept (`scanner_evidence_problems`, see [The check a reader runs](#the-check-a-reader-runs)). | Its vulnerability scans, against the files its plan stage kept (`image_scan_problems`, see [Checking the scans against the kept files](#checking-the-scans-against-the-kept-files)). | The scans its accepted build cites, against the files its `pre_deploy` stage kept (`cited_scan_problems`, see [Cited vulnerability scans](#cited-vulnerability-scans)). | Its vulnerability scans, against the files its plan stage kept (`image_scan_problems`). |
| `scanner_reports_results(record, files)` | The [`scanner_reports`](#verificationreport) results that hold, from its scanner evaluations (`iltero_schemas.models.iac.scanner_reports_results`). | The results that hold, from its vulnerability scans (`iltero_schemas.change_types.image.scanner_reports_results`). | The results that hold, from the scans its accepted build cites (`iltero_schemas.change_types.image.scanner_reports_results`). | The results that hold, from its vulnerability scans (`iltero_schemas.change_types.image.scanner_reports_results`). |
| `stated_scan_settings(record, stage)` | What a stage says it was held to for its scanners, which a reader compares with a run statement's settings (see [Comparing a record with its run statement](#comparing-a-record-with-its-run-statement)): at `plan`, the scanner groups it requires, none when it names no scanners. Nothing at any other stage. | At `plan`, the scanner groups its scans require, none when it names no scans, and, when it names scans, the database age limit they were measured with, each database they matched against and the scanner pin they ran under. Nothing at any other stage. | At `pre_deploy`, whenever the deploy names `vulnerability_scan_settings`: the environment's scanner groups and age limit, each database the cited scans matched against, and the scanner pin the build's scans ran under. Nothing at any other stage. | As `image_build`: at `plan`, the scanner groups its scans require, and the database age limit, each database and the scanner pin its scans were measured against. |
| `vulnerability_database_settings` | `reads_no_scan`: its run statement's settings name no vulnerability database and no age limit. | `databases_and_age_limit`: the databases served its plan stage and their age limit (see [Run statement](#run-statement)). | `age_limit_only`: the environment's age limit, and no database. | `databases_and_age_limit`, as for `image_build`. |
| `project_exception_results(record, files)` | The `exceptions` results the project's own exceptions files give (`iltero_schemas.models.iac.exception_results`). | None. | None. | None. |
| `stages_whose_checks_scanner_results_decide` | `plan`: the only stage that keeps `scanners` and whose evaluations may stand on a scanner's results. With none, and no stage that applies served exceptions, the `exceptions` result is `not_in_activity`. | None. | None. | None. |

`required_documents` and `named_documents` name the documents a stage sends Iltero Platform with its record
(`iltero_schemas.models.common.document_names.DocumentName`): `record`, `resource_identities`, `image_index`,
`redacted_plan`, `scanner_report`, `scanner_observations`, `image_scanner_report`, `platform_manifest` and
`package_counts`. `named_documents` gives, by stage and document, the
`ref_id` of each entry of the evidence register a stage sends beyond the required documents. Every other file a record
names stays in the pipeline's own store, and the record keeps its digest.

`carried_out_matches_checked` is the built-in assertion that checks that what the pipeline carried out matches what was
checked, with the stage it is evaluated at: it ties a record's evaluations to its checked content. No policy leaves it
out. It is `None` only for an activity whose `run_type` is `scan`, which changes nothing (`external_image_scan`): a
verifier shows the check as not applicable for such a record, and never counts it among the checks that passed.
`always_evaluated` lists every built-in assertion of the activity by the stage it belongs to,
`carried_out_matches_checked` among them. Once that stage has reported, as a stage the record expects, the record
evaluates each assertion exactly once, at that stage only, and never as `not_applicable`, since it always has the
stage's one subject, unless `expected_statuses` gives it `not_applicable`:
"ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN is evaluated once, at the post_deploy stage, once it has
reported" and "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT always applies to the plan stage's one
subject" (the id and stage are the assertion's). A record evaluates no built-in assertion of another activity:
"ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN is a built-in assertion of another activity, not of
image_deploy" (the id and activity are the record's).

#### The files a stage sends with its record

In an `iac_change` record of a run Iltero Platform opened, a stage that reads scanner reports sends, with its record,
the redacted plan the reports were read against, each report as it kept it and the observations it read from each, in
the order the stage lists its reports, each by the `ref_id` of its entry in the evidence register. A run the tool
opened sends none. A later record of the run still names a stage's files; they are sent with the record of that stage.

`iltero_schemas.models.iac.stage_files` finds them in the register: `redacted_plan_entry(car, stage)` gives the entry
at the path the stage's `scanners.redacted_plan` names, or `None`, and `stage_file_entries(car, stage)` gives that
redacted plan, then each report and its observations. The record check calls `check_stage_files(car, tool)` on every
`iac_change` record, whoever opened the run. It refuses a record unless each stage that reads scanner reports names its
redacted plan, keeps one entry of each report, names each file once, and keeps every file as canonical JSON, so a
reader can check the bytes it receives against the entry's digest. A later stage may keep another plan with the same
collector, such as the plan it applied; only the entry `scanners.redacted_plan` names is the stage's redacted plan:

| Rule | Refusal |
| --- | --- |
| The entry `scanners.redacted_plan` names is in the register and was written by the collector of the plan of the record's IaC tool (`collector.tool: terraform_plan`, `iltero_schemas.models.iac.tool_names.PLAN_COLLECTORS`). | "the redacted plan the `<stage>` stage's scanner reports were read against is an entry of the evidence register that the plan's collector wrote" |
| That entry names the `redaction_policy` that ran over it. | "the redacted plan the `<stage>` stage's scanner reports were read against names the redaction policy that ran over it" |
| The register holds one entry of each report the stage kept. | "the `<stage>` stage keeps one entry of its `<tool>` report" |
| No entry is among the stage's files twice, under two names. | "the `<stage>` stage sends each file with its record once, under one name" |
| In a run Iltero Platform opened, the stage's redaction report (`redaction`) lists no `exempted` path, since the files it sends were redacted under that policy. | "the `<stage>` stage of a run the server opened, which reads scanner reports, exempts no path from its redaction policy" |
| The redacted plan, each report and each observations entry are kept as canonical JSON (`canonicalization: RFC8785`). | "the `<stage>` stage keeps the files it sends with its record as canonical JSON (RFC8785)" |

The rule on exempted paths reads only what the record lists: it cannot show that the writer applied the redaction
policy it names. A reader that receives the files checks each one against the record's policy with
[`sent_document_problems`](#checking-a-redacted-document). `resource_redaction` is not checked: only the `post_verify`
stage has one, and that stage reads no scanner report.

#### Reading a sent document

`iltero_schemas.models.common.sent_documents.read_sent_document(data, *, size_bytes, named_digest, limits)` reads the
bytes of a document a stage sends with its record, given the size and digest of the register entry it is sent as and the
limits of its kind (`SentDocumentLimits`: `max_bytes` and `max_values`). It returns the parsed document only if it is
exactly that entry and within its limits. The record a stage sends is read the same way, as its canonical bytes, within
`RECORD_LIMITS`, so a record not in canonical form is refused. It checks, in this order, and raises `SentDocumentError`
with a fixed sentence that never repeats the input:

| Rule | Refused with |
| --- | --- |
| The document is no larger than `max_bytes`. | "the document is larger than documents of its kind may be" |
| Its size and digest are the entry's `size_bytes` and `digest`. | "the document is not the file its register entry names" |
| It nests at most 64 arrays and objects deep (`MAX_JSON_DEPTH`), and its value count is at most `max_values`. Both are read from the bytes before anything is parsed (see below). | "the document nests deeper or holds more values than documents of its kind may" |
| It is strict JSON (each key once, no `NaN`) with a canonical form: no number or string without one, such as an integer of too many digits or a lone surrogate in a key. | "the document is not strict JSON with a canonical form" |
| Its bytes are its own canonical form (RFC 8785). | "the document is not kept as canonical JSON (RFC 8785)" |

The value count is, outside strings, one, plus one for each opening bracket (`[` or `{`) and each comma. It is at
least the number of values, and every reader counts the same: `[[],[]]` counts 5. Reading costs memory by the value,
not by the byte: measured, from about 40 bytes a value for nested lists to about 220 for an object of distinct keys,
against about 20 to 26 bytes a value in the files a stage keeps. The value limit bounds the memory a hostile file can
take.

The limits of the documents a scanning stage sends
(`iltero_schemas.models.iac.sent_document_limits.SENT_DOCUMENT_LIMITS`), by document name, and of the record a stage
sends (`iltero_schemas.models.common.sent_documents.RECORD_LIMITS`):

| Document | `max_bytes` | `max_values` |
| --- | --- | --- |
| `redacted_plan` | 6 MiB | 400,000 |
| `scanner_report` | 2 MiB | 120,000 |
| `scanner_observations` | 2 MiB | 120,000 |
| the record | 5 MiB | 300,000 |

All the documents one stage sends besides its record are at most 12 MiB together (`MAX_STAGE_SENT_DOCUMENT_BYTES`). A
record holds about 24 to 29 bytes a value, so a record of 5 MiB holds about 220,000 values. The whole plan of a change
of about a thousand resources, at about 5 KiB and 20 bytes a value per resource, fits the plan's limits; a larger
change's plan is over them. A scanner's report and its observations, at about 24 bytes a value, fill 2 MiB at about
90,000 values.

A file a stage sends byte for byte as the pipeline or a registry gave it, such as a
[platform manifest](#platform-manifest), whose digest is the image's own, is read with
`iltero_schemas.models.common.sent_documents.read_given_sent_document(data, *, size_bytes, named_digest, limits)`. It
checks the first three rules above, in the same order and with the same sentences, then that the file is strict JSON
("the document is not strict JSON"); its canonical form is not checked. A JSON file a stage reads but never sends, such
as a scanner's own report, is read with `read_json_within(data, *, max_bytes, max_values)`: the byte limit, then the
nesting and value limits, read from the bytes before anything is parsed, then strict JSON with one value and nothing
after it ("the document is not strict JSON with one value and nothing after it"), so two documents written one after
the other are refused.

`iltero_schemas.models.iac.stage_files.sent_documents_within_limits(car, stage)` gives `(sent, over_limit)`: the
`ref_id` of each document the stage sends, in send order (the redacted plan, then each report and its observations),
split into those within the limits and those over one. It decides from the sizes the register names only, so the
writer and every reader decide the same. A document is over when it is larger than its own limit, or when it would take
the documents sent before it past the stage's total. Values are counted only when a document is read
(`read_sent_document`), so a writer reads each document it sends that way first. The stage's scanner verdicts rest on
every file it names, so a document over a limit leaves them resting on a file a reader was not sent. Call it on a
record whose stage files hold (`check_stage_files`).

### The `iac_change` body

The `change` of a record whose activity is `iac_change`: one unit's plan and, once applied, what the deployment did.

- **Model:** `iltero_schemas.change_types.IacChange`

| Field | Type | Meaning |
| --- | --- | --- |
| `activity` | string | `iac_change`. |
| `digest` | digest | The [change digest](#the-change-digest). Approvals bind to it. |
| `plan` | object | The plan the record is about (see below). |
| `deployment` | object or null | What the apply did, in the shape of an [AssuranceContext](#assurancecontext)'s `deployment`. Present exactly when the `post_deploy` stage has reported. |
| `identity` | object or null | The unit's [resource identities](#resourceidentities) after the apply. Present exactly when `deployment` is and its state was read: a record whose state after the apply was not read names none ("a record names no identities when the state after the apply was not read"). Read from the state file the apply left (`sources.read_from: state_file`), with the deployment's applied plan as `sources.plan` and its state as `sources.state`. |
| `drift_check` | object or null | What two readings of the deployed resources, taken after the apply, found (see the drift check above). Present exactly when the `post_verify` stage has reported. |
| `replan_check` | object or null | The re-plan check the apply job made (see [The re-plan check](#the-re-plan-check)). Named exactly when the `pre_deploy` stage has reported and its apply job's details are of a later job; either way when the details are the unknown marker; `null` otherwise. |

`plan` (`iltero_schemas.change_types.PlanRecord`):

| Field | Type | Meaning |
| --- | --- | --- |
| `digest`, `digest_version` | plan digest, identifier | The plan's digest by its tool's rule, keyed or of the redacted plan (see [Plan digests](#plan-digests)), and the version of the rule its form names. Any other version is refused. |
| `artifact_digest_source` | string | `saved_plan` when the plan was read from a saved plan file, `not_provided` otherwise. |
| `artifact_digest`, `artifact_file_name` | digest, string | The saved plan file's digest, and its file name without its directories. Present exactly when `artifact_digest_source` is `saved_plan`, and `null` when it is `not_provided`. The record keeps the file's digest and name, not the file. |
| `context_digest` | digest | The plan as kept after redaction. The plan stage counts its resources by it, and its redaction report describes it: the plan stage's `redaction.input.digest` is `context_digest`, "the plan stage's redaction report is of the plan the record names". |
| `tool`, `format_version` | string, identifier | The IaC tool that wrote the plan, which is the tool the whole record is about, and the plan's format version. |
| `tool_version`, `complete`, `applyable` | identifier, boolean | What the tool's plan says: its version, and whether the plan is complete and can be applied. Each holds the unknown marker `{"__unknown": true, "reason": "not_reported_by_tool"}` when the plan does not say; `null` is refused. |

A file name that holds `/`, `\`, `:` or a character that looks like a slash or backslash (fullwidth and small forms
included), or that consists only of dots and spaces, is refused: "must be a file name without its directories". The
name is at most 255 UTF-8 bytes as written, with no control character; only the separator and dots-and-spaces checks
use its NFKC (Unicode compatibility) form.

#### The apply job's details in a record

The `pre_deploy` stage of a record of a run Iltero Platform opened keeps [the apply job's details](#the-apply-jobs-details)
its input carried (`iltero_schemas.change_types.iac.apply_job`). When it keeps them, and not the unknown marker:

- A record for a production environment (`subject.environment.production` is `true`) requires an approval of the apply
  job: "a production environment's policy requires an approval of the apply job". An input for a production environment
  is refused the same way.
- They are about the record's run, plan and saved plan file, with the messages of the input's rules above. Which change
  they name is an integrity check: an `accepted_plan_stage_record.change_digest` other than the record's is listed as
  `stages.pre_deploy.apply_job_details.accepted_plan_stage_record.change_digest`, "is not change.digest".
- The stage keeps the approvals they are counted from, a list or the unknown marker: "the pre-deploy stage that keeps
  the apply job's details keeps the approvals they are counted from".
- The plan and `pre_deploy` stages take their reference time from Iltero Platform: "a record that keeps the apply job's
  details takes its plan and pre-deploy times from the server". The plan stage's time is no later than
  `plan_stage_record_accepted_at`: "the plan stage's reference time is no later than the server accepted its record".
  The `pre_deploy` stage's time is no later than `reply_issued_at`: "the pre-deploy stage's reference time is no later
  than the apply job's details were issued". The plan's age is measured from `plan_stage_record_accepted_at` to
  `reply_issued_at`, the server's two times, not from either reference time.
- Every `pre_deploy` evaluation ran in the CI run of the apply job: its `provenance.executor.ci_run_id` is
  `apply_job.ci_run_id`, "every pre-deploy evaluation ran in the CI run of the apply job the details name".
- A run that does not plan and apply in one job applies no re-plan: its deployment's `superseded_by` is `null`, "a run
  that does not plan and apply in one job applies no re-plan". An applied plan other than the evaluated one stays a failed
  check of the applied plan.
- The record does not keep `apply_job_timing`. A reader works it out with
  `apply_job_timing(stage.apply_job_details, stage.approvals)`, the value the stage's kept inputs carried (see [Checking
  the kept evaluation inputs](#checking-the-kept-evaluation-inputs)).

#### The checks of the apply job

Five built-in assertions read [the apply job's details](#the-apply-jobs-details) at the `pre_deploy` stage of an
`iac_change` record of a run Iltero Platform opened, each about the stage's change. A record evaluates each exactly once
there (`always_evaluated`), and no exception covers one.

| Assertion | Applies | Passes when |
| --- | --- | --- |
| `ILT.IAC.CHANGE.TIMING.PLAN_AGE_WITHIN_LIMIT` | Always. | `apply_job_timing.plan_age_seconds` is no more than `apply_job_details.plan_age_limit.seconds`. The age is not measured from either stage's reference time. |
| `ILT.IAC.CHANGE.APPROVAL.APPROVED_AFTER_PLAN_STAGE_RECORD_ACCEPTED` | Unless the run plans and applies in one job, or `approval_requirement.required` is `false`. | No approval of the apply job was given before `plan_stage_record_accepted_at`, and at least one was given at or after it. Only an approval of the apply job itself is counted. |
| `ILT.IAC.CHANGE.CONTENT.RECEIVED_PLAN_FILE_MATCHES_EVALUATED_PLAN_FILE` | Unless the run plans and applies in one job. | The apply job reported the saved plan file the plan stage evaluated, by its digest: `apply_job_details.received_plan_file_digest`, the digest the pipeline reported, is the evaluated plan's `artifact_digest`. A job that reported none fails. Iltero Platform receives only that digest, never the file: the post-deploy check `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN` is what shows the file was applied. |
| `ILT.IAC.CHANGE.CONTENT.RENDERED_PLAN_MATCHES_EVALUATED_PLAN` | Unless the run plans and applies in one job. | The plan the apply job reports it rendered from its saved plan file is the evaluated plan: `apply_job_details.rendered_plan` has the evaluated plan's `digest`, `digest_version` and `tool`. Any difference fails. A job that reported no rendered plan leaves the check `unknown`, with the reason `rendered_plan_not_sent`. |
| `ILT.IAC.CHANGE.CONTENT.EVALUATED_PLAN_IS_PINNED_PLAN` | Always. | `apply_job_details.pinned_plan_digest` is the evaluated plan's `digest`. |

The order check says only that the apply job was approved at or after `plan_stage_record_accepted_at`, and not before: it
says nothing about the approvals other checks read, such as an approval of the change's digest. Where it is
`not_applicable` because the environment's policy requires no approval of the apply job, the order was not checked, and
the record does not say the job was approved; the details name the policy version that requires none. A job Iltero
Platform could not identify (`job_not_identified`) is held to every check a later job is.

The rendered-plan check and the saved-plan-file check differ on a job that reported nothing: a saved plan file not
sent fails the saved-plan-file check, while a rendered plan not sent leaves the rendered-plan check `unknown`. The
evaluator answers `unknown` with `path_missing` at `apply_job_details.rendered_plan.digest`; the program that runs the
evaluation records the reason `rendered_plan_not_sent` from the details.

`iltero_schemas.change_types.iac.apply_job.apply_job_check_statuses(details, approvals, plan, artifact_digest)` gives
the status each check has, without an evaluator, and the record holds each event to it (see the integrity checks
above). `plan` is the evaluated plan as a `CheckedPlan`
(`iltero_schemas.models.common.checked_content.checked_plan(digest, digest_version, tool)`): its digest, the version of
the rule that computed it, and its IaC tool. `artifact_digest` is the digest of the saved plan file the plan stage
evaluated, or `None`.

- details Iltero Platform could not supply make every check `unknown`, and approvals it could not supply make the order
  check `unknown`;
- a rendered plan not sent makes the rendered-plan check `unknown`;
- in a run that plans and applies in one job, the order, saved-plan-file and rendered-plan checks are
  `not_applicable`, and the order check is too where the environment's policy requires no approval of the apply job;
  only then may they be;
- otherwise each check is `pass` or `fail`, as the table says.

An evaluation that ended in an `error` is not compared. The Iltero CLI exits with a failure on any result of these five,
or of the re-plan check, other than `pass` or `not_applicable`, also when the stage runs in `advisory` mode
(`enforced_in_advisory_mode`, held in each stage's `checks_enforced_in_advisory_mode`); the record still accepts the
stages after it. As with `enforcement_mode`, the record states the mode; only the CI job's own result shows what the
pipeline did.

#### The re-plan check

In a run Iltero Platform opened that applies in a later job, the pipeline gives the apply job's `pre_deploy` stage a
re-plan it reports it made there against the current state, and the stage compares it with the evaluated plan by the
resources each acts on (see [Comparing a re-plan](#comparing-a-re-plan)). The record names the result as
`change.replan_check` (`ReplanCheck`, in `iltero_schemas.models.iac.replan_check`), or `{"outcome": "not_compared"}`
(`ReplanNotCompared`) when the job compared none: the re-plan or the rendered plan was not given. The `pre_deploy`
inputs carry the same value as `replan_check`.

The comparison is the pipeline's claim. The record keeps neither the re-plan nor the comparison, only this result:
nothing in the record shows the re-plan was made in the apply job, after the approval, or from the current state, and
the re-plan is not tied in time to the approval. The only part a reader can check offline is the evaluated side,
recounted from the redacted plan the plan stage kept (see [Recounting the re-plan
check](#recounting-the-re-plan-check)). A difference whose address the redaction policy hides leaves only its kind and
the count.

| Field | Type | Meaning |
| --- | --- | --- |
| `run_id` | UUID | The record's run. |
| `change_digest` | digest | The record's `change.digest`. |
| `tool`, `tool_version` | string | The IaC tool and the version the re-plan names. |
| `replanned_at` | timestamp | The time the tool wrote into the re-plan, by the clock of the machine that made it. The record compares it only with the `pre_deploy` observation and the apply log, which it takes to be the same machine's clock. |
| `evaluated_plan_resources`, `replan_resources` | integer | How many resources each plan acts on, as `replan_differences` counts them. |
| `differences` | list | The resource objects the two plans do not act on alike (`ReplanDifference`): `address` (or the redaction marker), `deposed_key` (`null` for a current object) and `difference`, `added`, `removed` or `actions_changed`. |
| `differences_count` | integer | The number of `differences`, which an assertion can compare. |

The model refuses:

- differences out of order: "the re-plan's differences list plain addresses first, by address and deposed key, each
  once, and redacted addresses after them, by the kind of difference and deposed key";
- a count other than the list's: "differences_count is the number of differences";
- differences that do not fit the totals: "the re-plan's differences fit its totals: no more added than the re-plan
  acts on, no more removed than the evaluated plan acts on, no more changed than both act on, and both act on the same
  rest";
- a deposed key not in its tool's shape (eight lowercase hexadecimal characters for `terraform`): "a deposed key in
  the re-plan check has its tool's shape".

A record (`iltero_schemas.change_types.iac.replan.check_replan`) refuses:

| Rule | Refused with |
| --- | --- |
| A record names no re-plan check before its `pre_deploy` stage has reported. | "a record names no re-plan check before its pre-deploy stage has reported" |
| A run that does not plan and apply in one job names its re-plan check; one that does names none. Details that are the unknown marker allow either. | "a run that does not plan and apply in one job names its re-plan check", "a run that plans and applies in one job names no re-plan check" |
| A comparison is of the record's run and its plan's IaC tool. | "the re-plan check is for the record's run and its plan's IaC tool" |
| A comparison was made against the plan the apply job rendered from its saved plan file, and that is the evaluated plan: `apply_job_details.rendered_plan` has the plan's `digest`, `digest_version` and `tool`. | "a re-plan is compared with the plan the apply job rendered from its saved plan file, which is the evaluated plan" |
| `replanned_at` is no later than the second the `pre_deploy` stage was observed in (at its own precision, as `read_no_later_than` reads it). | "the re-plan was made no later than the second the pre-deploy stage was observed in" |
| At `post_deploy`, `replanned_at` is no later than the apply log's first time. | "the re-plan was made no later than the apply log's first time" |

`replanned_at` is the time the tool wrote into the re-plan, by the clock of the machine that made it. The record
compares it only with the `pre_deploy` observation and the apply log, which it takes to be the same machine's clock, and
never with a time of Iltero Platform's. These two rules bound it from above. Its lower bound, later than the time the
tool wrote into the evaluated plan, is a rule a reader of the record alone never sees: only the
[recount](#recounting-the-re-plan-check) checks it, from the kept plan. A comparison whose
`change_digest` is not `change.digest` is an integrity failure at `change.replan_check.change_digest`: "is not
change.digest". An input that carries a re-plan check is refused unless it is for the input's run, change and IaC tool:
"the input's re-plan check is for its run, its change and its plan's IaC tool".

The built-in assertion `ILT.IAC.CHANGE.CONTENT.REPLAN_HAS_SAME_ACTIONS_AS_EVALUATED_PLAN` reads it, once, at the
`pre_deploy` stage, and no exception covers it:

| Assertion | Applies | Passes when |
| --- | --- | --- |
| `ILT.IAC.CHANGE.CONTENT.REPLAN_HAS_SAME_ACTIONS_AS_EVALUATED_PLAN` | Unless the run plans and applies in one job. | `replan_check.differences_count` is 0. A re-plan not compared leaves it `unknown`, with the reason `replan_not_compared`; details Iltero Platform could not supply leave it `unknown`. |

The evaluator answers a re-plan not compared with `unknown` and `path_missing` at `replan_check.differences_count`;
the program that runs the evaluation records the reason `replan_not_compared`.
`iltero_schemas.change_types.iac.apply_job.replan_check_status(details, replan_check)` gives the status without an
evaluator, and the record holds the event to it.

#### Recounting the re-plan check

`iltero_schemas.models.iac.replan_recount.replan_recount_problems(car, change, files)` works out again, from the
redacted plan the plan stage kept (`files.plans`, by its register entry's digest), what a comparison says of the
evaluated side, and returns `(where, what)` pairs. A record that names no comparison has none. In a run the tool
opened, the plan stage's copy is found by value: the copy, of an entry its tool's plan collector wrote naming a
redaction policy, that is the entry's file and whose redacted plan digest is `change.plan.digest`, whatever the
register names it. In a run Iltero Platform opened, whose keyed plan digest no reader recomputes, the recount reads the
plan stage's copy by its register name: the entry the plan collector wrote under the name of its digest (`ref_id`
`sha256-<hex>`, `content_name`), where a plan a later stage keeps is named by its role, such as
`post_deploy/applied-plan`. That name is the only tie to the plan stage.

| Problem | At | What |
| --- | --- | --- |
| The files hold no copy of the plan stage's own, or more than one, or its tool's reader refuses it, such as one with no `timestamp`. | `change.replan_check` | "names a re-plan compared with the evaluated plan, and the files given hold no redacted plan the plan stage kept that a reader can recount it from, so the recount was not made" |
| `replanned_at` is not later than the `timestamp` the tool wrote into the kept plan. | `change.replan_check.replanned_at` | "is not later than the time the tool wrote into the evaluated plan the plan stage kept" |
| `evaluated_plan_resources` is not a count the kept plan allows. | `change.replan_check.evaluated_plan_resources` | "is not the number of resources the evaluated plan the plan stage kept acts on" |
| A plain address named as `removed` or `actions_changed` that the kept plan does not act on. | `change.replan_check.differences.<index>` | "names a resource as removed or changed that the evaluated plan the plan stage kept does not act on" |
| A plain address named as `added` that the kept plan acts on. | `change.replan_check.differences.<index>` | "names a resource as added that the evaluated plan the plan stage kept acts on" |

A resource change whose address, deposed key, mode, actions, import or move a marker stands for may be any of the
resources counted: the count must lie between the changes the kept plan surely acts on and those plus the open ones,
and an address may be one of the open ones. A redaction policy that hides action lists narrows what the recount shows.

#### Deposed objects (Terraform)

A deposed object is an old copy of a resource that a replacement set aside, which the plan lists for deletion. When
the applied plan is the evaluated plan (`deployment.plan.digest` is `plan.digest`), the apply's deposed objects
(`deployment.apply.tool_data.deposed`) are held to what the plan stage excluded
(`coverage.subjects_in_scope.excluded`). The plan names no deposed object's key, so objects at one address are matched
by their count only.

| Rule | Refused with |
| --- | --- |
| At each address, the apply names at least as many deposed objects as the plan stage excluded there as `deposed`. The deposed objects it names beyond those, over all addresses together, number at least the plan stage's `deposed` exclusions whose address was redacted (`id: null`). | "the apply names every deposed object the plan stage left out as deposed" |
| Any more at an address are allowed only up to the plan stage's exclusions for identity (`identity_redacted` or `identity_unnameable`) at that address. The rest, over all addresses together, are allowed only up to the number of its exclusions whose address was redacted (`id: null`) and whose reason is `deposed`, `identity_redacted` or `identity_unnameable`; a `not_managed` or `makes_no_outside_object` exclusion never counts. | "the apply names no deposed object beyond those the plan stage left out as deposed or for its identity" |

### The `image_build` body

The `change` of a record whose activity is `image_build`: the container image one build of a unit pushed, the commit the
build tool's own provenance names, when it names one, and the files that describe it. An image is identified by its
digest, the SHA-256 of its manifest. An image built for several platforms is pushed as an index, the manifest that lists
one image per platform, and is identified by the index's digest. A tag is only a name a registry points at an image and
can be moved, so the record commits to the digest and keeps a tag for reading only.

The record keeps what the pipeline reported. A tag is tied to the digest by the build tool's metadata file, the platform
digests are read from the raw index the pipeline gave, the build's commit is read from the build tool's metadata file
(see [The build's commit](#the-builds-commit)), and an attestation, a signed statement about how the image was built, is
named by its digest and not verified by the record. When it was sent to Iltero Platform, Iltero Platform checks its
signature (see [The build's attestation](#the-builds-attestation)). A build belongs to no environment and deploys
nothing, so it has no change digest and nothing to approve. The commit the run's checkout was at stays in the record's
`subject.source`; it says nothing of the image.

- **Model:** `iltero_schemas.change_types.ImageBuild`

| Field | Type | Meaning |
| --- | --- | --- |
| `activity` | string | `image_build`. |
| `image` | object | The image (`ImageRef`): its `repository`, its `digest` (the index digest for an image of several platforms) and `tag_resolution`, the tag the pipeline gave, or `null` when it gave none. |
| `platform_digests` | list | The digest of each platform's image the index lists, without the build's attestation manifests: at most 64, sorted, each once, and never the image's own digest. Empty exactly for an image pushed as a single manifest. |
| `index_evidence_ref` | identifier or null | The raw index the pipeline pushed, by its `ref_id` in `evidence_refs`. `null` exactly when `platform_digests` is empty. |
| `reports` | list | The test reports the build was given (`ReportRef`, see below): at most 64, sorted by `evidence_ref`, each once. Empty for a build given no reports. |
| `build_commit` | object or null | The commit the build tool's provenance names (`BuildCommit`, see [The build's commit](#the-builds-commit)). `null` when it names none. |
| `vulnerability_scans` | object or null | The vulnerability scans the plan stage kept (`VulnerabilityScans`, see [Vulnerability scans](#vulnerability-scans)); `null` for a stage that kept no scan and requires none. |
| `attestation` | object or null | The build's attestation file (`AttestationRef`): its `evidence_ref` (a `ref_id` in `evidence_refs`, which holds the file's digest, not its bytes), `verification: not_verified`, and `sent_to_server`, `true` when the file was sent to Iltero Platform for checking, whatever its answer, and `false` when it was never sent, as on a run the tool opened. `null` when the pipeline gave none. |

`reports` entry (`ReportRef`):

| Field | Type | Meaning |
| --- | --- | --- |
| `evidence_ref` | identifier | The report file, by its `ref_id` in `evidence_refs`. |
| `format` | string | `junit` (a JUnit XML test report). |
| `image_digest` | digest | The image the pipeline says the report is about: the image's `digest` or one of its `platform_digests`. A JUnit report names no image. |

Each report the build's evaluations read (a `tests` item of their [input](#assurancecontext)) is one of the
files `reports` names, matched by its `file_digest` against the entry's `source.digest`, the digest of the file as the
pipeline gave it, never against the entry's `digest`, which is of the stored copy and changes when the copy is
redacted. The record does not hold the evaluation inputs, so it cannot check this match itself; a reader that holds
them does.

`iltero_schemas.models.image.naming.platform_digests_of(index)` reads the platform digests from the bytes of a raw
index: each manifest the index lists, by its digest, sorted and each once, without a build's attestation manifests. A
manifest is skipped only when it is annotated as one (`vnd.docker.reference.type: attestation-manifest`) and its
platform is `unknown/unknown` (`os` and `architecture` both `unknown`); a manifest with a real platform counts,
whatever its annotations say. A skipped attestation manifest names, by its `vnd.docker.reference.digest` annotation,
the platform image it describes, which must be one the index lists: "every attestation manifest of an image index
names a platform image the index lists". It raises `ValueError` for bytes that are not an image index as plain JSON
in UTF-8: a byte order mark, bytes that are not UTF-8, `NaN` or `Infinity`, nesting deeper than the reader can follow,
a key written twice, no `manifests` list, or a manifest not named by a `sha256` digest.
It raises `ValueError` before parsing for an index over 4,194,304 bytes (`MAX_INDEX_BYTES`): "an image index is at
most 4194304 bytes". It raises `ValueError` for an index that lists more than 64 distinct platform images
(`MAX_PLATFORM_DIGESTS`), the most a record keeps: "an image index lists at most 64 platform images". It is a pure
function, so every reader of the kept index computes the same list. The record model does not read the file: a reader
compares `platform_digests` with the function's result. The plan stage must keep the raw index as its `image_index`
document.

The pipeline keeps a build's files in the run's artifact store, and the record keeps each file's digest in
`evidence_refs`. Iltero never reads the pipeline's own store. The build tool's metadata file and the test reports
`reports` names are never sent to Iltero Platform; for the attestation, see [The build's
attestation](#the-builds-attestation), and for the files of the vulnerability scans, see
[Vulnerability scans](#vulnerability-scans).

`image.tag_resolution` (`TagResolution`):

| Field | Type | Meaning |
| --- | --- | --- |
| `tag` | string | The tag, as a registry accepts it: 1 to 128 characters, letters, digits, `_`, `.` and `-`, not starting with `.` or `-`. |
| `read_from` | string | `pipeline_metadata_file`: the build tool's metadata file tied the tag to the digest. |
| `read_from_evidence_ref` | identifier | That metadata file, by its `ref_id` in `evidence_refs`. No registry was asked. |

#### The build's commit

`build_commit` (`BuildCommit`) is the commit the build tool's own provenance says the image was built from. It is the
one commit the record ties to the image. `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` compares it
with the commit Iltero Platform verified for the run.

| Field | Type | Meaning |
| --- | --- | --- |
| `commit` | commit | The commit: 40 lower-case hexadecimal characters, or 64 for a repository that uses SHA-256. |
| `read_from` | string | `buildx_provenance`: the provenance summary in the Docker Buildx metadata file. |
| `evidence_ref` | identifier | That metadata file, by its `ref_id` in `evidence_refs`. |
| `verification` | string | `not_verified`. |

**Where it comes from.** The pipeline builds the image with `docker buildx build --metadata-file <file>` and gives the
file to the Iltero CLI. Buildx writes there the digest of the image it pushed (`containerimage.digest`), the names it
pushed it under (`image.name`) and, unless provenance is turned off, a summary of the build's provenance
(`buildx.build.provenance`). The commit is read from one place only:
`buildx.build.provenance.invocation.configSource.digest.sha1`. BuildKit, the engine behind Buildx, writes it there only
when the build context is a Git repository URL, so that BuildKit fetched the commit itself.

A build from a local directory, such as the common `context: .` after a checkout, gets a metadata file that names no
commit, whether provenance is in `mode=min` or `mode=max`. BuildKit keeps the local checkout's revision only in the
full provenance it pushes with the image, which this record does not read. For such a build `build_commit` is `null`.
An image label, such as `org.opencontainers.image.revision`, is never read as the commit: it is text the pipeline
wrote.

**How a reader reads it.** `iltero_schemas.models.image.buildx.build_metadata_of(metadata)` takes the bytes of the file
and returns a `BuildMetadata`: `image_digest`; `image_names`, the value of `image.name` split on commas; and `commit`,
or `None` when the file names no commit. It reads the file strictly (`iltero_schemas.models.common.strict_json`), as
`platform_digests_of` reads an index: UTF-8 with no byte order mark, each key once, and no `NaN` or other constant. It
raises `ValueError` for a file over 1,048,576 bytes (`MAX_METADATA_BYTES`), checked before the file is parsed: "a
Buildx metadata file is at most 1048576 bytes"; and for a file that is not a JSON object, that names no image digest
in `containerimage.digest`, whose `containerimage.descriptor` names another digest ("a Buildx metadata file's
containerimage.descriptor names the digest it names in containerimage.digest"), whose `image.name` is not text, or
whose commit is not a commit. It is a pure function, so
every reader computes the same result.

**How the record and the file are compared.** The record model does not read the file, so it cannot compare the two.
`iltero_schemas.change_types.check_build_metadata(build, metadata)` does. The tool that writes the record runs it, and
so does every reader given the file the record keeps: `kept_build_metadata_problems(car, build, files)`
(`iltero_schemas.change_types.image.kept_build_metadata`), which `kept_file_problems` calls, reads the file
`files.build_metadata` holds under its register digest and runs the function. It lists
`("change.build_commit.evidence_ref", ...)`, or `("change.image.tag_resolution.read_from_evidence_ref", ...)` for a
build that names no commit, with "names a build tool's metadata file that is not given, or one whose bytes have another
digest" (`METADATA_NOT_GIVEN`) or the function's message below; nothing for a build that reads neither its tag nor its
commit from such a file. Iltero Platform never receives the file, so it never runs the function. The function raises
`ValueError` unless the file:

| Rule | Refused with |
| --- | --- |
| Names the image's `digest` in `containerimage.digest`. | "the build tool's metadata file names the image's digest" |
| Names the image's `repository` with the record's tag, when there is one: one of its `image_names`, read without any `@digest` suffix and with its repository put in its one spelling, is the image's `repository` followed by `:<tag>`. | "the build tool's metadata file names the image's repository with its tag" |
| Names exactly the record's `build_commit.commit`, or no commit when `build_commit` is `null`. | "the build commit is the one the build tool's metadata file names, and only that" |

A name is put in its one spelling by `iltero_schemas.models.image.naming.in_one_spelling(repository)`, the way a tool
may have been given it: Docker Hub's host and `library` namespace are added where left out (`nginx` is
`docker.io/library/nginx`, `acme/api` is `docker.io/acme/api`), Docker Hub's other host names are written `docker.io`,
and the default port 443 is left out. A name with no tag, or one that is still not a repository, matches nothing.

**Which provenance mode to use.** Build with `--provenance=mode=min`. The commit is the same in `mode=min` and
`mode=max`: the `buildx/` conformance vectors read alike in both. `mode=max` also writes the build's arguments
(`invocation.parameters.args`) into the metadata file, and a build argument can hold a secret value.

**How strong it is.**

- The metadata file is unsigned and the pipeline's own. The commit is what BuildKit wrote there, not a commit anyone
  verified, so `verification` is always `not_verified`. The record names the file by the digest of the bytes the
  pipeline gave, so a reader given the file can read the commit again.
- On a run Iltero Platform opened, `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` compares the commit
  the record names, which the tool read from the pipeline's metadata file, with the commit Iltero Platform verified for
  the run. Iltero Platform does not check that commit against the file, which it never receives. The record's file
  digests let anyone given the pipeline's files run the checks again later.
- Only the commit is compared. The repository it names (`configSource.uri`) is not compared with the run's repository.
- A build given additional named build contexts may use files from more than that one commit.
- A record that names no tag and no build commit names no metadata file, and may keep none.

**What the check shows.** `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` reads `artifact.build_commit`
from its input: the commit, or the unknown marker `{"__unknown": true, "reason": "not_reported_by_tool"}` when the build
named none. The record holds the status to what it can be (see the last row of the key rules below):

| Run opened by | Build commit | Status | What it shows |
| --- | --- | --- | --- |
| Iltero Platform | Equals the verified commit | `pass` | The commit BuildKit wrote in its provenance is the commit Iltero Platform verified for the run. |
| Iltero Platform | Differs from the verified commit | `fail` | BuildKit names another commit. The record is kept. |
| Iltero Platform or the tool | None named (`build_commit: null`) | `unknown`, `not_reported_by_tool`; never `pass` or `fail` | Nothing: the build's provenance names no commit, as for a build from a local directory. |
| The tool | Named | `unknown`, `not_supplied_by_the_server`; never `pass` or `fail` | Nothing: only Iltero Platform verifies the run's commit. |

In every case an event that was not evaluated (`not_evaluated`) or that ended in `error` is also accepted. A `pass`
does not show that the image holds only what that commit holds: the check compares two commits, not the image's
contents.

```json
{
  "build_commit": {
    "commit": "c84e7a1000000000000000000000000000000000",
    "read_from": "buildx_provenance",
    "evidence_ref": "plan/build-metadata.json",
    "verification": "not_verified"
  }
}
```

The metadata file it is read from, in part, as Buildx wrote it for a build of a Git repository URL:

```json
{
  "buildx.build.provenance": {
    "invocation": {
      "configSource": {
        "uri": "https://github.com/docker-library/hello-world.git#master:amd64",
        "digest": {"sha1": "522bcd2faf422c60b9d20e64d7cd6d56600aec97"}
      }
    }
  },
  "containerimage.digest": "sha256:e4b3653f84a41453bb7d64680a12fddfcd00ebda7ec7323642a7773608891bdc",
  "image.name": "127.0.0.1:5000/acme/hello:min"
}
```

An image repository is written in one spelling, so that one image is never named two ways, in at most 255
characters (`iltero_schemas.models.image.naming.ImageRepository`):

| Rule | Refused with |
| --- | --- |
| It starts with its registry host: a lower-case host name holding a `.`, a host with a port, or `localhost`. Each label of the host name is at most 63 characters. An IPv6 address is not accepted. `docker.io/library/nginx`, never `nginx` or `library/nginx`. | "an image repository starts with its registry host, such as docker.io/library/nginx" |
| A port is a number from 1 to 65535, without leading zeros. | "an image repository's port is a number from 1 to 65535, without leading zeros" |
| The default port, 443, is never written. | "an image repository leaves out the default port 443" |
| Its path is lower case, with no tag or digest in it. | "an image repository is lower case, with no tag or digest" |
| Docker Hub is written `docker.io`, with no port, never `index.docker.io`, `registry-1.docker.io` or `registry.hub.docker.com`. | "an image repository on Docker Hub is written with the host docker.io" |
| On Docker Hub it names its namespace, `library` for the official images. | "an image repository on Docker Hub names its namespace, such as docker.io/library/nginx" |

Key rules:

| Rule | Refused with |
| --- | --- |
| The record's `subject.environment` is `null`, whoever opened the run. | "a build belongs to no environment" |
| `platform_digests` are sorted, each once. | "platform_digests are named once each, in order" |
| No platform digest is the image's digest. | "platform_digests are the index's children, never the index digest itself" |
| `index_evidence_ref` is set exactly when `platform_digests` is not empty. | "an image pushed as an index names both its raw index and its platform digests; an image pushed as one manifest names neither" |
| Every `ref_id` the body names is in `evidence_refs`. | "change.index_evidence_ref names a file of the record's evidence register", and the same for `attestation.evidence_ref`, `image.tag_resolution.read_from_evidence_ref` and `build_commit.evidence_ref` |
| Every report is in `evidence_refs`. | "change.reports names files of the record's evidence register" |
| `reports` are sorted by `evidence_ref`, each once. | "reports names each report once, sorted by its evidence_ref" |
| Each report's `image_digest` is the image's `digest` or one of its `platform_digests`. | "a report is about the image or one of its platform images" |
| A report's `media_type` is the type of its format (`iltero_schemas.models.image.build_reports.REPORT_MEDIA_TYPES_OF`): `application/xml` or `text/xml` for `junit`. | "a junit report is a file of type application/xml or text/xml" |
| Every report's `evidence_refs` entry has a `source` (not `null`): the file as the pipeline gave it. A `source.digest` that is neither a `sha256:` nor an `hmac-sha256:` digest is refused by the entry's model. | "a report names the file as the pipeline gave it, in its source" |
| A report is kept as the pipeline gave it, with nothing redacted (`redaction_policy: null`). | "a test report is kept as the pipeline gave it, with nothing redacted" |
| The raw index is kept as the pipeline gave it, with nothing redacted. | "the raw index is kept as the pipeline gave it, so its digest is the image's own" |
| A report nothing redacted is stored as given: its `source.digest` is its `digest`. | "a report, when nothing redacted it, is stored as the pipeline gave it" |
| No two reports share a `source.digest`. | "each report is a different file as the pipeline gave it" |
| When the record has both a tag and a build commit, both are read from the same metadata file. One file may give both. | "the tag and the build's commit are read from one build tool's metadata file" |
| The raw index, the attestation, the metadata file and each report are different `evidence_refs` entries. | "the raw index, the attestation, the build tool's metadata file and each report are different files" |
| The raw index's `media_type` is an image index type (`INDEX_MEDIA_TYPES`): `application/vnd.oci.image.index.v1+json` or `application/vnd.docker.distribution.manifest.list.v2+json`. | "the raw index is a file of type application/vnd.docker.distribution.manifest.list.v2+json or application/vnd.oci.image.index.v1+json" |
| The attestation's `media_type` is a Sigstore bundle type (`ATTESTATION_MEDIA_TYPES`): `application/vnd.dev.sigstore.bundle+json;version=0.1`, `;version=0.2` or `;version=0.3`, or `application/vnd.dev.sigstore.bundle.v0.3+json`. Versions 0.1 and 0.2 are named only with the `version` parameter; 0.3 is named either way. | "the attestation is a file of type ..." with the accepted types |
| The metadata file the tag or the build commit is read from is of type `application/json`. | "the build tool's metadata file is a file of type application/json" |
| That file is kept as the pipeline gave it: no redaction (`redaction_policy: null`), and its `source.digest` equals its `digest`. | A redacted file: "the build tool's metadata file is kept as the pipeline gave it". No `source` (`null`): "the build tool's metadata file names the digest of the file as the pipeline gave it, in its source". An unredacted file whose `source.digest` is not its `digest`: "the build tool's metadata file, when nothing redacted it, is stored as the pipeline gave it" |
| The attestation is kept the same way: no redaction, and a `source.digest` equal to its `digest`. | A redacted attestation: "the attestation is kept as the pipeline gave it, so its signature can be checked again". No `source` (`null`): "the attestation names the digest of the file as the pipeline gave it, in its source". An unredacted file whose `source.digest` is not its `digest`: "the attestation, when nothing redacted it, is stored as the pipeline gave it" |
| The raw index's `evidence_refs` digest is the image's `digest`. | "the raw index's digest is the image's digest" |
| The `plan` stage counts the one image (`counted_from: artifact_unit`), with the digest of the record's `change` as its `source_digest`. | "the plan stage counts the one image the build describes, by its digest" |
| The `plan` stage evaluates `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT`, the activity's `carried_out_matches_checked`, exactly once (see `always_evaluated` above). | "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT is evaluated once, at the plan stage, once it has reported" |
| Every event's `served_by` is `server` when Iltero Platform opened the run (`run.opened_by: server`), and `none` when the tool opened it (`local`). The verified source comes only from Iltero Platform, so in a run the tool opened it is the unknown marker. | "every evaluation of a build whose run was opened by local names served_by none", or "... opened by server names served_by server" |
| With no build commit (`build_commit: null`), on any run, the `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` event is never `pass` or `fail`, and when it is `unknown` its `status_reason` is `not_reported_by_tool`. With a build commit, on a run the tool opened, the same holds with `not_supplied_by_the_server`. An event that was not evaluated (`not_evaluated`, such as with `evaluator_unavailable`) or that ended in `error` is accepted. | "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT is unknown with reason not_reported_by_tool, never pass or fail, when the build names no commit", or "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT is unknown with reason not_supplied_by_the_server, never pass or fail, on a run the tool opened: only the server verifies the commit" |
| On a run the tool opened, an `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN` event is never `pass`, `fail` or `not_applicable`, and when it is `unknown` its `status_reason` is `not_supplied_by_the_server`. An event that was not evaluated or that ended in `error` is accepted. | "ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN is unknown with reason not_supplied_by_the_server, never pass, fail or not_applicable, on a run the tool opened: only the server checks an attestation" |
| On a run the tool opened, a kept attestation has `sent_to_server: false`. | "a run the tool opened sent the server no attestation" |
| An `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN` event passes only when the record keeps an attestation with `sent_to_server: true`. | "ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN passes only for a build whose record keeps the attestation it sent the server" |

The record does not compare any commit with the commit of the run's checkout (`subject.source.commit.sha`).

```json
{
  "activity": "image_build",
  "image": {
    "repository": "ghcr.io/acme/api",
    "digest": "sha256:798f8e3fdc1ef9c987695b91a932470cec284ec0a94ebde96ffe70c0209196ae",
    "tag_resolution": {
      "tag": "1.4.2",
      "read_from": "pipeline_metadata_file",
      "read_from_evidence_ref": "plan/build-metadata.json"
    }
  },
  "platform_digests": [
    "sha256:2b6eef8cba36a744a903bbceaac9f97f85bc4d2a00e5ff7243c2f0441e5fc1d7",
    "sha256:69ee8b80f453ff0a8ea48c870a35316d4574dc35332036c6ce4a2db79c3531d9"
  ],
  "index_evidence_ref": "plan/image-index.json",
  "reports": [
    {
      "evidence_ref": "plan/reports/junit.xml",
      "format": "junit",
      "image_digest": "sha256:798f8e3fdc1ef9c987695b91a932470cec284ec0a94ebde96ffe70c0209196ae"
    }
  ],
  "build_commit": {
    "commit": "c84e7a1000000000000000000000000000000000",
    "read_from": "buildx_provenance",
    "evidence_ref": "plan/build-metadata.json",
    "verification": "not_verified"
  },
  "attestation": {
    "evidence_ref": "plan/attestation.sigstore.json",
    "verification": "not_verified",
    "sent_to_server": false
  },
  "vulnerability_scans": null
}
```

Five starter assertions check a build at its `plan` stage, each about the `artifact` target:

| Assertion | Title | Passes when |
| --- | --- | --- |
| `ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT` | The commit the build tool's provenance names is the commit the server verified for the run | `artifact.build_commit` equals `verified_source.commit`. Its remediation: "Build the image with Buildx provenance, from the commit the run was opened for." Built in: a runner evaluates it at every build's `plan` stage (`iltero_schemas.assertions.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT`), whatever a project's own assertions are. When no verified source was supplied, or the build names no commit (`not_reported_by_tool`), it is `unknown`; see [The build's commit](#the-builds-commit). |
| `ILT.IMAGE.ARTIFACT.CHECKS.TESTS_RAN` | The pipeline gave a test report for the built image, and at least one test in it ran | Some `tests` report has more tests than skipped tests (`counts.tests` greater than `counts.skipped`) and names the image's digest or one of its platform digests. |
| `ILT.IMAGE.ARTIFACT.VULNERABILITIES.EVERY_PLATFORM_IMAGE_SCANNED` | Every platform image of the built image has a vulnerability scan that Iltero read | No `vulnerability_findings` entry has `scan_read: false`. It fails for a platform image no scan read, whatever the reason, and for one a required scanner group did not read though another group's scanner did; it passes beside a "cannot decide" marker, since the platform image was read. Not built in. See [Starters over the findings](#starters-over-the-findings). |
| `ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH` | The vulnerability scans of every platform image of the built image found no critical or high vulnerability | No `vulnerability_findings` entry holds a critical or high finding, leaving out a finding the vendor says does not affect the image (`vendor_says_not_affected: true`). Not built in. See [Starters over the findings](#starters-over-the-findings). |
| `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN` | Signed build provenance names the built image and this run's repository, commit and run | `attestation_outcome.outcome` is `verified`, its `image_digest` is `artifact.digest`, and its `ci_provider`, `ci_instance`, `repository_id`, `commit`, `ci_run_id` and `ci_run_attempt` equal `verified_source`'s. `fail` when no attestation was sent (`outcome: not_sent`) or Iltero Platform refused it; `unknown` when the value is the unknown marker. Not built in: a project adds it. See [The build's attestation](#the-builds-attestation). |

#### Vulnerability scans

`vulnerability_scans` names the vulnerability scans the plan stage of an image build kept. A **scan** is one scanner's
scan of one [platform image](#platform-manifest). The record names each scan by the files the stage kept of it, each
by its `ref_id` in `evidence_refs`: the [kept report](#imagescannerreport), the platform image's
[manifest](#platform-manifest), kept byte for byte, and, for Grype, the [package counts](#packagecounts) of the same
run. It also names the vulnerability databases the scan matched against, and the scan's **outcome**, what it shows of
the platform image (see [The scan outcome rules](#the-scan-outcome-rules)), which a reader works out again from the
kept files.

The `plan` stage of an image build keeps scanner reports (`stages_that_keep_scanner_reports` of
[`image_build`](#change-types-and-activities)), and so does that of an
[`external_image_scan`](#the-external_image_scan-body), which always names its scans. A build that names no scan has
`vulnerability_scans: null`. The rules below are those a record that names scans must also hold, whichever of the two
activities it is of: the scan rules take the four fields the two bodies share (`image.digest`, `platform_digests`,
`index_evidence_ref` and `vulnerability_scans`, `iltero_schemas.change_types.image.scan_body.ScannedImage`).

- **Model:** `iltero_schemas.models.image.vulnerability_scans.VulnerabilityScans`
- **Record rules:** `iltero_schemas.change_types.image.vulnerability_scan_checks.check_vulnerability_scans(car, build,
  activity)`
- **Kept-file checks:** `iltero_schemas.change_types.image.vulnerability_scan_problems.image_scan_problems(car, build,
  files)`

| Field | Type | Meaning |
| --- | --- | --- |
| `scanner_requirements` | list | The groups of scanners the stage requires, one scanner of each, in the shape of a stage's [`scanner_requirements`](#change-assurance-record-car): at most 16, sorted by their members, each scanner in one group at most. |
| `vulnerability_database_age_limit_days` | integer or null | How many days old a database may be, from 1 to 30 (`MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS`). In a run Iltero Platform opened, the record names one; in a run the tool opened, the one the run was given, or `null` when it was given none. |
| `scanner_pin_digest` | digest or null | The [scanner pin digest](02-conformance-vectors.md#the-scanner-pin-digest) the Iltero CLI ran the scanners under. Set exactly in a run Iltero Platform opened. |
| `scans` | list | Each scan (`ImageScan`, below): one per scanner and platform image, sorted by platform digest, then scanner, from 1 to 128 (`MAX_IMAGE_SCANS`, two scanners for each of at most 64 platform images). |

The record lists a scan of each platform image by every scanner the stage ran or requires. A required scanner that gave
no report has a scan of each platform image with no report and the reason `platform_image_not_scanned`.

In a run the tool opened, a scanner report about none of the image's platform images is recorded against every platform
image its scanner has no report about: each of those scans names the report (and, for Trivy, that platform image's
manifest) with `scan_read: false` and the one reason `scan_names_another_image`. A Trivy report given with no manifest
is recorded the same way against every platform image Trivy has no matching report for, each scan with the one reason
`scanned_image_not_confirmed`; for an image of one platform image, against that one. A report or Grype package list that
was given but that the reader refused is not kept: the scan names it (`refused_report`, `refused_package_counts`) by
its name, digest and size, which are the Iltero CLI's word, and the reader's refusal. A refused report is recorded the
same way as a report about none of the platform images. One refused Grype package list given beside several Grype
reports is named by every Grype scan that kept a report and no package counts document.

A scan (`ImageScan`):

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | `grype` or `trivy`. |
| `run_details` | object or null | What ran, who ran it and where: the run details a [scanner report](#change-assurance-record-car) names, from `tool` to `configuration_digest`, of the scan's own scanner. Every pinned image run states `outbound_network: not_blocked`. `null` exactly when the stage kept no report. |
| `platform_digest` | digest | The platform image scanned. |
| `report_evidence_ref` | identifier or null | The kept report. `null` when the stage kept none. |
| `platform_manifest_evidence_ref` | identifier or null | The platform image's manifest. `null` when the stage kept none. |
| `package_counts_evidence_ref` | identifier or null | Grype's package counts document. Always `null` for Trivy. |
| `report_time` | timestamp or null | When the scanner says it wrote the kept report. `null` exactly when the stage kept no report. |
| `databases` | list | The databases the scan matched against (`VulnerabilityDatabase`, below), in the order `DATABASES_OF` gives: `vulnerability_database` for Grype; `vulnerability_database`, then `java_database`, for Trivy. Empty when the stage kept no report. |
| `scan_read` | boolean | Whether the scan read the platform image. |
| `reasons` | list | The outcome's reasons, each once, in the order of [Markers and their reasons](#markers-and-their-reasons). |
| `refused_report` | object or null | The report given for the scan that the reader refused (`RefusedScannerFile`, below). Set exactly when the scan's one reason is `scanner_report_refused`; always `null` in a run Iltero Platform opened. |
| `refused_package_counts` | object or null | The Grype package list given beside the kept report that the reader refused (`RefusedScannerFile`). Set exactly when the scan's reasons hold `package_list_refused`; always `null` for Trivy and in a run Iltero Platform opened. |

A refused file (`RefusedScannerFile`), never kept:

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | string | The file's name as it was given, without its directories. |
| `size_bytes` | integer | The size of the file's bytes as they were given. |
| `refusal` | string | The sentence the reader refused the file with: a `ReportError` for a report, a `PackageCountsError` for a package list. At most 1,024 characters (`MAX_REFUSAL_LENGTH`), with no control character. |

A refused file is named only in a run the tool opened, and the record keeps no digest of it. A Trivy database's
metadata file given beside a refused report is not recorded: the scan names no database, and no file of the register
keeps it.

A database (`VulnerabilityDatabase`):

| Field | Type | Meaning |
| --- | --- | --- |
| `database` | string | `vulnerability_database` or, for Trivy, `java_database`. |
| `registry` | string or null | Where the database was downloaded from: the registry repository of a Trivy database, the listing address of a Grype database. `null` when the record cannot name it, as for a database of a scanner the pipeline ran. |
| `digest` | digest or null | The SHA-256 of the database the scan matched against, as the Iltero CLI checked it before and after each scan: for Trivy the database file itself (`db/trivy.db`, `java-db/trivy-java.db`), never the registry layer it was downloaded in; for Grype the archive it imported. `null` when the record cannot name it. |
| `size_bytes` | integer or null | The size of that file or archive, in bytes. `null` exactly when `digest` is. |
| `schema_version` | identifier or null | The database's schema version, as the scanner names it. `null` when the record cannot name it. |
| `built` | timestamp or marker | When the database was built, in UTC: from Grype's report, a Trivy database's metadata file, or the database Iltero Platform served. When the record cannot state it, such as for a Trivy database whose metadata file the pipeline did not give, the marker `{"__unknown": true, "reason": "vulnerability_database_build_time_not_stated"}` (`BuildTimeNotStated`). |
| `metadata_evidence_ref` | identifier or null | The kept [metadata file](#trivydatabasemetadata) of a Trivy database the build time and schema version were read from. `null` for a Grype database and when none was kept. |

The run details, the databases, the stated build times and the age limit are the record's own claim. In a run Iltero
Platform opened, nothing in the record shows they are the ones Iltero Platform served: a reader compares the
databases, the age limit and the scanner pin with those the run statement signs (see
[Comparing a record with its run statement](#comparing-a-record-with-its-run-statement)).

The model refuses a block that breaks one of these rules:

| Rule | Refused with |
| --- | --- |
| A scan names `run_details` and `report_time` exactly when it names a kept report. | "a scan names what ran and when its report was written exactly when the stage kept it" |
| The run details are of the scan's scanner. | "a scan's run details are of the scan's own scanner" |
| Only a Grype scan names a package counts document. | "only a Grype scan keeps a package counts document" |
| A scan with no kept report names no manifest and no package counts document. | "a scan with no kept report keeps no manifest and no package counts document" |
| A scan with a kept report names its scanner's vulnerability database first and, for Trivy, its Java database after it, each once. | "a scan names its scanner's vulnerability database and, for Trivy, its Java database, in that order, each once" |
| A scan with no kept report names no database. | "a scan with no kept report names no database" |
| Only a Trivy database names a metadata file. | "only a Trivy database keeps a metadata file" |
| A Grype database's build time is stated. | "a Grype database's build time is stated: the Grype report names it" |
| The reasons are each written once, in the order of their reasons. | "a scan's reasons are each written once, in the order of their reasons" |
| A scan names `refused_report` exactly when its one reason is `scanner_report_refused`. | "a scan names a refused report exactly when its one reason is scanner_report_refused" |
| A scan that names `refused_report` names no kept report. | "a scan that names a refused report keeps no report" |
| Only a Grype scan with a kept report and no `package_counts_evidence_ref` names `refused_package_counts`. | "only a Grype scan with a kept report and no kept package counts document names a refused package list" |
| A scan names `refused_package_counts` exactly when its reasons hold `package_list_refused`, which never stands beside `package_list_not_supplied`. | "a scan names a refused package list exactly when its reasons hold package_list_refused, in place of package_list_not_supplied" |
| A scan with no kept report has `scan_read: false` and the one reason `platform_image_not_scanned`, or `scanner_report_refused` when it names a refused report. | "a scan with no kept report did not read the platform image: platform_image_not_scanned, or scanner_report_refused when it names a refused report" |
| A database names its `digest` exactly when it names its `size_bytes`. | "a database names its digest exactly when it names its size" |
| A database's `registry` holds no `@`, `?` or `#`: no user information, query string or fragment. | "a database's registry address names no user information, query string or fragment: it holds no @, ? or #" |
| The scanner requirements are sorted by their members. | "the scanner requirements are sorted by their members" |
| A scanner is in one requirement at most. | "a scanner is a member of one scanner requirement at most" |
| The scans are sorted, one per scanner and platform image. | "the scans are sorted by platform digest, then scanner, one per scanner and platform image" |

The record check refuses a record whose scans break one of these rules, in this order:

| Rule | Refused with |
| --- | --- |
| The activity's plan stage keeps scanner reports: an activity whose plan stage keeps none refuses any scan. | "the plan stage of an image_build record keeps no vulnerability scan" |
| The scanner requirements name only `grype` and `trivy`. | "the scanner requirements of the plan stage of an image_build record may name only scanners of its activity: grype, trivy" |
| The scans cover every platform image of the image (those `platform_digests` lists, or the image itself for an image pushed as a single manifest) with every scanner the stage ran or requires, and nothing else. | "the vulnerability scans name one scan of every platform image of the image by every scanner the stage ran or requires, and no other" |
| Every file a scan names is in `evidence_refs`. | "a scan's report_evidence_ref names a file of the record's evidence register", and the same for `platform_manifest_evidence_ref`, `package_counts_evidence_ref`, `vulnerability_database.metadata_evidence_ref` and `java_database.metadata_evidence_ref` |
| A kept report, a package counts document and a Trivy database's kept metadata are each kept as canonical JSON of type `application/json`. | "a scan's kept report is kept as canonical JSON (RFC8785), a file of type application/json", and the same for "a package counts document" and "a Trivy database's kept metadata" |
| A platform image's manifest is of a manifest type. | "a platform image's manifest is a file of type application/vnd.docker.distribution.manifest.v2+json or application/vnd.oci.image.manifest.v1+json" |
| The manifest is kept as the registry gave it: no redaction, and a `source` whose digest is its own. | "a platform image's manifest is kept as the registry gave it, with nothing redacted"; with no `source`, "a platform image's manifest names the file as the pipeline gave it, in its source", and with another `source.digest`, "a platform image's manifest, when nothing redacted it, is stored as the pipeline gave it" |
| The manifest's digest is the scan's `platform_digest`. | "a scan names the manifest of the platform image it scanned, whose digest is the image's own" |
| Each kept report and package counts document is named by one scan only, or, in one role, by scans of one scanner that each give the same one reason: all `scan_names_another_image` or all `scanned_image_not_confirmed`, never both. No file is named as both a report and a package counts document. A Trivy report is matched to a platform image only through the manifest the stage kept for that image. | "a kept report or package counts document is the file of one scan, unless every scan that names it is of one scanner and gives the same one reason, scan_names_another_image or scanned_image_not_confirmed" |
| A package counts document named by several scans is named only by scans whose one reason is `scan_names_another_image`. Several scans may name one refused package list (`refused_package_counts`), since none of them keeps a package counts document. | "a package counts document named by several scans is named only by scans whose one reason is scan_names_another_image" |
| No scan the Iltero CLI ran (one with `run_details`) names a `scanner_platform` other than Linux or macOS, such as Windows. | "a vulnerability scan the Iltero CLI ran names a platform image scans do not run on, such as Windows: image scans run on Linux and macOS only" |
| Every scan's `run_details.scanner_platform` and every OPA evaluation's `limits.platform` of the plan stage name the same platform. | "every vulnerability scan and evaluation of the plan stage that names the platform it ran on names the same one" |
| In a run the tool opened, no `scanner_pin_digest`. | "only the vulnerability scans of a tracked run name the scanner pin they ran under" |
| In a run the tool opened, a Trivy database's build time is stated exactly when the stage kept its metadata file. | "in a local run, a Trivy database's build time is stated exactly when the stage kept its metadata file" |
| In a run Iltero Platform opened, a `scanner_pin_digest`. | "the vulnerability scans of a tracked run name the scanner pin the Iltero CLI ran them under" |
| In a run Iltero Platform opened, no `refused_report` and no `refused_package_counts`. | "in a tracked run, no scan names a report or package list the reader refused" |
| In a run Iltero Platform opened, an age limit. | "the vulnerability scans of a tracked run name the age limit their databases are measured against" |
| In a run Iltero Platform opened, every scan with a kept report was run by the Iltero CLI (`ran_by: iltero_cli`). | "in a tracked run, only the Iltero CLI runs a vulnerability scan" |
| In a run Iltero Platform opened, every scan with a kept report keeps its platform image's manifest. | "in a tracked run, every scan keeps the manifest of the platform image it scanned" |
| In a run Iltero Platform opened, every Grype scan with a kept report keeps its package counts document. | "in a tracked run, every Grype scan keeps the package counts document of its run" |
| In a run Iltero Platform opened, no scan has the reason `scan_names_another_image`, `findings_hidden_by_scanner_ignore_rules` or `scanner_run_with_other_settings`. | "in a tracked run, no scan's report is about another image, no ignore rule, ignore file or VEX document of the project's own hides a finding, and no scanner ran with settings other than the Iltero CLI's" |
| In a run Iltero Platform opened, every database names its `registry`, `digest`, `size_bytes`, `schema_version` and build time, and no metadata file. | "in a tracked run, every database a scan matched against is named by its registry, digest, size, schema version and build time, none read from a metadata file" |
| In a run Iltero Platform opened, the plan stage of a build that names scans took its reference time from Iltero Platform (`reference_time.source: server`): a database's age is measured against it. | "In a tracked run, a plan stage that holds vulnerability scans takes its reference time from the server, since a vulnerability database's age is measured against it." |
| In a run Iltero Platform opened, no scan's `report_time` is more than 300 seconds (`RUNNER_CLOCK_ALLOWANCE_SECONDS`) before that reference time, compared to the nanosecond. | "A scanner report of a tracked stage was written before the stage's reference time, allowing 300 seconds for the runner's clock: run the scan again in this stage." |

In a run Iltero Platform opened, the plan stage sends with its record, beside the raw index, each kept report
(`image_scanner_report`), each platform image's manifest once (`platform_manifest`) and each package counts document
(`package_counts`), in the order of the scans (`named_scan_documents(car, build)`). A run the tool opened sends none of
them.

The run details of each scan with a kept report are compared with the scanner pin like a scanner report's (see
[the scanner report run details](#change-assurance-record-car)): the scan's run is the pinned `container_image` run of
its scanner.

The contract's image scanner runs are for Linux and macOS only: `filled_image_scanner_run` refuses any other platform,
such as Windows, with "image scans run on Linux and macOS only, not on `<platform>`". A record is refused with
"a vulnerability scan the Iltero CLI ran names a platform image scans do not run on, such as Windows: image scans run
on Linux and macOS only" when the `scanner_platform` of a scan's run details, or of a scan its accepted build cites,
names another platform. Reading a kept report has no such limit: a run the tool opened may keep the report of a scanner
the pipeline ran on any system.

A scan of one platform image by Trivy, in a run the tool opened (digests shortened):

```json
{
  "tool": "trivy",
  "run_details": {
    "tool": "trivy",
    "tool_version": "0.76.2",
    "ran_by": "pipeline",
    "scanner_digest": null,
    "scanner_platform": null,
    "python_version": null,
    "outbound_network": null,
    "configuration_digest": null
  },
  "platform_digest": "sha256:2b6e...c1d7",
  "report_evidence_ref": "plan/scans/trivy.json",
  "platform_manifest_evidence_ref": "plan/scans/manifest.json",
  "package_counts_evidence_ref": null,
  "report_time": "2026-11-25T09:14:02.511Z",
  "databases": [
    {
      "database": "vulnerability_database",
      "registry": null,
      "digest": null,
      "size_bytes": null,
      "schema_version": "2",
      "built": "2026-11-25T06:22:21Z",
      "metadata_evidence_ref": "plan/trivy-database-metadata.json"
    }
  ],
  "scan_read": true,
  "reasons": []
}
```

##### Checking the scans against the kept files

`image_scan_problems(car, build, files)` reads every file a scan names, as the stage sent it, from
[`KeptFiles`](#the-check-a-reader-runs): each kept report (`files.reports`), manifest (`files.platform_manifests`),
package counts document (`files.package_counts`) and Trivy database's kept metadata (`files.vulnerability_database_metadata`),
each by its register entry's digest, within its limits and against the record's redaction policy. For an image pushed
as an index, it reads the platform images from the raw index (`files.image_indexes`). It then works out each scan's
outcome again, at the plan stage's reference time and against the record's age limit, and, for each plan-stage
evaluation input the stage kept, the [`vulnerability_findings`](#vulnerability-findings) part those files give. A
reader calls it through [`kept_file_problems`](#checking-a-record-against-its-kept-files), on a record whose structure
holds. It reads each input as [`kept_input_problems`](#checking-the-kept-evaluation-inputs) does
(`kept_input_reader.read_kept_input`) and leaves out an input that reader refuses, such as one without the part, which
that check lists. It returns `(where, what)` pairs, `<scan>` standing for `change.vulnerability_scans.scans.<index>`.
For a build with no scan, it reads the platform images from the raw index too, without requiring a platform for
each, and checks that each plan-stage input's part names every one of them with `scan_read: false` and
`platform_image_not_scanned` (`findings_with_no_scan`):

| Where | What | Constant |
| --- | --- | --- |
| `change.index_evidence_ref` | "names a raw index that is not given, or one whose bytes are not its register entry's", or the message of `platform_images_of` for an index it refuses | `INDEX_NOT_GIVEN` |
| `change.platform_digests` | "are not the platform images the kept raw index lists" | |
| `change.index_evidence_ref` | "names a platform image with no platform, so no scan of it can be checked against its platform" | `NO_PLATFORM` |
| `<scan>.report_evidence_ref`, `<scan>.platform_manifest_evidence_ref`, `<scan>.package_counts_evidence_ref`, `<scan>.databases.<index>.metadata_evidence_ref` | "names a file that is not given, or one whose bytes are not its register entry's", or the reader's own sentence for a file it refuses | `NOT_GIVEN` |
| `<scan>.report_evidence_ref` | "is a kept report of another scanner than the scan's" | `OTHER_SCANNER` |
| `<scan>.report_time` | "is not when the kept report says it was written", compared to the nanosecond | `OTHER_REPORT_TIME` |
| `<scan>.report_evidence_ref` | "is a report of an image whose configuration names another os, architecture or variant than the image index names for the platform image": the os and architecture, and the variant when both name one. Not checked for a scan whose one reason is `scan_names_another_image` or `scanned_image_not_confirmed` (`REPORT_NOT_SHOWN_OF_THE_PLATFORM_IMAGE`), whose report may be named by the scans of several platforms. | `OTHER_PLATFORM` |
| `<scan>.report_evidence_ref` | In a run Iltero Platform opened: "is a Grype report of a database Grype did not import from an archive (loaded_from is not manual import)" | `NOT_IMPORTED` |
| `<scan>.report_evidence_ref` | In a run Iltero Platform opened: "is a Grype report of a database built after the report was written, allowing 300 seconds for the runner's clock" | `BUILT_AFTER_THE_REPORT` |
| `<scan>.report_evidence_ref` | In a run Iltero Platform opened: "is a Trivy report that names an ignore file other than empty-ignore, the empty one the Iltero CLI writes", for a suppressed finding whose `source` is another file | `OTHER_IGNORE_FILE` |
| `<scan>.databases.<index>` | "names a database whose schema version or build time is not the one the scan's kept files name": Grype's report, or a Trivy database's kept metadata | `OTHER_DATABASE` |
| `<scan>.reasons` | "is not what the scan's kept files show of the platform image": `scan_read` and `reasons` against [`scan_outcome`](#the-scan-outcome-rules), a scan that names `refused_report` or `refused_package_counts` read as one whose file the reader refused | `OTHER_OUTCOME` |
| `<scan>.report_evidence_ref` | "is a kept report that is about a platform image of the build, named by a scan of another platform image": a kept report about a platform image is named only by that platform image's scan. A Trivy report is matched through the manifest a scan of the platform image kept. | `NAMED_BY_ANOTHER_PLATFORM_IMAGE` |
| `events.<index>.provenance.input_digest` | "carries a vulnerability_findings part that is not what the plan stage's kept scan files give" | `OTHER_FINDINGS_PART` |

A raw index that is not given, does not hold, or names a platform image with no platform ends the check. A scan whose
report, manifest, package counts or Trivy metadata is not given or refused, or whose report is of another scanner, has
no outcome worked out, nor does any other scan of its platform image, and then no `vulnerability_findings` part is
compared. The 300 seconds are `RUNNER_CLOCK_ALLOWANCE_SECONDS`, how far a runner's clock may be from the server's.

#### The build's attestation

A build-provenance attestation is a Sigstore bundle. Sigstore is an open-source service and file format for signing
software. The bundle holds a signed envelope (DSSE, Dead Simple Signing Envelope) that carries an in-toto statement, a
standard JSON statement about software artifacts. The statement names its subjects, each an artifact by its digest, and
a predicate about them. A build's provenance is the statement whose predicate is SLSA provenance (Supply-chain Levels
for Software Artifacts), such as the one GitHub's artifact attestations write. The record names the file in
`change.attestation` by its digest, of the file as the pipeline gave it; it does not hold the file's bytes. The pipeline
keeps the file. `sent_to_server` says whether the file was sent to Iltero Platform for checking, whatever its answer; it
is `false` when the file was never sent, as on a run the tool opened. `verification: not_verified` is the tool's own
view: the tool never checks the signature. Iltero Platform's answer is the build's `attestation_outcome`, in its
evaluation input, and its verdict is in the `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN` event.

**How a reader reads it.** `iltero_schemas.models.image.attestation.attestation_statement_of(bundle)` takes the bytes of
the bundle and returns an `UnverifiedAttestationStatement`: `subject_digests`, each subject's SHA-256 digest written
`sha256:<hex>`, sorted and once each, and `predicate_type`. A subject named only by another algorithm is left out.
`attestation_statement_of_payload(payload)` reads the same from the envelope's payload, the bytes its signature
covers. Neither checks the signature, the signing certificate or a transparency log (a public, append-only log of
signatures). A caller reads at most `MAX_ATTESTATION_BYTES` from the file before calling them. Each reads strictly
and raises `ValueError` for:

| Input | Refused with |
| --- | --- |
| More than 1,048,576 bytes (`MAX_ATTESTATION_BYTES`), checked before parsing. | "an attestation is at most 1048576 bytes", or "an in-toto statement is at most 1048576 bytes" for a payload |
| Not plain JSON: a key named twice, `NaN` or another constant, a byte order mark, or bytes that are not UTF-8. | The message of `iltero_schemas.models.common.strict_json`, with "an attestation" or "an in-toto statement" as its subject |
| A `mediaType` that is not a Sigstore bundle type (`iltero_schemas.models.image.naming.ATTESTATION_MEDIA_TYPES`, listed under the key rules below). | "an attestation is a Sigstore bundle that names its media type" |
| The signature of a file (`messageSignature`) instead of a signed statement. | "an attestation is a signed in-toto statement, not the signature of a file" |
| No signed envelope (`dsseEnvelope`). | "an attestation carries its statement in a signed envelope (dsseEnvelope)" |
| A plain image signature (payload type `application/vnd.dev.cosign.simplesigning.v1+json`). | "an attestation says how the image was built; a signature of the image alone says nothing" |
| Another payload type than `application/vnd.in-toto+json`. | "an attestation's envelope carries an in-toto statement (application/vnd.in-toto+json)" |
| No signature, or more than one. | "an attestation's envelope carries exactly one signature" |
| A payload that is not standard, padded base64. | "an attestation's envelope payload is base64 text" |
| A statement whose `_type` is not `https://in-toto.io/Statement/v1` or `https://in-toto.io/Statement/v0.1`. | "an attestation carries an in-toto statement of type `https://in-toto.io/Statement/v0.1` or `https://in-toto.io/Statement/v1`" |
| A predicate other than SLSA provenance (`https://slsa.dev/provenance/v1` or `https://slsa.dev/provenance/v0.2`), such as a software bill of materials. | "an attestation of a build is its SLSA provenance" |
| No subjects, or more than 1,024 (`MAX_SUBJECTS`). | "an in-toto statement names 1 to 1024 subjects" |
| A subject with no `digest` object. | "each subject of an in-toto statement names its digests" |
| A `sha256` value, even `null`, that is not 64 lower-case hexadecimal characters. | "a subject's sha256 digest is 64 lower-case hexadecimal characters" |
| No subject named by its `sha256` digest. | "an in-toto statement names at least one subject by its sha256 digest" |

**The subject.** `check_attestation_subject(image_digest, statement)` raises `ValueError` unless one subject is the
image's own digest: "the attestation names the image's own digest". For an image built for several platforms that is
the index digest, which covers every platform image. An attestation of one platform image alone does not cover the
image.

**What Iltero Platform found.** In a run Iltero Platform opened, the build's input carries `attestation_outcome`,
Iltero Platform's answer once it checked the attestation's signature. In a run the tool opened, it is the unknown
marker. `outcome` says which answer it is:

| `outcome` | Fields | Meaning |
| --- | --- | --- |
| `verified` | See below. | The signature holds, the certificate names the run's own CI identity, the statement names the image's own digest, and it is SLSA provenance. |
| `refused` | `attestation_digest`, `trust_root`, `verifier`, `verified_at` (as below), and `reason`: `not_an_attestation`, `signature_invalid`, `identity_mismatch`, `subject_mismatch` or `predicate_not_provenance` | Iltero Platform refused the attestation, for that reason. `not_an_attestation` is a file `attestation_statement_of` refuses; `identity_mismatch` is a certificate naming another CI identity than the run's. |
| `not_sent` | none | No attestation was sent with the build: the record keeps none, or keeps one with `sent_to_server: false`. |

When Iltero Platform could not check the attestation at all, such as when its trust root could not be read, the part
is the unknown marker, never `signature_invalid`.

A `verified` answer (`iltero_schemas.models.common.server_held_parts.VerifiedAttestation`) reads its commit, repository
and run from the certificate the CI system's identity was issued, never from the statement, which the job wrote:

| Field | Meaning |
| --- | --- |
| `commit`, `ci_provider`, `ci_instance`, `repository_id`, `ci_run_id`, `ci_run_attempt` | The commit and CI run the certificate names, in the shape of the verified source, without the repository's name: a repository is compared by its id only. |
| `attestation_digest` | The digest of the attestation file Iltero Platform verified: Iltero Platform's word that it is the record's attestation file. A reader that holds the record and the input compares them with `iltero_schemas.change_types.check_attestation_outcome(car, outcome)`: "the server checked the attestation the build's record keeps", or "the server was sent an attestation exactly when the build's record says it sent the one it keeps". The outcome is `not_sent` exactly when the record keeps no attestation or keeps one with `sent_to_server: false`; otherwise its `attestation_digest` is the kept file's digest. |
| `image_digest` | The subject it matched: the image's own digest. |
| `predicate_type` | `https://slsa.dev/provenance/v1` or `https://slsa.dev/provenance/v0.2`. |
| `issuer` | Who issued the CI system's identity token, such as `https://token.actions.githubusercontent.com`. |
| `source_ref` | The Git reference the run was for, such as `refs/heads/main`. |
| `signer_identity`, `signer_commit` | The workflow that signed, by its path and reference, and the commit that workflow file was at. |
| `build_config` | The workflow the run started from. |
| `signed_by_same_job` | `true` when the job's own workflow signed, `false` when a workflow separate from the job did. |
| `runner_environment` | `ci_hosted`, a runner the CI system runs, or `self_hosted`, one the CI system's user runs on their own machine. |
| `signed_at`, `timestamp_source`, `log_entry` | When it was signed, and who says so: `transparency_log`, with the log's `log_entry` (`log_id`, `log_index`), or `timestamp_authority`, with no log entry. A timestamp authority is a service that signs the time a signature was made. `log_entry` is set exactly for `transparency_log`: "an attestation names its transparency log entry exactly when the log timed its signature". `signed_at` is no later than `verified_at`: "an attestation was signed no later than the server verified it". |
| `trust_root` | The trust root, the certificates and keys the signature was checked against: its `name` and the `digest` of its contents. |
| `verifier`, `verified_at` | What verified it (`name`, `version`), and when. |

**What a pass shows and what it does not.**

- A pass shows that a job holding the run's CI identity signed the image's own digest. A signature made in the job's
  own workflow (`signed_by_same_job: true`) does not show which image the job meant to sign. A workflow separate from
  the job, such as a reusable workflow, ties the digest to the build only when it builds the image or computes the
  digest itself, rather than signing a digest the job gives it.
- `ILT.IMAGE.ARTIFACT.PROVENANCE.SIGNED_PROVENANCE_MATCHES_RUN` compares the CI run and its attempt as well as the
  commit, so an attestation from another run of the same commit fails, and a build that sends none fails.
- It does not read `signed_by_same_job`, `runner_environment` or `signer_identity`. A project that needs a separate
  signer or a hosted runner writes its own assertion on them.
- A `self_hosted` runner is a machine the CI system's user runs, a weaker guarantee than a runner the CI system runs.
- A signature made with a key, not a CI identity, names no repository or commit, so it never gives a `verified`
  answer.
- A pass shows who signed the image's digest, not what the image holds.
- A private repository's build signed with the public Sigstore service writes its repository and workflow names to
  a public transparency log.

### The `external_image_scan` body

The `change` of a record whose activity is `external_image_scan`: the image a run scanned, an image another party built,
such as a vendor's, and the vulnerability scans of each of its platform images. An organization runs it to read what
the scanners find in one digest. It builds nothing and deploys nothing, belongs to no environment, and has no change
digest and nothing to approve.

The record is not a build: it names no tag, no build tool's metadata file, no commit, no attestation and no test
report, since nothing ties any of them to an image this run did not build. It says what the scanners found in that digest
on the day of the scan, never who built the image or from what. A server never takes such a record for a build: an
acceptance of an external image cites only records of this activity, and an accepted build only records of
`image_build`.

- **Model:** `iltero_schemas.change_types.ExternalImageScan`
- **Declaration:** `iltero_schemas.change_types.EXTERNAL_IMAGE_SCAN` (see [Change types and
  activities](#change-types-and-activities))

| Field | Type | Meaning |
| --- | --- | --- |
| `activity` | string | `external_image_scan`. |
| `image` | object | The image (`DeployedImageRef`): its `repository` and its `digest` (the index digest for an image of several platforms). No tag. |
| `platform_digests` | list | As for an [`image_build`](#the-image_build-body): the digest of each platform's image the index lists, at most 64, sorted, each once. Empty exactly for an image pushed as a single manifest. |
| `index_evidence_ref` | identifier or null | The raw index the pipeline pushed, by its `ref_id` in `evidence_refs`. `null` exactly when `platform_digests` is empty. |
| `vulnerability_scans` | object | The vulnerability scans the plan stage kept (`VulnerabilityScans`, see [Vulnerability scans](#vulnerability-scans)). Always present: a run that ran no scanner lists each platform image with the reason `platform_image_not_scanned`. |

Every rule of the vulnerability scans, of the kept files and of the scan outcomes is that of an `image_build`'s
(see [Vulnerability scans](#vulnerability-scans)). The `plan` stage of a record has `run_type: scan`, takes its
reference time from the server in a run Iltero Platform opened, and evaluates the two
`ILT.IMAGE.ARTIFACT.VULNERABILITIES.*` starters, never the starters that read a build's test reports, commit or
attestation. A server chooses which starters it requires of a scan run. Its run statement names the image the run was
opened for in its settings (`scanned_image`, see [Run statement](#run-statement)). The record rules, beside those of
the scans:

| Rule | Refusal |
| --- | --- |
| The body has none of the fields of an `image_build` that are not in the table above, and its `image` has no `tag_resolution`. | "Extra inputs are not permitted" (the field's path) |
| An image pushed as an index names both its raw index and its platform digests; an image pushed as one manifest names neither. | "an image pushed as an index names both its raw index and its platform digests; an image pushed as one manifest names neither" |
| The raw index is an entry of the evidence register, of an index type, kept as the pipeline gave it, and its digest is the image's. | "change.index_evidence_ref names a file of the record's evidence register"; "the raw index is a file of type application/vnd.docker.distribution.manifest.list.v2+json or application/vnd.oci.image.index.v1+json"; "the raw index's digest is the image's digest"; "the raw index is kept as the pipeline gave it, so its digest is the image's own" |
| The record names no environment. | "a scan of an external image belongs to no environment" |
| The `plan` stage counts the one image (`counted_from: artifact_unit`), with the digest of the record's `change` as its `source_digest`. | "the plan stage counts the one image the scan describes, by its digest" |
| Every event's `served_by` is `server` when Iltero Platform opened the run, and `none` when the tool opened it. | "every evaluation of a scan whose run was opened by server names served_by server" (the run's opener and the value are the record's) |
| The `plan` stage evaluates no built-in assertion of another activity. | "ILT.IMAGE.ARTIFACT.SOURCE.BUILD_COMMIT_MATCHES_VERIFIED_COMMIT is a built-in assertion of another activity, not of external_image_scan" (the id is the assertion's) |

### The `image_deploy` body

The `change` of a record whose activity is `image_deploy`: one deployment of a built container image to one
environment, in one unit. The image was checked when it was built, so the record starts at the `pre_deploy` stage,
where the change is approved. Its change digest names the image, by its repository and digest, in the record's unit
and environment.

The record keeps what each party reported:

- **The build.** Iltero Platform finds the build of the image by its digest and accepts it against the environment's
  accepted build sources. The record copies the build as Iltero Platform served it (`build`), and never names a build a
  pipeline chose. A record of a run the tool opened names none. At `pre_deploy`,
  `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` checks that there is one (see the built-in assertions below).
- **An external image.** An environment can accept an image by its repository and digest in place of an accepted
  build, such as a vendor's image. One person asks for the acceptance and a different person approves it. The record
  copies the acceptance as Iltero Platform served it (`accepted_external_image`), and it never names both a build and an
  acceptance. At `pre_deploy`, `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` checks that the
  acceptance is of the deployed image, and `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` is then not
  applicable. The acceptance stands in for the build check only. It names the scan run of the digest that Iltero
  Platform chose, when the organization ran one, and the vulnerability checks read the findings of that scan; with no
  scan run they read `unknown` (see [Accepted external image](#accepted-external-image)).
- **The deployment.** The Iltero CLI talks to no cluster and no deploy tool. The pipeline declares the repository
  and digest it deployed. The deployment, and when it happened, are the pipeline's word: the record names no time for
  it, and the `post_deploy` stage was observed no earlier than the pipeline reported it.
- **The reading of the workload.** After the deployment, the pipeline reads the workload that runs the image and writes
  what it found to files the Iltero CLI reads. The record names no time for the reading: the `post_verify` stage's
  `observed_at` is the latest it can have happened. It copies the state of the
  workload's rollout, lists every container of the workload's pod template and says which ones it compares, and lists
  what every container of every pod of the workload runs. The record keeps the files the reading was taken from as JSON
  files in its evidence register: the workload object read before and after the pods were listed, the pod list and, for
  a Deployment, its ReplicaSets, redacted under the record's redaction policy. A workload is a Kubernetes Deployment,
  StatefulSet or DaemonSet: a controller that rolls out the pods running the image. An OpenShift DeploymentConfig is not
  accepted.
- **The pods a reading lists.** A reading lists the pods the workload controls, found by their controller owner
  reference: the reference Kubernetes sets on an object to name the controller that manages it. A StatefulSet's or
  DaemonSet's pods name the workload itself; a Deployment's pods name one of its ReplicaSets, which names the
  Deployment. A pod with any other controller, or with none, is not listed.
- **The containers a reading compares.** A container is compared by its image reference's repository, in its one
  spelling: one that names the deployed repository is always compared, in the template or in a pod, and so is a pod's
  container whose template container is compared. A container that only the pods have, not the template, such as a
  sidecar added to the pods when they were created or a debugging container, is recorded with its digest; when its
  image reference names another repository, it is not compared, so its image does not decide
  `ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE`.

- **Model:** `iltero_schemas.change_types.ImageDeploy`, with its parts in `iltero_schemas.models.image.deploy`

| Field | Type | Meaning |
| --- | --- | --- |
| `activity` | string | `image_deploy`. |
| `digest` | digest | The [change digest](#the-change-digest). Approvals bind to it. |
| `image` | object | The image the change deploys, in the shape of an `image_build` record's `image` (`ImageRef`): its `repository`, its `digest` (the index digest for an image of several platforms) and `tag_resolution`, the tag the pipeline gave, or `null`. |
| `build` | object or null | The build Iltero Platform accepted for the environment (`AcceptedBuild`, see below). `null` in a run the tool opened, and when Iltero Platform accepted no build of the image. In the evaluation input of a run the tool opened, `build` is the unknown marker with reason `not_supplied_by_the_server`. |
| `accepted_external_image` | object or null | The external image the environment accepted by its repository and digest, in place of an accepted build (`AcceptedExternalImage`, see [Accepted external image](#accepted-external-image)). `null` in a run the tool opened, when Iltero Platform accepted none, and always beside a `build`. In the evaluation input of a run the tool opened, it is the unknown marker with reason `not_supplied_by_the_server`, exactly when `build` is. |
| `vulnerability_scan_settings` | object or null | The scanner groups and database age limit the environment holds the deploy's vulnerability checks to (`VulnerabilityScanSettings`, see [Cited vulnerability scans](#cited-vulnerability-scans)). Set exactly when Iltero Platform opened the run and accepted a build or an external image for the image, whether or not it names scans: the environment's groups, possibly none, and its age limit. `null` for a run the tool opened and for a deploy with neither. |
| `deployment` | object or null | The image the pipeline reports it deployed (`ImageDeployment`, see below). Present exactly when the `post_deploy` stage has reported. |
| `drift_check` | object or null | What one reading of the workload found (`ImageDriftCheck`, see below). Present exactly when the `post_verify` stage has reported. |

`build` (`AcceptedBuild`):

| Field | Type | Meaning |
| --- | --- | --- |
| `run_id` | UUID | The run that built the image. |
| `record_digest` | digest | The digest of that build's record. |
| `platform_digests` | list | The digest of each platform's image the build's index lists: at most 64, sorted, each once, and never the image's own digest. |
| `platforms` | list | The platform the build's index names for each of `platform_digests`, in the same order (`PlatformOfImage`, below). Empty exactly when `platform_digests` is. |
| `verified_commit` | commit | The commit Iltero Platform verified for the build: the `verified_source.commit` it served in the build's evaluation input. |
| `build_commit` | commit or null | The commit the image's build metadata names, `null` when it names none. Accepting a build does not require it to be `verified_commit`, so a review of the verified commit speaks for the image only when the two agree (see [Commit review](#commit-review)). |
| `repository` | object | The repository the build's verified source names, as its git host names it (see [Git repository](#git-repository)). Iltero Platform maps the CI system's repository to the git host's. |
| `vulnerability_scans` | list or null | The vulnerability scans of each platform image of the build, as the build's record names them (see [Cited vulnerability scans](#cited-vulnerability-scans)): one entry per platform image, sorted by digest, those `platform_digests` lists, or the image itself for an image pushed as a single manifest. `null` when the build names no such scans. |
| `scanner_pin_digest` | digest or null | The [scanner pin digest](02-conformance-vectors.md#the-scanner-pin-digest) the build's scans ran under, as the build's record names it. Set exactly when `vulnerability_scans` is. |

A platform image's platform (`PlatformOfImage`, `iltero_schemas.models.image.naming`):

| Field | Type | Meaning |
| --- | --- | --- |
| `digest` | digest | The platform image: one of the `platform_digests` beside it. |
| `platform` | string or null | `os/architecture`, with the variant after a third `/` (`linux/arm/v7`), as the image's index names it; at most 128 characters (`MAX_PLATFORM_LENGTH`) with no control character. `null` when the index names no platform for the platform image. |

A reader reads the platform of each platform image from here, never from the digest. A platform an index names that is
not plain text of at most 128 characters is refused when the index is read (`platform_images_of`): "must not contain
control characters", "a platform name is at most 128 characters".

#### Accepted external image

An environment accepts an image by its repository and digest in place of an accepted build. The server serves the
latest acceptance in force for one digest in one environment. The acceptance is a policy choice of this contract, so
each one is reviewed at least once a year: it holds at most 365 days from its approval, the longest an exception holds.

- **Model:** `iltero_schemas.models.image.external_images.AcceptedExternalImage`

`accepted_external_image` (`AcceptedExternalImage`):

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | identifier | Names the approval, so an auditor can ask Iltero Platform for it. |
| `repository`, `digest` | string, digest | The accepted image, the repository in its one spelling. They are the deployed image's. |
| `platform_digests` | list | The digest of each platform's image the image's index lists, as Iltero Platform read them from the registry when the acceptance was approved: at most 64, sorted, each once, never the image's own digest. Empty for an image pushed as a single manifest. The pipeline never names them. |
| `platforms` | list | The platform of each of `platform_digests`, in the same order, as the image's index names it (`PlatformOfImage`, above). |
| `reason` | text | Why the environment accepts the image. |
| `requested_by`, `approved_by` | object | Who asked for the acceptance and who approved it, each an Iltero user by the pseudonym Iltero issued them (`Pseudonym`: `provider`, always `iltero_pseudonym`, and `id`, a UUID). |
| `approved_at`, `expires_at` | timestamp | When the acceptance was approved, and when it expires. |
| `approver_and_run_starter` | string | Whether the approver is the run's starter, as an exception's field of the same name says: `same_user`, `different_users` or `could_not_tell`. The requester is never judged. |
| `scan_runs` | object | How many scan runs of the digest the organization had opened when the deploy run opened, and the digest of their ids (`ScanRunsOfTheImage`, below). Always present. |
| `scan` | object or null | The scan run Iltero Platform named for the deploy (`ExternalImageScanRun`, below). `null` when no scan run of the digest was accepted, and always when `scan_runs.count` is 0. |

The scan runs of the digest (`ScanRunsOfTheImage`, `iltero_schemas.models.image.external_images`):

| Field | Type | Meaning |
| --- | --- | --- |
| `count` | integer | How many scan runs of the accepted repository and digest the organization had opened when the deploy run opened, 0 or more. It counts every one, including a run opened but never recorded and one whose record Iltero Platform refused. |
| `run_ids_digest` | digest | The digest of the canonical JSON list of the ids of those runs, sorted (`scan_run_ids_digest`). Iltero Platform lists the same ids beside the acceptance, so an auditor recomputes the digest and sees that the list is whole. For a `count` of 0 it is the digest of the empty list. |

The scan run the deploy cites (`ExternalImageScanRun`):

| Field | Type | Meaning |
| --- | --- | --- |
| `run_id` | UUID | The scan run. |
| `record_digest` | digest | The digest of its plan-stage record. That this record is of an `external_image_scan` run that Iltero Platform accepted is a rule of Iltero Platform: the scan run names no activity, so a verifier checks it only by reading the record `record_digest` names. |
| `repository`, `digest` | string, digest | The image the scan run's settings named (`RunSettings.scanned_image`). They are the acceptance's. |
| `verified_source` | object | The CI repository and the pipeline definitions that ran the scan, as the scan run's statement signs them (the Verified source item of the evaluation input, `VerifiedSource`). |
| `scanned_at` | timestamp | When the scan was made: the `token_issued_at` of its plan stage, as the scan run's statement signs it. |
| `vulnerability_scans` | list | The cited scans of each platform image, exactly as `AcceptedBuild.vulnerability_scans` names them (see [Cited vulnerability scans](#cited-vulnerability-scans)): one entry for each of the acceptance's `platform_digests`, or for the image itself when it was pushed as a single manifest. |
| `scanner_pin_digest` | digest | The [scanner pin digest](02-conformance-vectors.md#the-scanner-pin-digest) the scans ran under. |

A scan run is a tracked run of the `external_image_scan` activity, of no environment. That only a pipeline the
acceptance or the environment allows opens a scan run is a rule of Iltero Platform: the contract signs the scan run's
verified source so that an auditor sees which repository and pipeline definition ran the scan. A run statement refuses
allowed pipeline definitions for a run of no environment, so a scan run's verified source is never admitted by a
protected tag. An acceptance cites only records of `external_image_scan` runs, and an accepted build only records of
`image_build` runs, so a build of the same digest is never cited as the scan, nor a scan as a build.

**Which scan run is cited.** `iltero_schemas.models.image.scan_run_choice.scan_run_to_cite(candidates)` chooses among
the scan runs Iltero Platform accepted of the digest (it read the plan-stage record and kept it), each a
`ScanRunCandidate` of a run id (a lowercase UUID), its `scanned_at` and `read_every_platform_image_decided`.
`iltero_schemas.models.image.scan_run_choice.read_every_platform_image_decided(platform_images)` derives it from the
run's `vulnerability_scans`, so Iltero Platform and a verifier compute it alike: every platform image has a kept scan
(none holds the marker `platform_image_not_scanned`), and no kept scan gives a reason nothing fills (a reason of the kind
`cannot decide`). It cites the most recent run that read every platform image without an undecided result, and only
when none did, the most recent accepted run; it cites none when there is no candidate. The most recent is by
`scanned_at`, Iltero Platform's own time, never by the order the records arrived in; of two scans made at the same
time, the greater run id counts as the more recent. No approval, starter result or choice of the pipeline decides which
run is cited, so running a scan again cannot make Iltero Platform name a better one, and a scan that is empty or broke
cannot hide one that read every platform image. The conformance vectors `scan_run_choice/cases.json` hold cases of the
choice, of the derivation and of the digest of the ids.

**What the deploy reads.** The deploy's vulnerability checks read the cited scan's findings at the deploy's own
reference time, against the environment's scanner groups and database age limit, as they read an accepted build's (see
[Cited vulnerability scans](#cited-vulnerability-scans)). No limit on a scan's age exists beyond the database age limit:
a database is built before the scan that uses it, so a scan older than the environment's
`vulnerability_database_age_limit_days` has a database older than the limit, its platform images read
`vulnerability_database_older_than_limit`, and the checks are `unknown`. A served exception covers the findings of an
external image when it is [about findings](#an-exception-about-findings) for the external images of the image's
repository, the repository the server accepted the image from. Without one, a failed vulnerability check on an
accepted external image cannot be waived: deploy a new image, run in advisory mode, or do not deploy.
`iltero_schemas.models.image.database_age.scan_age_days(scanned_at, reference_time)` gives a scan's age in whole days,
rounded down as a database's is.

| Rule | Refused with |
| --- | --- |
| The requester and the approver are two Iltero users. | "an external image is accepted by someone other than who asked for it" |
| `expires_at` is after `approved_at`, and at most 365 days after it (the rule of an exception, held by one function, `exception_terms.duration_problem`). | "an accepted external image expires after it is approved", "an accepted external image holds at most 365 days from its approval" |
| In an evaluation input, `platform_digests` are those of the accepted build or of the accepted external image, `null` when the server accepted neither, and the unknown marker exactly when `build` is. | "change.platform_digests are those of the accepted build or of the accepted external image, null when the server accepted neither, and the unknown marker exactly when change.build is" |
| The platform digests are sorted, each once, and none is the image's digest. | "platform_digests are named once each, in order", "platform_digests are the index's children, never the index digest itself" |
| `platforms` name the platform of each platform digest, once each, in the same order. | "platforms name the platform of each of platform_digests, once each, in the same order" |
| The acceptance is of the deployed image. | "an accepted external image names the repository and digest of the deployed image" |
| A count of 0 names the digest of the empty list of ids, and a count of 1 or more never does. | "no scan run of the image holds the digest of the empty list of ids", "scan runs of the image are not the digest of the empty list of ids" |
| A scan run is named only when the organization ran one. | "an accepted external image names a scan run only when the organization ran one" |
| The scan run is of the acceptance's repository and digest. | "the scan run an accepted external image names is of its repository and digest" |
| The scan run names each platform image of the acceptance once, sorted by digest, or the image itself for an image pushed as a single manifest. | "vulnerability_scans names each platform image once, sorted by digest: those platform_digests lists, or the image itself for an image pushed as a single manifest" |
| The scan run's verified source is not admitted by a protected tag: a scan run belongs to no environment and lists no allowed pipeline definitions, so its `job_definition_admitted_by_protected_tag` is `null`. | "a scan run of an external image names no allowed pipeline definition, so its verified source is not admitted by a protected tag" |
| A record and an evaluation input never name an accepted build and an accepted external image. | "an image deploy names an accepted build or an accepted external image, never both" |
| In an evaluation input, `build` and `accepted_external_image` hold the unknown marker together. | "change.build and change.accepted_external_image hold the unknown marker together: both hold it only in a run no server opened" |
| A run the tool opened names no accepted external image. | "a run the tool opened names no build and no accepted external image: only the server accepts one for the environment" |

The run statement signs the acceptance in the unit (`accepted_external_image`), in force when the run opened. An
environment's policy can refuse an acceptance approved by the run's starter (see the setting
[`exceptions_approved_by_the_run_starter`](#run-statement)). A record that names an acceptance has the note
`external_image_accepted_by_its_digest` when it names no scan and is compared with a run statement that signs the same
acceptance: "The deployed image was accepted by its digest in place of an accepted build, and no scan of it can be
read." One that names a scan has the note `external_image_scanned`: "The deployed image was accepted by its digest in
place of an accepted build. Its vulnerability checks read the most recent scan run of this digest that read every
platform image without an undecided result, or the most recent one when none did, run by the organization's pipeline
with the Iltero CLI. A scan shows what the scanners found in that digest on
that day, not who built it or from what." The record names no time the run opened, so a record alone is not held to the
acceptance being in force; the run statement signs the run's opening and holds it (`approved_at` no later than
`run.opened_at`, `expires_at` after it, and `scan.scanned_at` no later than `run.opened_at`, equal counting).

`deployment` (`ImageDeployment`):

| Field | Type | Meaning |
| --- | --- | --- |
| `repository`, `digest` | string, digest | The image the pipeline reports it deployed, the repository in its one spelling. |
| `reported_by` | string | `pipeline`. |

`drift_check` (`ImageDriftCheck`):

| Field | Type | Meaning |
| --- | --- | --- |
| `run_id` | UUID | The run the reading was taken for: the record's `run.id`. |
| `change_digest` | digest | The change the reading was taken for: the record's `change.digest`. |
| `workload` | object | The workload read, in the shape of the platform that runs it (see below). |
| `rollout` | object | The state of the workload's rollout when it was read, in the shape of the workload's kind (see below). |
| `template_containers` | list | Every container of the workload's pod template (`TemplateContainer`, see below): from 1 to 256, sorted by `name`, each once. Containers the reading does not compare are listed too. |
| `containers_read` | list | What the containers of the pods listed ran (`ContainerRead`, see below): at most 1,024 entries, naming at most 10,000 pods and at most 100,000 containers of pods (a pod counted once for each of its containers). Pods whose container shares its name, role, image reference, comparison, digest, pod state and revision share one entry. Empty when the reading listed no pod. |
| `live_pods_read` | integer | The number of pods `containers_read` lists whose `pod_state` is `live`. |
| `pods_resource_version` | identifier | The version the cluster gave the pod list read (its resource version). |
| `workload_before_pods_listing_evidence_ref` | identifier | The workload object as read before the pods were listed, by its `ref_id` in `evidence_refs`. |
| `workload_after_pods_listing_evidence_ref` | identifier | The workload object as read after the pods were listed, by its `ref_id` in `evidence_refs`. |
| `pods_evidence_ref` | identifier | The pod list read, by its `ref_id` in `evidence_refs`. |
| `pod_owners_evidence_ref` | identifier or null | The objects that own the pods, by their `ref_id` in `evidence_refs`: a Deployment's ReplicaSets. `null` for a workload that owns its pods itself, a StatefulSet or a DaemonSet. |

These are the files the reading was taken from (`ImageDriftCheck.files_read`), each a different file. The contract
checks each file's place in the evidence register, as the rules below say. It does not read their contents: it does
not check that the two workload reads agree, or that the pod owners lead to the workload.

`workload` (`KubernetesWorkload`, in `iltero_schemas.models.image.kubernetes`, the one shape of `Workload` in this
version; another platform adds its own):

| Field | Type | Meaning |
| --- | --- | --- |
| `platform` | string | `kubernetes`. |
| `cluster_id` | identifier | The cluster read, by the id of its `kube-system` namespace. |
| `kind` | string | `deployment`, `stateful_set` or `daemon_set`. Any other kind is refused, such as `deployment_config`. |
| `namespace`, `name` | identifier | The workload's namespace and name in the cluster. |
| `uid` | UUID | The workload object's own id. A workload deleted and created again under the same name has another. |

`rollout` (`KubernetesRollout`, in `iltero_schemas.models.image.kubernetes`, the one shape of `Rollout` in this
version): one shape per workload kind, told apart by `kind`, which is the workload's `kind`. The reading copies the
counts the workload's status reported, each read in the same request as its pod template; a count the status left out is
written as 0. `complete` and `expected_live_pods` are worked out from the counts, and a reading whose values differ is
refused. Every kind carries:

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `deployment`, `stateful_set` or `daemon_set`. |
| `resource_version` | identifier | The version the cluster gave the workload object read (its resource version), so the reading names the state it was taken from. |
| `generation` | integer | The generation of the workload's spec: Kubernetes raises it on every change to the spec. |
| `observed_generation` | integer | The generation the workload's controller last acted on. |
| `complete` | boolean | Whether the rollout had finished when it was read: `observed_generation` is at least `generation`, and the kind's counts show it finished, as the table below says. This is the test `kubectl rollout status` applies. |
| `expected_live_pods` | integer | The live pods the workload has once its rollout has finished, as the table below says. |

Each kind adds its own counts and settings, all integers from 0 unless the table says otherwise:

| `kind` | Fields it adds | Finished when | `expected_live_pods` |
| --- | --- | --- | --- |
| `deployment` (`DeploymentRollout`) | `desired_replicas`, `replicas`, `updated_replicas`, `available_replicas`; `paused` (boolean); `strategy` (`rolling_update` or `recreate`) | `paused` is `false`, and `updated_replicas`, `replicas` and `available_replicas` all equal `desired_replicas`. A paused rollout never finishes. | `desired_replicas` |
| `stateful_set` (`StatefulSetRollout`) | `desired_replicas`, `replicas`, `updated_replicas`, `available_replicas`; `current_revision`, `update_revision` (identifiers, or null while the status names none); `strategy` (`rolling_update` or `on_delete`); `partition` | `strategy` is `rolling_update`, `partition` is 0, `updated_replicas` and `available_replicas` equal `desired_replicas`, and `update_revision` is not null and equals `current_revision`. A partitioned or `on_delete` rollout leaves pods on the old revision on purpose, so it never finishes. | `desired_replicas` |
| `daemon_set` (`DaemonSetRollout`) | `desired_number_scheduled`, `current_number_scheduled`, `updated_number_scheduled`, `number_available`, `number_misscheduled`; `strategy` (`rolling_update` or `on_delete`) | `strategy` is `rolling_update`, `updated_number_scheduled` and `number_available` equal `desired_number_scheduled`, and `number_misscheduled` is 0: no pod runs on a node the daemon set no longer selects. An `on_delete` rollout never finishes. | `desired_number_scheduled` |

`template_containers` entry (`TemplateContainer`):

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | identifier | The container's name in the pod template. |
| `role` | string | What the container is to its pod: `app`, one of its containers; `init`, an init container that runs to completion before them; or `sidecar`, an init container that keeps running beside them. |
| `image_reference` | string | The image the pod template names for the container, with its repository in its one fully qualified spelling (`ImageReference`, in `iltero_schemas.models.image.naming`): the repository under the image repository rules of the [`image_build` body](#the-image_build-body), then, optionally, a `:tag`, an `@digest`, or both, such as `ghcr.io/acme/api:1.4.2@sha256:…`. The reader rewrites the pod template's reference into that spelling: a name with no registry host is on `docker.io`, and a name of one path segment is under `docker.io/library/`, so `nginx:1.25` is written `docker.io/library/nginx:1.25` and `fluent/fluent-bit:3.1.4` is written `docker.io/fluent/fluent-bit:3.1.4`; a Docker Hub alias (`index.docker.io`, `registry-1.docker.io`, `registry.hub.docker.com`) is written `docker.io`; and the default port `:443` is left out. A reference in any other spelling is refused. A bare repository, with no tag or digest, is accepted. The repository is at most 255 characters, and the whole reference at most 456 (`REFERENCE_MAX_LENGTH`). |
| `compared` | boolean | Whether the reading compares the image the container runs. A container whose `image_reference` names the deployed repository (`change.image.repository`), in its one spelling, is always compared. |

`containers_read` entry (`ContainerRead`): one container as the pods listed ran it.

| Field | Type | Meaning |
| --- | --- | --- |
| `name` | identifier | The container's name in the pod. |
| `role` | string | `app`, `init` or `sidecar`, as in `template_containers`, or `ephemeral`: a debugging container added to the running pod. |
| `image_reference` | string | The image the pod names for the container, in the spelling of `template_containers`. It is the pod's own, which can differ from the template's. |
| `compared` | boolean | Whether the reading compares the image the container runs. A container whose `image_reference` names the deployed repository is always compared, and so is one whose template container of the same name is compared. |
| `digest` | digest or marker | The digest of the image the container runs, from the container's status. The unknown marker `{"__unknown": true, "reason": "not_reported_by_tool"}` when the status names no registry digest. |
| `pod_state` | string | `terminating` for a pod being deleted, `finished` for a pod whose containers have all stopped, and `live` for any other. |
| `revision` | identifier or null | The pod's template revision: its `pod-template-hash` or `controller-revision-hash` label. `null` for a pod with neither label. |
| `pods` | list | The pods that ran the container this way, by name: from 1 to 10,000, sorted, each once. |

Entries are sorted by their fields in the order the table gives them: `name`, `role`, `image_reference`, `compared`,
`digest`, `pod_state`, then `revision` (`ContainerRead.sort_key`), and no two entries share all seven. In that order
`compared` sorts `false` before `true`, and a `digest` that is the unknown marker and a `null` revision sort first.

A container's running digest is the one the container runtime reports. Depending on the runtime, that is the index
digest or the digest of the platform's image, so either one stands for the deployed image.

Key rules:

| Rule | Refused with |
| --- | --- |
| A record of a run the tool opened (`run.opened_by: local`) has `build: null`. | "a run the tool opened names no build: only the server accepts one for the environment" |
| `build.platform_digests` are sorted, each once, and none is the image's digest. | "platform_digests are named once each, in order", "platform_digests are the index's children, never the index digest itself" |
| `build.platforms` name the platform of each platform digest, once each, in the same order. | "platforms name the platform of each of platform_digests, once each, in the same order" |
| `image.repository` and `deployment.repository` follow the image repository rules of the [`image_build` body](#the-image_build-body). | "an image repository starts with its registry host, such as docker.io/library/nginx", and the other messages of that table |
| A tag's metadata file is in `evidence_refs`. | "change.image.tag_resolution.read_from_evidence_ref names a file of the record's evidence register" |
| `deployment` is set exactly when the `post_deploy` stage has reported. | "a record describes the deployment exactly when its post-deploy stage has reported" |
| The `post_deploy` stage counts the one deployment, with the digest of `change.deployment` as its `source_digest`. | "the post_deploy stage must count the one deployment by its digest" |
| `drift_check` is set exactly when the `post_verify` stage has reported. | "a record carries its drift check exactly when its post-verify stage has reported" |
| `drift_check.run_id` is the record's `run.id`. | "the drift check names the record's run" |
| The `post_verify` stage counts the one deployment, with the digest of `change.drift_check` as its `source_digest`. | "the post_verify stage must count the one deployment by the drift check that read it" |
| `drift_check.rollout.kind` is `drift_check.workload.kind`. | "rollout is the state of the workload's kind of rollout" |
| `rollout.complete` is what the counts give, as the `rollout` tables say. | "rollout.complete is whether the rollout's counts show it finished" |
| `rollout.expected_live_pods` is what the counts give, as the `rollout` tables say. | "rollout.expected_live_pods is the live pods the rollout's counts call for" |
| `drift_check.template_containers` lists at least one container, and names each once, sorted by `name`. | "template_containers lists each container of the pod template once, sorted by name"; an empty list is refused as too short |
| `drift_check.containers_read` is sorted, and no two entries share name, role, image reference, comparison, digest, pod state and revision. | "containers_read lists each group once, sorted" |
| Each entry's `pods` are sorted, each once. | "pods names each pod once, sorted" |
| No pod is listed twice for the same container name. | "a pod lists each of its containers once" |
| Every entry that lists a pod gives it the same `pod_state` and `revision`. | "each pod has one state and one revision" |
| `containers_read` lists at most 100,000 containers of pods, counting each entry once for each pod it names. | "a reading lists at most 100000 containers of pods" |
| `containers_read` names at most 10,000 different pods. | "a reading lists at most 10000 pods" |
| `live_pods_read` is the number of different pods `containers_read` lists as `live`. | "live_pods_read is the number of live pods containers_read lists" |
| A pod's container is `compared` when the template container of the same name is. | "a pod's container is compared when its template container is" |
| When `rollout.complete` is `true`, every live pod lists every template container, each in its template `role`. | "once the rollout has finished, every live pod lists every template container" |
| When `rollout.complete` is `true`, every live pod has one and the same `revision`; for a stateful set, it is `rollout.update_revision`. | "once the rollout has finished, every live pod is of its current revision" |
| `pod_owners_evidence_ref` is set exactly when `workload.kind` is `deployment`. | "pod_owners_evidence_ref names a deployment's replica sets, and only a deployment's" |
| The files the reading was taken from are each a different file. | "the files a reading was taken from are each a different file" |
| Each file is in `evidence_refs`. | "change.drift_check.workload_before_pods_listing_evidence_ref names a file of the record's evidence register", or the same for the file's other field |
| Each file is of type `application/json`. | "the workload read before the pods were listed is a file of type application/json", or the same for "the workload read after the pods were listed", "the pod list read" or "the pod owners read" |
| Each file's `evidence_refs` entry has a `source`: the file as the pipeline gave it, before redaction. Its `digest` is keyed in a record of a run the server opened and `null` in a record of a run the tool opened (see [Given file digests](#given-file-digests)). | "the pod list read names the file as the pipeline gave it, in its source", or the same for each other file |
| Each file names the redaction policy that ran over it (`redaction_policy` is not `null`). The rule that a record redacts under one policy makes it the record's policy. | "the workload read before the pods were listed names the redaction policy that ran over it", or the same for each other file; a file redacted under another policy: "every stage and every redacted evidence file name the redaction policy the record writes out, by its digest" |
| No file is the tag's metadata file (`image.tag_resolution.read_from_evidence_ref`). | "the workload read before the pods were listed is not the tag's metadata file", or the same for each other file |
| Every container, in `template_containers` or in `containers_read`, whose `image_reference` names `change.image.repository`, in its one spelling, is `compared`. | "a reading compares every container whose image is from the deployed repository" |
| An `image_reference`'s digest is `sha256:` and 64 lower-case hexadecimal characters, its tag is one a registry accepts, and its repository is at most 255 characters and follows the image repository rules. | "an image reference's digest is sha256: and 64 lower-case hexadecimal characters", "an image reference's tag is one a registry accepts", "an image reference's repository is at most 255 characters", or a message of the image repository rules |
| The `pre_deploy` stage evaluates `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` and `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT`, the `post_deploy` stage `ILT.IMAGE.DEPLOYMENT.CONTENT.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE`, and the `post_verify` stage `ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE`, each exactly once and never as `not_applicable`, except the two checks of how the environment accepted the image, of which the one that does not apply is `not_applicable` (see `always_evaluated` above and `expected_statuses`). | "ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT is evaluated once, at the pre_deploy stage, once it has reported", or the same for the others; a `not_applicable` event the record's change does not give: "ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT always applies to the pre_deploy stage's one subject", or the same for `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` |
| An event of `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` or `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` that was not evaluated, or that ended in `error`, gives a fault of the evaluator as its reason: `timeout` or `evaluator_unavailable` for `not_evaluated`; `evaluator_crash`, `evaluator_timeout`, `evaluator_memory_limit`, `output_overflow`, `output_contract_violation`, `bundle_verification_failed` or `compile_failure` for `error`, never `adapter_parse_failure` (`iltero_schemas.models.common.event.EVALUATOR_FAULT_REASONS`). | "ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT is not_evaluated only for a fault of the evaluator, never for want of the change or its reply", or the same with `error` |
| On a run the tool opened, any other event of either check is `unknown` with `not_supplied_by_the_server`. | "ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT is unknown with reason not_supplied_by_the_server on a run the tool opened: only the server accepts a build or an external image for the environment" |

The `post_verify` stage's redaction report (`redaction`) describes one input, the drift check (`input.kind:
drift_check`); it does not list what redaction hid in the files the reading was taken from. For each of those files the
record keeps the redaction policy that ran (`redaction_policy`) and the file as read (`source`, with its keyed digest
in a run the server opened), not a list of what was hidden.

An evaluation input's `drift_check` is read with the same model, so the rules on the reading itself hold there too:
the rollout, the two container lists, the pods, the finished-rollout rules, the different files and the compared
containers. The rules on the record's run, stages and evidence register hold only in a record.

The integrity checks recompute `change.digest` from the record's change type, unit, environment and image, and hold the
`pre_deploy` stage's `coverage.subjects_in_scope.source_digest`, each approval of a change and
`change.drift_check.change_digest` to it. Each one that differs is an integrity failure, such as "change.digest is not
the digest of the change type, unit, environment and image" and "change.drift_check.change_digest is not change.digest".
They also recompute the status each built-in check must have from the record's own image, deployment, reading and build,
with the rules of the three assertions below: on a run Iltero Platform opened,
`ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` passes with a `build`, fails with neither a `build` nor an
`accepted_external_image`, and is `not_applicable` with an `accepted_external_image`;
`ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` passes with an `accepted_external_image` and is
`not_applicable` without one;
`ILT.IMAGE.DEPLOYMENT.CONTENT.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE` passes or fails; and
`ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE` passes, fails or is `unknown` as its row in the table
below says. An event of any of them whose status is `pass`, `fail`, `unknown` or `not_applicable` and not the recomputed
one is an integrity failure at `events.<index>.evaluation.status`: "is not fail, what the record's change gives". An
event that is `not_evaluated` or `error` is not compared. On a run the tool opened,
`ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` is not recomputed: the key rules above refuse an event that is
neither `unknown` with `not_supplied_by_the_server` nor `not_evaluated` or `error` for a fault of the evaluator, even when
the integrity checks are skipped.

```json
{
  "activity": "image_deploy",
  "digest": "sha256:4edd32ab77cfd06df324ec6e843e6b8cd9bfd3a30d530ff3ec9e93555a21e8f2",
  "image": {
    "repository": "ghcr.io/acme/api",
    "digest": "sha256:9555f244c96cff1d2aaeec43cc6bb226d166a5642c92c485570cd0c73a3487fb",
    "tag_resolution": null
  },
  "build": null,
  "deployment": {
    "repository": "ghcr.io/acme/api",
    "digest": "sha256:9555f244c96cff1d2aaeec43cc6bb226d166a5642c92c485570cd0c73a3487fb",
    "reported_by": "pipeline"
  },
  "drift_check": {
    "run_id": "7a2d3c4b-5e6f-5071-8b9c-1d2e3f4a5b6c",
    "change_digest": "sha256:4edd32ab77cfd06df324ec6e843e6b8cd9bfd3a30d530ff3ec9e93555a21e8f2",
    "workload": {
      "platform": "kubernetes",
      "cluster_id": "5f0c1d1f-1f6c-4e5b-8b4a-7c2e3d9a8b7c",
      "kind": "deployment",
      "namespace": "payments",
      "name": "api",
      "uid": "3e1f0a2b-7c4d-4e5f-8a6b-9c0d1e2f3a4b"
    },
    "rollout": {
      "resource_version": "48213",
      "generation": 4,
      "observed_generation": 4,
      "complete": true,
      "expected_live_pods": 2,
      "kind": "deployment",
      "desired_replicas": 2,
      "replicas": 2,
      "updated_replicas": 2,
      "available_replicas": 2,
      "paused": false,
      "strategy": "rolling_update"
    },
    "template_containers": [
      {
        "name": "api",
        "role": "app",
        "image_reference": "ghcr.io/acme/api@sha256:9555f244c96cff1d2aaeec43cc6bb226d166a5642c92c485570cd0c73a3487fb",
        "compared": true
      },
      {
        "name": "log-shipper",
        "role": "sidecar",
        "image_reference": "docker.io/fluent/fluent-bit:3.1.4",
        "compared": false
      }
    ],
    "containers_read": [
      {
        "name": "api",
        "role": "app",
        "image_reference": "ghcr.io/acme/api@sha256:9555f244c96cff1d2aaeec43cc6bb226d166a5642c92c485570cd0c73a3487fb",
        "compared": true,
        "digest": "sha256:9555f244c96cff1d2aaeec43cc6bb226d166a5642c92c485570cd0c73a3487fb",
        "pod_state": "live",
        "revision": "7d9f8b6c5",
        "pods": [
          "api-7d9f8b6c5-abcde",
          "api-7d9f8b6c5-fghij"
        ]
      },
      {
        "name": "log-shipper",
        "role": "sidecar",
        "image_reference": "docker.io/fluent/fluent-bit:3.1.4",
        "compared": false,
        "digest": "sha256:6e2c192007955e140b45a9f70dfe9d04d2a6f269328b6a69f7da4af044e55fc5",
        "pod_state": "live",
        "revision": "7d9f8b6c5",
        "pods": [
          "api-7d9f8b6c5-abcde",
          "api-7d9f8b6c5-fghij"
        ]
      }
    ],
    "live_pods_read": 2,
    "pods_resource_version": "48217",
    "workload_before_pods_listing_evidence_ref": "post_verify/workload-before-pods-listing.json",
    "workload_after_pods_listing_evidence_ref": "post_verify/workload-after-pods-listing.json",
    "pods_evidence_ref": "post_verify/pods.json",
    "pod_owners_evidence_ref": "post_verify/pod-owners.json"
  }
}
```

The evaluation input of a deploy carries the `change` (its `digest`, the `image` by `repository` and `digest`, and the
`build`, without a tag; in a run the tool opened, `build` is the unknown marker
`{"__unknown": true, "reason": "not_supplied_by_the_server"}`, where the record has `null`), and from `post_deploy` on the
`deployment`, and at `post_verify` the `drift_check`, in the shapes above. At `pre_deploy`, an assertion about any
change, such as `ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED`, reads only what both the `iac_change` and the
`image_deploy` input carry, so it never reads `plan`.

Three built-in assertions check a deploy: the first about the `change` target, the other two about the `deployment`
target. Two starters a project adds read what the scans of the deployed build found, at `pre_deploy`:
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH` and
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_WITH_FIX_AVAILABLE` (see
[Starters over the findings](#starters-over-the-findings)).

| Assertion | Title | Passes when |
| --- | --- | --- |
| `ILT.IMAGE.CHANGE.BUILD.BUILD_ACCEPTED_FOR_ENVIRONMENT` | The server accepted a build of the image for the environment | At `pre_deploy` (`iltero_schemas.assertions.BUILD_ACCEPTED_FOR_ENVIRONMENT`), when `change.accepted_external_image` is `null`: `change.build` is not `null`. It is `not_applicable` when the environment accepted an external image. It fails when Iltero Platform opened the run and accepted neither a build nor an external image of the image for the environment (`build: null` and `accepted_external_image: null`), and is `unknown` with `not_supplied_by_the_server` in a run the tool opened, where `build` is the unknown marker. So the `pre_deploy` stage of an image deploy in a run the tool opened is never `met`: with nothing else wrong, it is `undecided`. Its remediation: "Deploy an image built by a run the server recorded, from a source the environment accepts." |
| `ILT.IMAGE.CHANGE.BUILD.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT` | The environment accepted this image by its repository and digest in place of an accepted build | At `pre_deploy` (`iltero_schemas.assertions.EXTERNAL_IMAGE_ACCEPTED_FOR_ENVIRONMENT`), when `change.accepted_external_image` is not `null`: its `repository` and `digest` equal `change.image.repository` and `change.image.digest`. It is `not_applicable` otherwise, and `unknown` with `not_supplied_by_the_server` in a run the tool opened. An acceptance replaces the build check only: the vulnerability checks read the scan run the acceptance names, and are `unknown` when it names none. Its remediation: "Deploy an image built by a run the server recorded, or have the environment accept this image by its repository and digest." |
| `ILT.IMAGE.DEPLOYMENT.CONTENT.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE` | The image the pipeline reports it deployed is the image the deploy checked | At `post_deploy`: `deployment.repository` equals `change.image.repository`, and `deployment.digest` equals `change.image.digest`. The activity's `carried_out_matches_checked` check (`iltero_schemas.assertions.REPORTED_IMAGE_MATCHES_CHECKED_IMAGE`). |
| `ILT.IMAGE.DEPLOYMENT.DRIFT.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE` | After its rollout finished, every live pod of the workload runs the deployed image, or one of its platform images, in every compared container | At `post_verify` (`iltero_schemas.assertions.RUNNING_IMAGE_MATCHES_DEPLOYED_IMAGE`): `drift_check.rollout.complete` is `true`; `drift_check.live_pods_read` equals `drift_check.rollout.expected_live_pods`; at least one `template_containers` entry is compared; at least one `containers_read` entry is a compared container of a live pod; and every compared container of a live pod runs `change.image.digest` or one of `change.platform_digests`, which are the platform digests of the accepted build or, with no build, of the accepted external image. It fails when the rollout had not finished, when the live pods read are not the number the rollout calls for, when the template compares no container, when no live pod has a compared container (so a workload scaled to zero fails, having no live pod to check), or when the change names an accepted build or an accepted external image and a compared container of a live pod runs a digest that is neither the image's nor one of its platform digests. It is `unknown` when such a container's `digest` is the `not_reported_by_tool` marker, or when the change names no accepted build and no accepted external image (`platform_digests` is `null`, or the unknown marker in a run the tool opened) and such a container runs a digest other than the image's, since there is no platform digest to compare it with. A failure decides before an unknown. Iltero Platform recomputes the same status from a record (`iltero_schemas.change_types.image.deploy.running_image_status`). Terminating and finished pods, and containers not compared, never decide it. |

#### Cited vulnerability scans

`change.build.vulnerability_scans`, or, for an external image the environment accepted,
`change.accepted_external_image.scan.vulnerability_scans`, names the vulnerability scans of the accepted build or of the
scan run, as its record names them (see [Vulnerability scans](#vulnerability-scans)); `deploy.accepted_image_scans(change)`
gives them from whichever the server accepted, and each reader below reads them through it. Where this section says the
build, it means the scan run as well. For each platform image of the build, it names every scan of it that
kept a report, each file the build kept of the scan **cited** by its digest, media type and size, or the build's gap
reason when the build kept no report of the platform image; `change.build.scanner_pin_digest` names the scanner pin the
scans ran under. A cited scan must have the shape the scans of a tracked build's record that Iltero Platform checked
have: the Iltero CLI ran it, the build kept the platform image's manifest and, for Grype, its package counts document,
every database is named by its registry, digest, size, schema version and build time, and it gives no reason such a
record is refused for. The deploy's `pre_deploy` stage keeps a copy of each cited file in its evidence register and
sends none of them again: Iltero Platform holds them. `change.vulnerability_scan_settings` names the scanner groups and
database age limit the environment holds the deploy's vulnerability checks to, as the record states them; a reader
compares them with the run statement's settings. In a run Iltero Platform opened, the `pre_deploy` stage takes its
reference time from Iltero Platform, the time the run statement signs as when it issued the stage its reply.

The cited scans' run details are compared with the [pinned scanner releases](02-conformance-vectors.md#the-pinned-scanner-releases)
only when `scanner_pin_digest` is the digest of the pin this package ships (`SCANNER_PIN_DIGEST`). Scans run under
another pin were compared with that pin when the build's record was read, and the run statement signs the accepted
build that names it.

The `pre_deploy` stage of an image deploy keeps scanner reports (`stages_that_keep_scanner_reports` of
[`image_deploy`](#change-types-and-activities)). A deploy of a run Iltero Platform opened names its
`vulnerability_scan_settings`, whether or not its accepted build names scans. The rules below are those a record that
names them must also hold.

- **Models:** `iltero_schemas.models.image.cited_scans.PlatformImageScans`, `CitedScan` and `CitedFile`;
  `iltero_schemas.models.image.deploy.VulnerabilityScanSettings`
- **Record rules:** `iltero_schemas.change_types.image.cited_scan_checks.check_cited_scans(car, deploy, activity)`
- **Kept-file checks:** `iltero_schemas.change_types.image.cited_scan_problems.cited_scan_problems(car, deploy, files)`

A platform image (`PlatformImageScans`):

| Field | Type | Meaning |
| --- | --- | --- |
| `platform_digest` | digest | The platform image. |
| `scans` | list or marker | Each scan the build kept a report of (`CitedScan`, below), sorted by scanner, one or two. The marker `{"__unknown": true, "reason": "platform_image_not_scanned"}` when the build kept no report of the platform image. |

A cited scan (`CitedScan`):

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | `grype` or `trivy`. |
| `run_details` | object | What ran, who ran it and where, as the build's scan names it. |
| `report` | object | The kept report (`CitedFile`: `digest`, `media_type` and `size_bytes`). |
| `platform_manifest` | object | The platform image's manifest, whose digest is the platform image's. |
| `package_counts` | object or null | Grype's package counts document. `null` for Trivy. |
| `databases` | list | The databases the scan matched against, as the build's scan names them (`VulnerabilityDatabase`, see [Vulnerability scans](#vulnerability-scans)). |
| `scan_read`, `reasons` | boolean, list | What the build's record says the scan showed of the platform image, at the build's reference time. The deploy does not check them again. |

The environment's settings (`VulnerabilityScanSettings`):

| Field | Type | Meaning |
| --- | --- | --- |
| `scanner_requirements` | list | The groups of scanners each platform image's scans must meet, one scanner of each, in the shape of a stage's [`scanner_requirements`](#change-assurance-record-car): at most 16, sorted by their members, each scanner in one group at most. |
| `vulnerability_database_age_limit_days` | integer | How many days old a database may be at the deploy, from 1 to 30. |

The models refuse a document that breaks one of these rules:

| Rule | Refused with |
| --- | --- |
| A cited scan's run details are of its scanner. | "a cited scan's run details are of the scan's own scanner" |
| The Iltero CLI ran the scan. | "a cited scan is one the Iltero CLI ran in a tracked run" |
| A Grype scan, and only a Grype scan, cites a package counts document. | "a cited scan cites a package counts document exactly when it is a Grype scan" |
| The manifest is an image manifest. | "a cited platform image's manifest is a file of type application/vnd.docker.distribution.manifest.v2+json or application/vnd.oci.image.manifest.v1+json" |
| The scan names its scanner's vulnerability database first and, for Trivy, its Java database after it, each once. | "a scan names its scanner's vulnerability database and, for Trivy, its Java database, in that order, each once" |
| Every database is named as a tracked run names it. | "every database a cited scan matched against is named by its registry, digest, size, schema version and build time, none read from a metadata file" |
| The reasons are each written once, in order. | "a scan's reasons are each written once, in the order of their reasons" |
| No reason is `platform_image_not_scanned`, `scan_names_another_image`, `findings_hidden_by_scanner_ignore_rules` or `scanner_run_with_other_settings`. | "a cited scan kept its report, and gives no reason a tracked run's record is refused for: scan_names_another_image, findings_hidden_by_scanner_ignore_rules, scanner_run_with_other_settings" |
| The marker of a platform image with no scan is `platform_image_not_scanned`. | "a platform image the build kept no report of holds the marker platform_image_not_scanned" |
| A platform image's scans are sorted by scanner, one per scanner. | "a platform image's cited scans are sorted by scanner, one per scanner" |
| Each scan cites the manifest of its platform image. | "a cited scan cites the manifest of its platform image, whose digest is the image's own" |
| The build names the scanner pin exactly when it names scans. | "an accepted build names the scanner pin its vulnerability scans ran under exactly when it names them" |
| The scans name each platform image of the build once, sorted: those `platform_digests` lists, or, for an image pushed as a single manifest, the deployed image (`check_accepted_build`). | "vulnerability_scans names each platform image once, sorted by digest: those platform_digests lists, or the image itself for an image pushed as a single manifest" |
| The settings' groups are sorted, each scanner in one at most. | "the scanner requirements are sorted by their members", "a scanner is a member of one scanner requirement at most" |

`check_cited_scans(car, deploy, activity)` refuses a record that breaks one of these rules:

| Rule | Refused with |
| --- | --- |
| The deploy names its settings exactly when Iltero Platform opened its run and accepted a build or an external image for the image. | "a deploy names the vulnerability scan settings its environment holds it to exactly when the server opened its run and accepted a build or an external image for the image" |
| The activity's `pre_deploy` stage keeps scanner reports: an activity whose stage keeps none refuses any cited scan. | "the pre-deploy stage of an image_deploy record keeps no vulnerability scan" |
| The settings' groups name only image scanners. | "the scanner requirements of the pre-deploy stage of an image_deploy record may name only scanners of its activity: grype, trivy" |
| No cited scan the Iltero CLI ran names a platform other than Linux or macOS, such as Windows. | "a vulnerability scan the Iltero CLI ran names a platform image scans do not run on, such as Windows: image scans run on Linux and macOS only" |
| In a run Iltero Platform opened, the `pre_deploy` stage took its reference time from Iltero Platform. | "In a tracked run, a pre_deploy stage that holds vulnerability scans takes its reference time from the server, since a vulnerability database's age is measured against it." |
| Every cited file is an entry of the record's evidence register. | "every file the vulnerability scans of the accepted build or scan run cite is an entry of the record's evidence register with the same digest, media type and size" |
| A cited report and package counts document are kept as canonical JSON. | "a cited kept report is kept as canonical JSON (RFC8785), a file of type application/json", "a cited package counts document is kept as canonical JSON (RFC8785), a file of type application/json" |
| A cited manifest is kept as the registry gave it. | "a platform image's manifest is kept as the registry gave it, with nothing redacted" |

`cited_scan_problems(car, deploy, files)` reads every cited file from the copy the deploy's register names, as
[`image_scan_problems`](#vulnerability-scans) reads a build's: each kept report (`files.reports`), manifest
(`files.platform_manifests`) and package counts document (`files.package_counts`), by digest, within its limits and
against the record's redaction policy. It then works out, for each `pre_deploy` evaluation input the stage kept, the
part the cited files give at the deploy (`vulnerability_findings_input.accepted_image_findings(image_digest, accepted,
scans, *, reference_time, age_limit_days, scanner_requirements)`): at the stage's reference time, against the
environment's age limit and scanner groups. It does not check again what the build's record alone decided: the reports'
platforms against the build's index, the 300-second rule on the reports' own times against the token (a deploy
has no token to compare), and each scan's outcome at the build; row 15 does apply at the deploy. It returns
`(where, what)` pairs, `<cited>` standing for `change.build.vulnerability_scans.<index>.scans.<index>`, or the same
under `change.accepted_external_image.scan` for an external image:

| Where | What | Constant |
| --- | --- | --- |
| `<cited>.report`, `<cited>.platform_manifest`, `<cited>.package_counts` | "names a file that is not given, or one whose bytes are not its register entry's", or the reader's own sentence for a file it refuses | `NOT_GIVEN` |
| `<cited>.report` | "is a kept report of another scanner than the scan's" | `OTHER_SCANNER` |
| `<cited>.databases.<index>` | "names a database whose schema version or build time is not the one the scan's kept files name": Grype's report | `OTHER_DATABASE` |
| `events.<index>.provenance.input_digest` | "carries a vulnerability_findings part that is not what the files the accepted build's or scan run's scans cite give at the pre-deploy stage" | `OTHER_DEPLOY_FINDINGS_PART` |

A cited file not given or refused, or a report of another scanner, ends the check before any part is compared.

What the deploy's part shows:

- A database the build's limit allowed can be older than the environment's limit at the deploy: the platform image then
  holds `vulnerability_database_older_than_limit`, and both deploy starters are `unknown` unless a finding fails them.
  A `pre_deploy` stage that requires either is then `undecided` when nothing else is wrong, even when the build's own
  stage was `met`. The remedy is to build again.
- A platform image the build kept no report of is `platform_image_not_scanned` with `scan_read: false`.
- A scanner group of the environment none of whose scanners the build ran leaves each platform image
  `platform_image_not_scanned` with `scan_read: false`, beside the findings of the scans the build did run.

In a run Iltero Platform opened, the `pre_deploy` stage also applies the exceptions Iltero Platform served it to the
failed checks of these findings (see [When a served exception covers a failed check of
findings](#when-a-served-exception-covers-a-failed-check-of-findings)), at its reference time from Iltero Platform.

### Checked content

The checked content is what a record's change is about and its evaluations ran on, named by its digest. Every event
names it in `provenance.checked_content`, and an earlier evaluation in `checked_content`, so an evaluation of other
content cannot stand in a record. It has one shape per `kind`: for `iac_change` the plan, for `image_build` and
`image_deploy` the image (`iltero_schemas.models.common.change_type.CHECKED_CONTENT_KIND_OF`).

- **Model:** `iltero_schemas.models.common.checked_content.CheckedContent`, one of `CheckedPlan` and `CheckedImage`

`kind: plan` (`CheckedPlan`):

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `plan`. |
| `digest` | plan digest | The plan's digest by its tool's rule, keyed or of the redacted plan (see [Plan digests](#plan-digests)). |
| `digest_version` | identifier | The version of the rule the digest's form names. Any other version is refused. |
| `tool` | string | The IaC tool that wrote the plan. |

In a record, it is `change.plan`'s `digest`, `digest_version` and `tool`.

`kind: container_image` (`CheckedImage`):

| Field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `container_image`. |
| `repository` | string | The image's repository, in its one spelling (see [The `image_build` body](#the-image_build-body)). |
| `digest` | digest | The image's digest: the index digest for an image of several platforms. |

In a record of either image activity, it is `change.image`'s `repository` and `digest`. The image a build checked
and the same image deployed are the same checked content, and so is the same image released to several
environments.

### Plan digests

Plan digests are keyed per run. A plan digest names a plan by a rule for its IaC tool, in one of two forms. The form
follows who opened the run (`run.opened_by`):

| Run opened by | Form | Value | `terraform` `digest_version` | Who computes it |
| --- | --- | --- | --- | --- |
| `server` | Keyed | `hmac-sha256:` and 64 lowercase hex digits: HMAC-SHA-256, under the run's digest key, of the RFC 8785 bytes of `{"rule": "iltero.plan_digest", "tool", "digest_version", "plan"}` (`iltero_schemas.canonical.keyed_plan_digest(tool, plan, key)`). | `1` (`KEYED_PLAN_DIGEST_VERSIONS`) | The Iltero CLI, with the run's digest key. No reader recomputes it, and the same plan has a different digest in each run. |
| `local` | Of the redacted plan | `sha256:` and 64 lowercase hex digits: SHA-256 of the RFC 8785 bytes of `{"rule": "iltero.redacted_plan_digest", "tool", "digest_version", "plan"}`, where `plan` is the plan as the record keeps it, redacted (`iltero_schemas.canonical.redacted_plan_digest_of_kept(tool, kept_plan)`). | `redacted-1` (`REDACTED_PLAN_DIGEST_VERSIONS`) | Any reader, from the redacted plan the record keeps. |

In both forms, `plan` leaves out the tool's top-level keys that describe the rendering rather than the change
(`PLAN_EXCLUDED_TOP_LEVEL_KEYS`). For `terraform`, the plan is as `terraform show -json` prints it, without
`timestamp`, `terraform_version`, `format_version`, `prior_state`, `resource_drift` and `relevant_attributes`. A tool
with no rule is refused. The two tables give distinct versions, so a tool and a version name one rule.

- **The run's digest key.** The server that opened the run gives each stage of the run the same key: `irk_` and 43
  base64url characters, no padding, naming 32 bytes (`RUN_DIGEST_KEY_PATTERN`, `RUN_DIGEST_KEY_BYTES`,
  `RUN_DIGEST_KEY_TEXT_LENGTH`), read with `iltero_schemas.canonical.RunDigestKey.from_text`. Any other text is
  refused: "a run digest key is irk_ and 43 base64url characters naming 32 bytes". No record, evaluation input, event
  or report names the key. The key text is shaped like an Iltero token, so redaction hides it wherever it appears.
- **What a keyed digest shows.** Two keyed digests the Iltero CLI made in one run are equal exactly when their plans,
  without the keys the rule leaves out, are equal. A reader cannot tell which plan a keyed digest names: that it is the
  digest of the plan a stage evaluated is the record's claim. A keyed digest is not a signature. In a run the server
  opened, the saved plan file's `artifact_digest`, when the record names one, is the one plan digest a holder of the
  file recomputes.
- **Redacting a plan.** `iltero_schemas.redaction.iac.plan.redacted_plan_digest(tool, plan, policy)` redacts the plan as
  the tool wrote it and digests the result. Redaction (`redact_plan`) applies the redaction policy and the plan's own
  marks, and hides every copy of a sensitive string. A holder of the plan as `terraform show -json` printed it, with
  the policy the record writes out in `redaction_policy`, computes `redacted_plan_digest` and compares it with
  `change.plan.digest` in a record of a run the tool opened. The kept copy's own bytes match only for the same
  rendering, since it keeps the keys the digest leaves out, such as `timestamp`. A run the tool opened that names no
  saved plan file binds the evaluated and the applied plan by their redacted plans only: two plans that differ only in
  a hidden value have the same digest.
- **Record rules.** Every plan digest a record names (`change.plan.digest`, `change.deployment.plan.digest`,
  `change.identity.sources.plan.digest` and each event's `checked_content` of kind `plan`) is keyed in a record of a
  run the server opened, or the record is refused: "a record of a run the server opened names every plan by its keyed
  digest". In a record of a run the tool opened, none is keyed: "a record of a run the tool opened names every plan by
  the digest of its redacted plan". Each `digest_version` is the version of the rule its digest's form names: "a keyed
  plan digest names the version of the terraform keyed plan digest rule", or "a plan digest that is not keyed names the
  version of the terraform redacted plan digest rule". The apply job's details name keyed digests only.
- **Checked against the kept plan.** In a record of a run the tool opened, `change.plan.digest` and
  `change.deployment.plan.digest` are each the digest of a redacted plan the record keeps: an entry of the evidence
  register that the plan's collector wrote and that names the redaction policy. Otherwise
  [`kept_file_problems`](#checking-a-record-against-its-kept-files) reports "is not the digest of a redacted plan the
  record keeps, among the files given".

### State digests

A state digest names a state (`StateSource.digest`, a `StateDigest`), as the IaC tool printed it, that the record never
keeps: the state the deployment was held to (`change.deployment.apply.state`, and an input's `deployment`) and the
state the identities were read from (`change.identity.sources.state`, and a [ResourceIdentities](#resourceidentities)
document). It is never `null`. Its form follows who opened the run (`run.opened_by`), and its
`digest_version` names the rule it was made under, read from the table its form selects:

| Run opened by | Form | Value | `terraform` `digest_version` |
| --- | --- | --- | --- |
| `server` | Keyed | The keyed digest of the bytes read (`keyed_given_file_digest`, see [Given file digests](#given-file-digests)): the state, or, for identities read from a refresh-only plan, that plan. | `1` (`KEYED_STATE_DIGEST_VERSIONS`) |
| `local` | Of the redacted state | `sha256:` and 64 lowercase hex digits: SHA-256 of the RFC 8785 bytes of `{"rule": "iltero.redacted_state_digest", "tool", "digest_version", "state"}`, where `state` is the state as the record's redaction policy leaves it, without the tool's excluded top-level keys (`STATE_EXCLUDED_TOP_LEVEL_KEYS`; for `terraform`, `format_version`, `terraform_version` and `checks`). For identities read from a refresh-only plan, the state is that plan's `prior_state`. | `redacted-1` (`REDACTED_STATE_DIGEST_VERSIONS`) |

`iltero_schemas.redaction.iac.state.redacted_state_digest(tool, state, policy)` redacts the state as `terraform show
-json` prints it and digests the result; `redact_state(tool, state, policy)` gives the redacted state, and
`iltero_schemas.canonical.redacted_state_digest_of_kept(tool, redacted_state)` and `canonical_redacted_state_bytes`
the digest and the bytes it is taken of. Redaction applies the policy and the state's own marks
(`STATE_MARK_READERS`, see [Terraform marks and anchors](#terraform-marks-and-anchors)), and hides every copy of a
sensitive string, under the redaction subject `state`. The record keeps neither the state nor a redaction report for
it, so only a holder of the state, with the policy the record writes out, computes the digest again. A state with no
canonical form, such as one holding an integer beyond 2^53 or a number that is not finite, has no digest:
`redact_state` and `redacted_state_digest` raise `CanonicalizationError` ("an integer is outside the range JSON numbers
hold exactly").

- **Version.** A keyed digest names the keyed version, and any other the redacted version, or the state is refused:
  "a keyed state digest names the version of the terraform keyed state digest rule", or "a state digest that is not
  keyed names the version of the terraform redacted state digest rule"
  (`iltero_schemas.canonical.check_state_digest_version(tool, version, state_digest)`).
- **Record rules.** `iltero_schemas.models.iac.state_digests.check_change_state_digest_form(car, change)`, which the
  record's model calls: in a record of a run the server opened, every state is named by its keyed digest, or the
  record is refused: "a record of a run the server opened names every state by its keyed digest". In a record of a run
  the tool opened, none is keyed: "a record of a run the tool opened names every state by the digest of the state as
  its redaction policy leaves it".
- **The identities.** The identities' `sources.state` equals the deployment's `apply.state`, digest and version
  included: "the identities are read from the state the deployment was held to".

### Given file digests

A given file digest (`GivenFileDigest`) names a file the pipeline gave, before the record kept it. Its form follows how
the record keeps the file and who opened the run (`run.opened_by`), and is checked by
`iltero_schemas.models.common.given_file_digests.check_given_file_digest_form(car)`, which the record's model calls.
The digests the change of an infrastructure change names are checked by
`iltero_schemas.models.iac.given_file_digests.check_change_given_file_digest_form(car, change)`. The state, which the
record never keeps, is named by a [state digest](#state-digests) instead:

| How the record keeps the file | Run opened by `server` | Run opened by `local` |
| --- | --- | --- |
| As the pipeline gave it (no `redaction_policy`) | `sha256:`, the entry's own `digest` | The same |
| Redacted (a `redaction_policy`), or never | Keyed: `hmac-sha256:` and 64 lowercase hex digits | `null` |

A keyed given file digest is HMAC-SHA-256, under the run's digest key (see [Plan digests](#plan-digests)), of the RFC
8785 bytes of `{"rule": "iltero.given_file_digest", "sha256": <hex>}`, where `<hex>` is the 64 hex digits of the file's
plain SHA-256 digest (`iltero_schemas.canonical.keyed_given_file_digest(plain_digest, key)`). A plain digest in any
other form is refused: "a given file's plain digest is sha256: and 64 lowercase hexadecimal digits". Only a holder of
the key computes one; a keyed digest shows that two files named in the same run are the same file.

The fields that take a given file digest (`GivenFileDigest`, `sha256:` or `hmac-sha256:`, or `null`):

| Field | Where | The file |
| --- | --- | --- |
| `source.digest` | Each `evidence_refs` entry | The file the entry was kept from |
| `apply.source.digest` | `change.deployment`, and an input's `deployment` | The apply log |
| `first_reading_digest`, `second_reading_digest` | `change.drift_check`, and an input's `drift_check` | Each refresh-only plan of the drift check |

The rules, each refused with its message:

| Rule | Refused with |
| --- | --- |
| In a record of a run the server opened, every given file digest of a file kept redacted, or never kept, is keyed. | "a record of a run the server opened names every file it keeps redacted, or never keeps, by its keyed digest" |
| In a record of a run the tool opened, none of these given file digests is named. | "a record of a run the tool opened names no given file digest of a file it keeps redacted, or never keeps" |
| A file kept with no `redaction_policy` is named by its own `digest`. This holds for the raw index of an image build too. | "a file the record keeps as the pipeline gave it is named by its own digest" |
| The one exception: the copy of a project's scanner check mapping (the entry at a `scanners.scanner_check_mappings[].copy_path` whose `file_path` is set), kept as canonical JSON, is named by the plain digest of the project's file. | "the copy of a project's scanner check mapping is named by the plain digest of the project's file" |

The rules that bind these files, by who opened the run. In a record of a run the server opened, no binding rests on a
`null` digest:

| Binding | Run opened by `server` | Run opened by `local` |
| --- | --- | --- |
| The apply log | The register keeps one entry collected by the apply tool's reader (`APPLY_COLLECTORS`), redacted, whose `source.digest` is `change.deployment.apply.source.digest` | The register keeps that one entry |
| A scanner report and its observations | The report's entries and the observations entry name one file by its `source.name` and one keyed `source.digest` | The report's entries and the observations entry name one file by its `source.name`, and the observations name their report by `report_digest` |
| The drift check's readings | Both keyed, and different | Both `null` |
| An image build's test and scan reports and its raw index | Kept as given, so each named by its own digest; the reports are different files | The same |

A record of a run the tool opened names none of these given file digests. For each file it holds:

| File | What the record holds of it |
| --- | --- |
| The raw plan | The plan redacted, whose digest is the plan digest (see [Plan digests](#plan-digests)) |
| The apply log | The log redacted, in its one apply log entry |
| A scanner report | The report redacted, and the observations read from it, which name it by `report_digest` |
| A Kubernetes reading of an image deploy | The reading redacted |
| The state | The digest of the state as the record's redaction policy leaves it, without the tool's excluded top-level keys (see [State digests](#state-digests)), and the identities read from it. Post-verify compares the resources' addresses, and each resolved resource's cloud identifier, read from the state, with the record's identities. |
| The drift check's readings | Their times (`first_reading_at`, `second_reading_at`, at least `minimum_interval_seconds` apart) and the run they were taken for (`run_id`) |

A drift check names both readings' digests or neither: "the drift check names the digests of both readings, or of
neither". An evaluation input does not say who opened the run, so an input on its own takes either form; checked
against its record (see [Checking the kept evaluation inputs](#checking-the-kept-evaluation-inputs)), it takes the
record's form.

### The change digest

The change digest names one change: one checked content, of one change type, in one unit, deployed to one environment.
An `iac_change` or `image_deploy` record names it in `change.digest`. An `image_build` record deploys nothing and has
none. `iltero_schemas.canonical.change_digest(change_type, unit, environment_key, checked_content)` is the SHA-256 of
the RFC 8785 canonical JSON of the following, where `checked_content` is the [checked content](#checked-content) as
every evaluation names it:

```json
{
  "change_type": "iac_change",
  "checked_content": {
    "digest": "hmac-sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "digest_version": "1",
    "kind": "plan",
    "tool": "terraform"
  },
  "environment_key": "production",
  "unit": "root"
}
```

| Input | In an `iac_change` record | In an `iac_change` evaluation input | In an `image_deploy` record | In an `image_deploy` evaluation input |
| --- | --- | --- | --- | --- |
| `change_type` | `iac_change` | `iac_change` | `image_release` | `image_release` |
| `unit` | `unit` | The subject's unit | `unit` | The subject's unit |
| `environment_key` | `subject.environment.name` | `organization_scope.environment.name` | `subject.environment.name` | `organization_scope.environment.name` |
| `checked_content` | `change.plan`'s `digest`, `digest_version` and `tool`, with `kind: plan` | `plan`'s `digest`, `digest_version` and `tool`, with `kind: plan` | `change.image`'s `repository` and `digest`, with `kind: container_image` | `change.image`'s `repository` and `digest`, with `kind: container_image` |

`environment_key` is `null` for a change made outside any environment; a record of a run Iltero Platform opened
always names its environment. An approval of a change binds to this digest, so it counts for that content, in that
unit and environment: a plan that does something else, or the same plan deployed to another environment, is another
change. In a run the server opened, the plan digest is keyed per run, so the change digest is unique to the run.
The digest names no project or organization; Iltero Platform holds an approval to the project it was given
in. A record whose change digest is not this one is an integrity failure: "change.digest is not the digest of the
change type, unit, environment and plan", or "... and image" in an `image_deploy` record. A record that lists an
approval of another change is one too, naming the approval: "stages.pre_deploy.approvals lists approval apr_0001 of
another change: another change type, unit, environment or checked content".

### Units file

A units file is the file in which a project declares its units, in the order they deploy. A record names it as the
writer read it.

- **Model:** `iltero_schemas.models.common.units_file.UnitsFile`

| Field | Type | Meaning |
| --- | --- | --- |
| `path` | string | The file's path in the project. |
| `digest` | digest | The SHA-256 of the file's bytes. |
| `units` | list | 1 to 64 units in deploy order, each a `name`, its `directory` relative to the project's directory (`.` for the project's own directory, `DirectoryPath`), and the units it `depends_on` (`DeclaredUnit`). |

The record's unit's code is in its entry's `directory`. A record with no units file is about the one unit in the
project's own directory. Two units may share a directory, deployed with different settings. Each directory is the
writer's reading of the units file: the contract has no reader of a project's units file, so a reader can only
compare the record's `digest` with the file at the record's commit. The digests also differ when the writer read
uncommitted changes or git converted the file on checkout, such as its line endings, so a mismatch alone does not show
the record is wrong.

A unit name is 1 to 64 lowercase letters, digits, `_` and `-`, not starting with `-`. Rules:

| Rule | Refused with |
| --- | --- |
| Each unit is named once. | "a units file names each unit once" |
| `depends_on` lists at most 64 names, sorted by Unicode code point, each once. | "a unit's dependencies are sorted by name and name each unit once" |
| A unit does not depend on itself. | "a unit does not depend on itself" |
| A unit name is not one Windows reserves for a device: `con`, `prn`, `aux`, `nul`, `com0` to `com9` and `lpt0` to `lpt9`. | "a unit name is not a name Windows reserves for a device" |
| A unit depends only on units the file declares. | "a unit depends only on units the units file declares" |
| A unit comes after every unit it depends on. | "a unit comes after every unit it depends on, in deploy order" |
| Each unit names its `directory`, by the directory rule (see [Change Assurance Record](#change-assurance-record-car)). | "Field required", or the directory rule's message |

```json
{
  "path": ".iltero/units.json",
  "digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
  "units": [
    {"name": "network", "directory": "network", "depends_on": []},
    {"name": "app", "directory": "app", "depends_on": ["network"]}
  ]
}
```

## VerificationReport

A verification report states what a verifier found about one CAR: the trust level it assigns the record, the key that
signed the run statement that level rests on, what reading that statement with the record found, and twenty
properties, one at a time. It is a separate document, never part of the record: the tool that wrote a record cannot
vouch for it, so a record carries no trust level and no verification result.

- **apiVersion:** `iltero.com/v1`, with `kind: VerificationReport`
- **Model:** `iltero_schemas.models.common.verification.VerificationReport`
- **Writer:** `iltero_schemas.verifier.verification_report` (see [Writing a report](#writing-a-report))

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `VerificationReport`. |
| `metadata` | object | The `verifier`: `name: iltero` and the verifier's `version`; and `verified_at` (timestamp), when the verifier wrote the report, by its own clock. A result such as a stage still pending holds at that time. |
| `record` | object | The record's `uuid` (its `metadata.uuid`), and the `digest` of the record's canonical JSON as the verifier read it: its document digest. |
| `trust_level` | object | The trust level the verifier assigns the record: `level` and `reason` (see [Trust levels](#trust-levels)). |
| `trust_root` | object or null | The key that signed the run statement, when one verified (see below); `null` otherwise. |
| `run_statement` | object or null | What reading the run statement given with the record found (see below); `null` when none was given. |
| `stage_trust_data_digests` | object | By stage the record holds, the stage's [`execution.bundle.trust_data_digest`](#change-assurance-record-car): `null` for a stage that loaded no bundle or its project's own assertions. |
| `properties` | object | Twenty properties, each a result (`PropertyResult`) with a `state`, a `reason` and a `detail`. |

A report has no overall verdict, and no report establishes certification or compliance with a regulatory framework.

### Trust levels

A record names no trust level of its own: the verifier assigns one (`iltero_schemas.models.common.report_trust`).
`policy_enforced` means a [run statement](#run-statement) the verifier checked, signed by a trusted key of the server
that opened the run, lists the record as one the server accepted, and the record differs from it in nothing it
compared. It says the server accepted the record and signed for it, not that the change met its checks. Every other
record is `self_attested`: the record's own word. A statement that is given but does not verify, or does not
hold for the record, is a problem the report lists, never a quiet fall back to a lower level.

The verifier gives the first reason that holds, in this order (`iltero_schemas.verifier.report`, `_trust_level`;
`TRUST_LEVEL_RESULTS` lists the pairs):

| `level` | `reason` | When |
| --- | --- | --- |
| `self_attested` | `integrity_failed` | The record and the files it cites do not hold together, so nothing it says of itself is taken, whatever a statement says of it. |
| `self_attested` | `run_opened_locally` | No run statement was given, and the tool opened the run, so no server signs for it. |
| `self_attested` | `no_statement_given` | No run statement was given, and the record says a server opened the run. |
| `self_attested` | `refused_by_server` | The run statement lists the record as one the server refused. |
| `self_attested` | `run_statement_does_not_hold` | The statement does not verify, lists a difference from the record, or does not list the record as accepted. The report lists why. |
| `policy_enforced` | `run_statement` | A statement that verified lists the record as accepted (its unit's subject, the record that counts at a stage, or an earlier copy, for the stages it holds), and the record differs from it in nothing it compared. |

`trust_root` (`StatementTrustRoot`) names the key that signed the statement:

| Field | Type | Meaning |
| --- | --- | --- |
| `key_id` | string | The key's id. |
| `listed_in` | string | The file of the trust set that lists it: `iltero`, the file shipped with this contract, or `operator`, an [operator trust file](#operatorsigningkeys) the reader gave. |
| `operator` | string or null | The operator's name, exactly when `listed_in` is `operator`. |
| `trust_data_digest` | digest | The digest of the trust data the reader checked against ([`trust_data_digest`](#the-trust-data-a-stage-names) of its files). |

`run_statement` (`RunStatementFindings`) says what reading the statement found:

| Field | Type | Meaning |
| --- | --- | --- |
| `digest` | digest or null | The statement's digest, the SHA-256 of its payload; `null` when it did not verify. |
| `listed_as` | string or null | How the statement lists the record: a [`RecordListing`](#comparing-a-record-with-its-run-statement). `null` when it did not verify. |
| `run` | object or null | How the run ended, as the statement says (`ReportedRunEnd`): `ending`, `ending_reason`, `ended_at`; `units`, how many units the run was held to (0 for a run that held none and so accepted no record); the counts of `unanswered_results`, `stages_never_accepted` and `documents_never_accepted` over the whole run; and `upload_budget_exceeded`, the upload that exceeded the run's upload budget as the statement names it (`stage`, `unit`, `received_at` and `received_digest`), or `null` when none did (after that upload, the server refused every upload of the run and listed none of them); and `exceptions_approved_by_the_run_starter`, what the run's settings do with an exception approved by the person who started the run (`recorded` or `refused`), `null` for a run that applies no served exception. The row is `null` when the statement did not verify, or is the statement of another run. |
| `problems` | list | Why the statement does not verify, one reason of [`RUN_STATEMENT_DOES_NOT_HOLD`](#verifying-a-run-statement), or every way it does not hold for the record, the [differences](#comparing-a-record-with-its-run-statement) of `compare_record` but `record_refused_by_the_server`, which the trust level and `integrity` report instead. Each is a `reason` and a `sentence` of 1 to 1024 characters. |
| `notes` | list | What the comparison says that is not a problem, in the same shape, such as `record_not_the_one_that_counts`, `record_may_have_been_refused_for_the_upload_budget`, `external_image_accepted_by_its_digest` or `external_image_scanned`. |
| `settings` | object or null | What the server held the run to, as the statement signs it (`RunSettings`, see [Run statement](#run-statement)): `null` unless the trust level is `policy_enforced`, so a reader takes a setting only from a statement that holds for the record and never parses the statement again. |
| `replaces` | object or null | What a re-issued statement replaces, as the server signed it (`ReportedReplacement`): `digest`, the digest of the statement it replaces; `key_id`, the key that signed it; `reason`, why the server re-issued it; and `reissued_at`, when, by the server's clock. `null` when the statement replaces none or did not verify. A re-issue neither raises nor lowers the trust level. |
| `not_compared` | list | Each part of a stage the verifier could not compare (`PartNotCompared`): one the statement signs and the record keeps no copy of (it keeps a marker or nothing), or the CI job of the stage's evaluation inputs when a kept input is not given or cannot be read. `stage` and `part`, one of `approvals`, `commit_review`, `served_exceptions`, `apply_job_details` and `ci_job_of_the_evaluation_inputs`. At most 20, each once, sorted by stage in the order of the lifecycle, then by part in that order. Empty when the statement did not verify. |

The problems use the statement's own codes (`STATEMENT_PROBLEMS`). Bytes that are not a run statement
(`NOT_A_RUN_STATEMENT`) give no report: the writer raises `RunStatementError`.

The model refuses a report whose trust parts disagree (`trust_level_problem`):

| Rule | Refused with |
| --- | --- |
| A trust level is one of the pairs above. | "a trust level is one a verifier assigns, with one of its reasons" |
| A trust root is named exactly when a statement verified. | "a report names a trust root exactly when a run statement verified" |
| An operator is named exactly when an operator's file lists the key. | "a trust root names an operator exactly when an operator's trust file lists its key" |
| A statement that verified names its digest, its listing and, unless it is of another run, how the run ended. | "a run statement that verified names its digest, how it lists the record and, unless it is the statement of another run, how the run ended" |
| The settings are shown exactly when the trust level is `policy_enforced`. | "a report shows a run statement's settings exactly when its trust level is policy_enforced" |
| A statement that did not verify names nothing it replaces. | "a run statement's findings name what it replaces only when it verified" |
| A statement that did not verify has one problem, a reason it does not hold. | "a run statement that did not verify has exactly one problem, why it does not hold" |
| The problems of a statement that verified are differences from the record. | "the problems of a run statement that verified are differences from the record" |
| Notes are notes of a comparison. | "a run statement's notes are notes of a record comparison" |
| A statement that did not verify names no part not compared. | "a run statement that did not verify names no part it could not compare" |
| Parts not compared are named each once, in order. | "a run statement's parts not compared are named each once, by stage in the order of the lifecycle, then part" |
| `run_opened_locally` and `no_statement_given` come with no statement. | "a record whose trust level reason is `<reason>` was given no run statement" |
| A statement with a problem gives a reason that says so. | "a run statement with a problem gives a trust level whose reason says so" |
| `run_statement_does_not_hold` lists a problem. | "a run statement that does not hold has a problem the report lists" |
| `refused_by_server` is given for a record the statement lists as refused. | "a record whose trust level reason is refused_by_server is one the run statement lists as refused" |
| `integrity` is `failed` with `refused_by_server` exactly when the trust level reason is. | "a record's integrity failed as refused_by_server exactly when its trust level reason is refused_by_server" |
| `integrity` is `failed` with `file_digests` exactly when the trust level reason is `integrity_failed`. | "a record's integrity failed on its files exactly when its trust level reason is integrity_failed" |
| A `policy_enforced` record is listed as accepted by a statement that verified. | "a policy_enforced record is one a run statement that verified lists as accepted" |
| `integrity` is `verified` exactly for a `policy_enforced` record. | "a record's integrity is verified by a run statement exactly when its trust level is policy_enforced" |
| A property other than `bundle_signature` is `verified` only for a `policy_enforced` record. | "a property is verified by a run statement only for a policy_enforced record" |

### Properties

Each result has three fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `state` | string | One of the six states below. |
| `reason` | string or null | A short name for why the property has its state, or `null` when there is nothing to name. |
| `detail` | string or null | A plain sentence about what the verifier found, 1 to 1024 characters (`RESULT_DETAIL_MAX_LENGTH`), with no control character, or `null` when there is nothing to add. |

A `detail` never changes what a state means and never makes a result stronger than its state. It is for people to read:
a reader must not parse it.

| State | Meaning |
| --- | --- |
| `verified` | Checked: a signature the verifier checked covers the values it rests on, and they show it holds. |
| `failed` | Checked, and it does not hold. |
| `could_not_decide` | Examined, but the verifier could not decide. |
| `not_assessed` | Not assessed for this record, for example because the step it reads is pending or out of scope. |
| `not_performed` | The record shows the step did not happen. |
| `claimed_by_record` | The only evidence is the record's own claim. |

A property is `verified` only when a signature the verifier checked covers the values it rests on. Every `verified`
result but `bundle_signature`'s rests on the run statement, and its reason is `run_statement` or names what the
statement signs (`served_and_named_by_every_accepted_result`, `pinned_and_named_by_accepted_record`).
`bundle_signature`'s, `bundle_signature_checked`, rests on the signature of the served bundle each stage kept: it is
the one result a record read with no run statement can show as `verified`.

| Property | What `verified` means |
| --- | --- |
| `integrity` | The record's structure is valid, the evidence it cites has not changed, and it is a record the server accepted. |
| `source_identity` | The repository and the commit are those of the CI jobs the server verified held the stages' tokens. |
| `approval_identity` | Every approval is one the server served the stage. |
| `bundle_signature` | The served bundle each stage names, as it kept it, is signed by an authorized key that was not revoked; that the stage ran it stays the record's word. |
| `bundle_used` | The server held the run to the bundle every stage names. |
| `stage_completeness` | Every required stage is present, and every required assertion has a result or is listed as not evaluated. |
| `plan_apply_match` | The plan the record says was evaluated is the plan it says was applied. |
| `check_after_deployment` | A check after the deployment ran. |
| `deployment_coverage` | No deployment of the project and environment is missing a record. |
| `exceptions` | Every exception relied on was served by the server and in force at the reference time of the stage that relied on it. |
| `commit_review` | Every commit the change ships was reviewed. |
| `reference_time` | Every stage took its reference time, which every expiry and ordering comparison uses, from the server, at the signed time its activity binds the stage to: when the server issued the stage's token, or the reply it served the stage. |
| `evaluator_binary` | Every evaluation ran on the binary of the Open Policy Agent (OPA) release this contract pins, for its platform. |
| `scanner_reports` | Every scanner verdict comes from a report of the pinned scanner the server that opened the run required, run on the plan the record evaluated. |
| `plan_age` | No more than the limit passed between the server receiving the plan-stage record that counts and issuing the apply job's details: all the server's own times and its limit. |
| `apply_job_approval_order` | The server received every approval of the apply job at or after `plan_stage_record_accepted_at`, when it received the plan-stage record that counts, and none before. An approval's time is when the server received it, not when the reviewer gave it. |
| `received_plan_file` | The apply job reported, by its digest, the saved plan file the plan stage evaluated. |
| `rendered_plan` | The plan the apply job reports it rendered from its saved plan file is the evaluated plan. |
| `pinned_plan` | The plan the record names as evaluated is the plan the server pinned. |
| `replan_resource_actions` | The re-plan the pipeline reports from the apply job acts on the same resources, with the same actions, as the evaluated plan. |

No result of `plan_apply_match`, `check_after_deployment`, `deployment_coverage`, `evaluator_binary`,
`scanner_reports`, `received_plan_file`, `rendered_plan` or `replan_resource_actions` is `verified`: no signature the
verifier checks covers them. The received plan file and the rendered plan are what the apply job reported, the
re-plan is the pipeline's, and which evaluator and scanners ran is the record's word.

Key rules:

- When `integrity` is `failed` with the reason `file_digests`, every other property is `could_not_decide` with the
  reason `integrity_failed`: a record that does not hold together says nothing a verifier can take about itself.
  Any other is refused: "when a record's integrity is not established, every other property is could_not_decide with
  the reason integrity_failed".
- Otherwise each property has one of the results a verifier gives it
  (`iltero_schemas.models.common.verification.PROPERTY_RESULTS`), each a state and a reason, and any other is refused:
  "`<property>` is one of the results a verifier gives that property". The model checks that the pair is one of these,
  and the [trust rules](#trust-levels); it does not read the record, so which result a record gets is set by the rules
  below and the [`reports_expected/`](02-conformance-vectors.md#vector-folders) vectors.

  | Property | State | Reason | Meaning |
  | --- | --- | --- | --- |
  | `integrity` | `claimed_by_record` | `file_digests` | The files the record cites hold the digests it names, which anyone who can edit them can recompute. |
  | `integrity` | `verified` | `run_statement` | As `file_digests`, and a run statement that holds for the record lists its digest as accepted. |
  | `integrity` | `failed` | `refused_by_server` | The run statement lists the record as one the server refused. The detail names the list, the stage and the reason the server signed, such as "the run statement lists this record among the records the server read and refused, at the post_deploy stage, for record_not_accepted"; the other list is "uploads refused before reading". |
  | `source_identity` | `not_assessed` | `ci_job_held_by_server` | Iltero Platform, which opened the run, verified its CI jobs; the record does not carry them, and no run statement that holds signs them. |
  | `source_identity` | `not_performed` | `run_opened_locally` | The tool opened the run, so no CI job was verified. |
  | `source_identity` | `verified` | `run_statement` | The record's commit, and its repository when it names one, are those of the CI job the statement signs for each stage. The detail names the pipeline definition the CI system's identity token named for each job (`job_definition`), each once, in the order of the stages, such as "the pipeline definition the CI system's identity token named for each job: example/payments/.github/workflows/deploy.yml at refs/heads/main (commit c84e7a1000000000000000000000000000000000)"; a definition pinned to a commit is named "at commit `<commit>`". For a record that names no repository, it starts "the record names no repository, so only its commit is verified; ". |
  | `source_identity` | `failed` | `verified_source_differs` | An evaluation input of a stage names another CI job identity (`verified_source`) than the `ci_job` the statement signs for that stage. |
  | `source_identity` | `failed` | `ci_job_differs` | The record's commit, or its repository, is not that of the CI job the statement signs for a stage. |
  | `approval_identity` | `claimed_by_record` | `approvals_listed` | The pre-deploy stage lists approvals: its writer's claim. |
  | `approval_identity` | `not_performed` | `no_approval_served` | Iltero Platform opened the run, and the pre-deploy stage keeps an empty list of approvals. |
  | `approval_identity`, `commit_review` | `not_assessed` | `not_in_activity` | The record's activity has no pre-deploy stage, as an image build has none. |
  | `exceptions` | `not_assessed` | `not_in_activity` | The record's activity applies no exception at any stage, Iltero Platform's or the project's own, as an image build applies none. |
  | `approval_identity`, `exceptions`, `commit_review` | `not_assessed` | `pre_deploy_out_of_scope` | The record leaves the pre-deploy stage out of scope for a reason other than `needs_the_server`. |
  | `approval_identity`, `exceptions`, `commit_review` | `not_performed` | `run_opened_locally` | The tool opened the run, so Iltero Platform served no approval, exception or commit review, and no check of one happened. |
  | `approval_identity`, `exceptions`, `commit_review` | `not_assessed` | `pre_deploy_pending` | The record expects the pre-deploy stage, and the run that would report it is still in progress. |
  | `approval_identity`, `commit_review` | `could_not_decide` | `not_supplied_by_the_server` | Iltero Platform opened the run, a check needed the value, and the pre-deploy stage kept the unknown marker in its place. |
  | `approval_identity`, `commit_review` | `not_assessed` | `not_read_by_the_stage` | None of the pre-deploy stage's results read the value, so the stage kept the `not_read_by_the_stage` marker. |
  | `approval_identity`, `exceptions`, `commit_review` | `verified` | `run_statement` | A run statement that holds for the record signs the stage's copy: the approvals listed, the served exceptions relied on, who approved each included, or a commit review whose outcome is `reviewed`. A revocation after the server served the exceptions stays the server's to confirm. |
  | `approval_identity`, `exceptions`, `commit_review` | `failed` | `served_part_differs` | The stage's copy of the part is not the one the run statement signs. |
  | `exceptions` | `failed` | `kept_exceptions_do_not_hold` | An exceptions file a stage kept, the project's own or the [one Iltero Platform served](#servedexceptions), does not give the exceptions the record names, or was served to another run, stage or environment. |
  | `exceptions` | `claimed_by_record` | `served_exception_approved_by_run_starter` | As `served_exception_relied_on`, and the kept copy says the person who approved one of those exceptions [started the run](#the-runs-starter). |
  | `exceptions` | `claimed_by_record` | `served_exception_approver_not_linked_to_run_starter` | A run statement that holds for the record signs the kept copy and its settings say `recorded`, and the copy says Iltero Platform could not tell whether the person who approved one of the exceptions the record relies on [started the run](#the-runs-starter). Not given without such a statement, or when the settings say `refused`. |
  | `exceptions` | `claimed_by_record` | `accepted_external_image_approved_by_run_starter` | The deployed image was accepted by its digest in place of an accepted build, and the acceptance the record names says the person who approved it [started the run](#the-runs-starter). Without a run statement that holds, only the server confirms that it served the acceptance and who approved it. |
  | `exceptions` | `claimed_by_record` | `accepted_external_image_approver_not_linked_to_run_starter` | As above, for an acceptance whose approver Iltero Platform could not tell apart from the run's starter: given only beside a run statement that holds for the record and whose settings say `recorded`. |
  | `exceptions` | `failed` | `exception_the_settings_refuse_served` | The run statement says the run's settings `refused` an exception approved by the person who started the run, or by someone Iltero Platform could not tell apart from them, and a stage's kept copy of its served exceptions holds one, relied on or not |
  | `exceptions` | `claimed_by_record` | `served_exception_relied_on` | The plan stage names a failed result that an exception Iltero Platform served covers, and the kept copy gives that exception. With no run statement that holds, only the server confirms that it served that copy and who approved each exception. Whether an exception was revoked after the server served the copy stays the server's to confirm, with or without a run statement. |
  | `exceptions` | `claimed_by_record` | `served_exceptions_not_relied_on` | The stage that applies served exceptions applied those Iltero Platform served, and names no failed result they cover. |
  | `exceptions` | `claimed_by_record` | `project_exception_relied_on` | An event names an exception from the [project's own exceptions file](#localexceptions): the project's own word. |
  | `exceptions` | `claimed_by_record` | `project_exceptions_file_not_relied_on` | A stage applied the project's own exceptions file, and no event relied on an exception from it. |
  | `bundle_signature` | `verified` | `bundle_signature_checked` | Every stage that names the server's bundle kept its tarball, the tarball read back under a key of the reader's trust set and its signature verified, and the stage names the trust data the reader holds. That the stage ran that bundle stays the record's word. The one `verified` result a record read with no run statement can give. |
  | `bundle_signature` | `not_performed` | `local_assertions` | No stage names the server's bundle: the checks were the project's own. |
  | `bundle_signature` | `failed` | `trust_data_differs` | A stage names other trust data than the reader holds, so it checked its bundle against other keys. The detail names the first such stage and both digests. |
  | `bundle_signature` | `failed` | `bundle_of_another_server` | A stage's bundle is signed by a key that is not one of the server the run statement names. |
  | `bundle_used` | `verified` | `served_and_named_by_every_accepted_result` | The run statement says the server held the run to the bundle every stage names. That the evaluator ran from it stays the record's word. |
  | `bundle_used` | `claimed_by_record` | `server_bundle_named` | A stage names the server's bundle, and no run statement that holds says the run was held to it. |
  | `bundle_used` | `not_performed` | `local_assertions` | The checks were the project's own. |
  | `bundle_used` | `failed` | `bundle_differs` | A stage names another bundle than the run statement's settings. |
  | `stage_completeness` | `claimed_by_record` | `expected_stages` | Every stage the record expects reported. |
  | `stage_completeness` | `not_assessed` | `stages_pending` | The run is still in progress. |
  | `stage_completeness` | `failed` | `stage_not_reported` | The record is finished, and a stage it expects was never reported. |
  | `stage_completeness` | `verified` | `run_statement` | The record is its unit's subject in a run statement that holds, reports every stage it expects, the run left no result it required of the unit unanswered, and the server accepted every document the unit's stages were to send beside their records. |
  | `stage_completeness` | `failed` | `run_abandoned` | As above, but the run was abandoned and left a required result of the unit unanswered. The detail gives the end time and the count, such as "the run was abandoned at `<time>`: 1 required result never answered". |
  | `stage_completeness` | `failed` | `required_results_unanswered` | As above, but the run closed and left one: "the run closed at `<time>`: `<n>` required results never answered". When documents were never accepted too, the detail adds ", and `<n>` documents never accepted". |
  | `stage_completeness` | `failed` | `documents_never_accepted` | As above, but the run left no required result of the unit unanswered, and the server never accepted a document the unit's stages were to send beside their records: "the run closed at `<time>`: 1 document never accepted" ("the run was abandoned at …" for an abandoned run). The trust level is unchanged. |
  | `stage_completeness` | `failed` | `required_results_left_out_not_listed` | A stage of the record holds no evaluation of more required assertions than the run statement lists as unanswered there. |
  | `stage_completeness` | `failed` | `expected_stages_differ`, `stage_not_listed` or `required_assertions_differ` | The record's expected stages, a stage it holds, or a stage's required assertions are not those the run statement signs. |
  | `stage_completeness`, `check_after_deployment` | `not_assessed` | `later_record_holds_the_later_stages` | The run statement names a later record as the one that holds the stages after this record's. The detail names it: "the run statement names a later record, `<digest>`, that holds the later stages". For `check_after_deployment`, in place of `stage_pending` only. |
  | `plan_apply_match` | `not_assessed` | `not_in_activity` | The record's activity applies no plan. |
  | `plan_apply_match` | `not_performed` | `no_post_deploy_stage` | No stage compared the applied plan. |
  | `plan_apply_match` | `claimed_by_record` | `plan_digests_compared` | The digests the record names of the evaluated plan and the applied plan match. |
  | `plan_apply_match` | `claimed_by_record` | `redacted_plan_only` | In a run the tool opened that names no saved plan file, the digests of the redacted plans match; hidden values were not compared. When the digests match, a verifier gives this reason exactly when `run.opened_by` is `local` and `change.plan.artifact_digest_source` is `not_provided`, and `plan_digests_compared` otherwise. A failed comparison gives `plan_digests_compared`: redacted plans that differ already show the plans differ. |
  | `plan_apply_match` | `failed` | `plan_digests_compared` | The digests the record names of the evaluated plan and the applied plan do not match. |
  | `plan_apply_match` | `could_not_decide` | `binding_undecided` | The record's plan digests could not be compared. |
  | `check_after_deployment` | `claimed_by_record` | `reported_by_pipeline` | The pipeline reported the `post_verify` stage, which only the pipeline's word supports. |
  | `check_after_deployment` | `not_assessed` | `stage_pending` | The record expects the stage, and the run that would report it is still in progress. |
  | `check_after_deployment` | `not_performed` | `stage_not_reported` | The record expects the stage, and it was never reported. |
  | `check_after_deployment` | `not_assessed` | `project_config`, `environment_policy` or `not_supported` | The record leaves the stage out of scope for that reason. |
  | `check_after_deployment` | `not_assessed` | `not_in_activity` | The record's activity has no stage after deployment, as an image build has none. |
  | `deployment_coverage` | `not_assessed` | `null` | No reader of one record knows of a deployment that left no record. |
  | `commit_review` | `claimed_by_record` | `reviewed` | The pre-deploy stage kept a commit review whose outcome is `reviewed`: its writer's claim. |
  | `commit_review` | `failed` | `not_reviewed`, `review_starting_point_not_in_history`, `head_commit_before_review_starting_point`, `source_commit_not_verified_commit` or `build_commit_not_verified_commit` | The kept outcome, which shows that a commit the change ships was not reviewed. |
  | `commit_review` | `could_not_decide` | `too_many_commits` | The kept outcome: more commits than Iltero Platform checks, so it was not decided. |
  | `commit_review` | `not_performed` | `no_review_starting_point` | The kept outcome: no review starting point, so no commit was checked. |
  | `reference_time` | `not_performed` | `runner_clock` | At least one stage took its reference time from the runner's own clock, so no trusted time source was used. |
  | `reference_time` | `claimed_by_record` | `server` | Every stage took its reference time from Iltero Platform: the record's own claim, unless a run statement binds the time to the record. |
  | `reference_time` | `verified` | `run_statement` | As `server`, and each time is the signed time its stage's activity binds it to: when the run statement says the server issued the stage's token, or the reply it served the stage. |
  | `reference_time` | `failed` | `reference_time_differs` | A stage took its time from the server, and it is not the signed time its stage's activity binds it to. |
  | `reference_time` | `failed` | `reply_issued_before_token_issued` | The run statement says the server issued a stage its reply before it issued the stage's token. |
  | `evaluator_binary` | `claimed_by_record` | `pinned_binary_named` | Every OPA evaluation names the pinned binary for its platform. |
  | `evaluator_binary` | `failed` | `other_binary_named` | An OPA evaluation names another release, a platform the pin has no binary for, or another binary. |
  | `evaluator_binary` | `not_assessed` | `no_opa_evaluation` | No evaluation of the record ran on OPA. |
  | `scanner_reports` | `failed` | `kept_files_do_not_give_the_verdicts` | A scanner evaluation, or the vulnerability findings of an image, does not follow from the files its stage kept. |
  | `scanner_reports` | `failed` | `other_scanner_named` | A report of a scanner the Iltero CLI ran names a release, platform or digest the [scanner pin](02-conformance-vectors.md#the-pinned-scanner-releases) does not give, or another input kind or configuration than its [pinned run](02-conformance-vectors.md#the-pinned-scanner-runs). |
  | `scanner_reports` | `failed` | `scanner_check_mapping_differs` | A stage applied another served scanner check mapping than the run statement's settings. |
  | `scanner_reports` | `failed` | `scanner_report_written_before_token_issued` | A scanner report of an image build's plan stage was written more than 300 seconds before the run statement says the stage's token was issued. |
  | `scanner_reports` | `failed` | `scanner_report_written_after_run_ended` | A scanner report of an image build's plan stage was written more than 300 seconds after the run ended, as the run statement says. |
  | `scanner_reports` | `failed` | `another_build` | An image deploy names another build than the one the run statement says the server accepted, so the vulnerability scans its checks read may not be the ones the server served. |
  | `scanner_reports` | `failed` | `scanner_requirements_differ` | A stage names other groups of scanners than the run statement's settings. |
  | `scanner_reports` | `failed` | `vulnerability_database_differs` | A vulnerability database a stage's scans matched against is not one the run statement says the server served, in its settings or, for an image deploy, in the accepted build: its registry, digest, size, schema version or build time differs, or none of its scanner and role was served. |
  | `scanner_reports` | `failed` | `vulnerability_database_age_limit_differs` | A stage measured its vulnerability databases against another age limit than the run statement's settings. |
  | `scanner_reports` | `failed` | `scanner_pin_differs` | A stage's scans ran under another scanner pin than the run statement names, in its settings or, for an image deploy, in the accepted build. |
  | `scanner_reports` | `not_performed` | `scanner_requirement_not_met` | A group of scanners a stage requires is [unmet](#how-evaluators-combine) for a check and subject: each member that evaluated it gave a gap. |
  | `scanner_reports` | `not_performed` | `scanner_requirement_not_met_for_a_platform_image` | No scanner of a group the stage requires read a platform image of the image, so the scan the run required did not happen for it. |
  | `scanner_reports` | `not_performed` | `run_opened_locally` | An image deploy of a run the tool opened: no server accepted a build whose vulnerability scans the deploy reads. |
  | `scanner_reports` | `claimed_by_record` | `scanner_filters_stated_by_record` | A kept Trivy report of the image came from a scanner the pipeline ran, and the report does not show the settings it ran with, such as the severities or vulnerabilities it left out: the pipeline's word. |
  | `scanner_reports` | `claimed_by_record` | `vulnerability_database_stated_by_record` | A scan of the image kept a report in a run the tool opened: no server served the vulnerability databases it matched against, so only the record says which they were and when they were built. |
  | `scanner_reports` | `claimed_by_record` | `ran_by_pipeline` | A kept scanner report says the pipeline ran it: the pipeline's word. |
  | `scanner_reports` | `claimed_by_record` | `ran_by_iltero_cli` | Every kept scanner report says the Iltero CLI ran it, each naming the pinned release: the record's word. |
  | `scanner_reports` | `not_assessed` | `not_in_activity` | The record's activity gives no `scanner_reports` result and keeps no scanner report at any stage. No activity of this contract gives it: an image build, an image deploy and an external image scan read their vulnerability scans. |
  | `scanner_reports` | `not_assessed` | `no_scanner_report` | No stage read a scanner report, and none requires one: also an image build that names no vulnerability scan, or whose scans kept no report, and an image deploy of a tracked run whose accepted build names no scan and whose environment requires no scanner group. In a run Iltero Platform opened, only Iltero Platform confirms that its stages required none. |

- For the six properties about the job that applies an infrastructure change,
  `iltero_schemas.models.iac.apply_job_results.apply_job_results(car)` gives every result the record alone gives, by
  property name. It takes each property's pass, fail, unknown or not applicable from the status its built-in check
  must have (see [The checks of the apply job](#the-checks-of-the-apply-job)), worked out from the apply job's details
  the pre-deploy stage kept, the approvals beside them, the evaluated plan and `change.replan_check`, and adds only the
  reason that tells two failures or two unknowns apart, and a detail. It never reads an evaluation: an evaluation that
  ended in `error` decides nothing, and the detail says so ("the check's evaluation ended in error, which decides
  nothing; this result is read from the details kept"). The first result that holds, in this order, is the property's:
  `not_in_activity` (an activity other than `iac_change`, an image deploy included, though it has a pre-deploy stage),
  `pre_deploy_out_of_scope`, `run_opened_locally`, `pre_deploy_pending`, `not_supplied_by_the_server` (the details are the
  unknown marker; for `apply_job_approval_order`, also the approvals, after the two results that do not need them),
  then the property's own results in the order of
  `iltero_schemas.models.common.verification.APPLY_JOB_RESULT_ORDER`:

  | Property | State | Reason | When |
  | --- | --- | --- | --- |
  | `plan_age` | `failed` | `plan_older_than_limit` | More than `plan_age_limit.seconds` passed between Iltero Platform receiving the plan-stage record and issuing the details (`apply_job_timing`). The detail gives both. |
  | `plan_age` | `claimed_by_record` | `plan_age_within_limit` | Otherwise. |
  | `apply_job_approval_order` | `not_performed` | `plan_and_apply_in_one_job` | The run plans and applies in one job. |
  | `apply_job_approval_order` | `not_performed` | `approval_not_required` | The environment's policy requires no approval of the apply job. The detail names the policy version. |
  | `apply_job_approval_order` | `failed` | `approved_before_plan_stage_record_accepted` | An approval of the apply job was received before `plan_stage_record_accepted_at`. When no approval came at or after it as well, the detail says so. |
  | `apply_job_approval_order` | `failed` | `no_approval_after_plan_stage_record_accepted` | No approval of the apply job was received at or after it. |
  | `apply_job_approval_order` | `claimed_by_record` | `approved_after_plan_stage_record_accepted` | Otherwise. The detail names each counted approval by its id and time. |
  | `received_plan_file` | `not_performed` | `plan_and_apply_in_one_job` | The run plans and applies in one job. |
  | `received_plan_file` | `failed` | `plan_file_not_sent` | The later apply job sent no saved plan file. |
  | `received_plan_file` | `failed` | `received_plan_file_differs` | `received_plan_file_digest` is not `change.plan.artifact_digest`. |
  | `received_plan_file` | `claimed_by_record` | `received_plan_file_matches` | Otherwise. |
  | `rendered_plan` | `not_performed` | `plan_and_apply_in_one_job` | The run plans and applies in one job. |
  | `rendered_plan` | `failed` | `rendered_plan_differs` | The rendered plan's digest, version or tool is not the evaluated plan's. |
  | `rendered_plan` | `could_not_decide` | `rendered_plan_not_sent` | The apply job reported no rendered plan. |
  | `rendered_plan` | `claimed_by_record` | `rendered_plan_matches` | Otherwise. |
  | `pinned_plan` | `failed` | `plan_differs_from_pinned_plan` | `pinned_plan_digest` is not `change.plan.digest`. |
  | `pinned_plan` | `claimed_by_record` | `evaluated_plan_is_pinned_plan` | Otherwise. |
  | `replan_resource_actions` | `not_performed` | `plan_and_apply_in_one_job` | The run plans and applies in one job. |
  | `replan_resource_actions` | `failed` | `rendered_plan_differs` | The rendered plan is not the evaluated plan, which decides it before the comparison. |
  | `replan_resource_actions` | `failed` | `resource_actions_differ` | `change.replan_check` names differences. The detail gives their count and the first address as the record keeps it, a marker named as "an address the record keeps redacted". |
  | `replan_resource_actions` | `could_not_decide` | `replan_not_compared` | The apply job compared no re-plan. |
  | `replan_resource_actions` | `claimed_by_record` | `same_resource_actions` | Otherwise. |

  A run statement that holds for the record upgrades three of them, since the details behind them are the server's own:
  `plan_age` and `apply_job_approval_order` to `verified` with `run_statement`, and `pinned_plan` to `verified` with
  `pinned_and_named_by_accepted_record` (the statement signs the details that say the plan the accepted record names as
  evaluated is the plan the server pinned; that the runner evaluated that plan stays its word). Each of the six is
  `failed` with `served_part_differs` when the pre-deploy stage's copy of the apply job's details is not the one the
  statement signs, and `apply_job_approval_order` also when its copy of the approvals is not.

  A detail names at most three approvals (`MAX_NAMED_APPROVALS`), each id cut to 64 characters
  (`MAX_NAMED_ID_LENGTH`), with their times and how many more there are, or a count of differences and the first
  address as the record keeps it, cut to 256 characters (`MAX_NAMED_ADDRESS_LENGTH`), never a value. The order reasons
  keep the name of the field `plan_stage_record_accepted_at`, whose time is Iltero Platform's receipt of the
  plan-stage record that counts. A report's results are checked against its record only by computing them again from
  the record.
- One record gives one report. For `approval_identity`, `exceptions` and `commit_review`, a verifier takes the first
  result in this order that holds for the record
  (`iltero_schemas.models.common.verification.PRE_DEPLOY_RESULT_ORDER`, with `first_that_holds`). When none holds,
  the result is the pre-deploy stage's own: `approvals_listed`, `no_approval_served`, `not_read_by_the_stage`,
  or `not_supplied_by_the_server`, or, for a commit review the stage kept, the result
  `iltero_schemas.models.common.verification.COMMIT_REVIEW_RESULTS` names for its outcome, with the outcome as the
  reason.

  | Order | State | Reason | Properties |
  | --- | --- | --- | --- |
  | 1 | `failed` | `kept_exceptions_do_not_hold` | `exceptions` |
  | 2 | `claimed_by_record` | `served_exception_approved_by_run_starter` | `exceptions` |
  | 3 | `claimed_by_record` | `served_exception_approver_not_linked_to_run_starter` | `exceptions` |
  | 4 | `claimed_by_record` | `accepted_external_image_approved_by_run_starter` | `exceptions` |
  | 5 | `claimed_by_record` | `accepted_external_image_approver_not_linked_to_run_starter` | `exceptions` |
  | 6 | `claimed_by_record` | `served_exception_relied_on` | `exceptions` |
  | 7 | `claimed_by_record` | `project_exception_relied_on` | `exceptions` |
  | 8 | `verified` | `run_statement` | `exceptions` |
  | 9 | `claimed_by_record` | `served_exceptions_not_relied_on` | `exceptions` |
  | 10 | `claimed_by_record` | `project_exceptions_file_not_relied_on` | `exceptions` |
  | 11 | `not_assessed` | `not_in_activity` | `approval_identity`, `exceptions`, `commit_review` |
  | 12 | `not_assessed` | `pre_deploy_out_of_scope` | `approval_identity`, `exceptions`, `commit_review` |
  | 13 | `not_performed` | `run_opened_locally` | `approval_identity`, `exceptions`, `commit_review` |
  | 14 | `not_assessed` | `pre_deploy_pending` | `approval_identity`, `exceptions`, `commit_review` |

  The exception results come first, and a kept exceptions file that does not hold comes before any of them. The plan
  stage applies exceptions, so a pre-deploy stage that is not in the activity, is out of scope or is still pending does
  not hide an exception the record relied on. With a run statement that holds for the record,
  `served_exception_relied_on` becomes `verified` with `run_statement`: the statement signs the copy, and the kept-file
  checks match each exception to the results it covers at the stage's reference time, which the statement signs too.
  It comes after `project_exception_relied_on`, which nothing signs, so a record that relies on both is not verified.
  A run the tool opened that leaves its pre-deploy stage out as `needs_the_server` gets `run_opened_locally`, not
  `pre_deploy_out_of_scope`: no server will serve that run its approvals. A verifier passes `first_that_holds` only
  results the property can take: an exception result given for `approval_identity` is refused when the report is read.
- `iltero_schemas.models.common.report_results.exception_results(car, files, *, approved_by_the_run_starter)` gives
  each exception result that holds for a record, with its detail, from the record and the files its stages kept (a
  [`KeptFiles`](#the-check-a-reader-runs)): those the exceptions Iltero Platform served give, then those the project's
  own exceptions files give, as the record's activity reads them (`Activity.project_exception_results`: an
  `iac_change`'s own exceptions, `iltero_schemas.models.iac.exception_results`; none for an image build or deploy).
  `approved_by_the_run_starter` is required: the setting a run statement that holds for the record signs, or `None`
  when none is given; only `recorded` adds `served_exception_approver_not_linked_to_run_starter` and
  `accepted_external_image_approver_not_linked_to_run_starter`. A
  verifier passes these, with the pre-deploy results that hold
  (`iltero_schemas.models.common.pre_deploy_results.pre_deploy_holding`), to `first_that_holds`. The served results
  apply only to a run Iltero Platform opened. `not_in_activity` holds when the record's activity applies no exception
  at any stage, as for an image build, whoever opened the run; it comes before `run_opened_locally`.
- `not_supplied_by_the_server` applies only to a run Iltero Platform opened. Neither `not_supplied_by_the_server` nor
  `not_read_by_the_stage` is ever an `exceptions` result.
- The `reference_time` result follows the weakest source any stage took its time from.
- `iltero_schemas.models.common.pinned_evaluator.evaluator_binary_result(events)` gives the `evaluator_binary` result.
  For `other_binary_named`, its `detail` is the first problem
  [`pinned_evaluator_problems`](#assuranceevent) lists, as `<where> <what>`, such as
  "events.0.provenance.evaluator.digest is not the digest of the pinned OPA binary for its platform". When the
  evaluations have more problems, the detail ends with their count, such as " (4 more problems)". The property
  compares the binary the record states with this contract release's pin; it cannot show which binary ran.
- `iltero_schemas.models.common.report_results.scanner_reports_result(car, files)` gives the `scanner_reports`
  result the record alone gives: the first of `iltero_schemas.models.common.verification.SCANNER_REPORTS_RESULT_ORDER`
  that holds, in the order of the table above, the results only a run statement gives (`scanner_check_mapping_differs`,
  `scanner_report_written_before_token_issued`, `scanner_report_written_after_run_ended`, `another_build`,
  `scanner_requirements_differ`, `vulnerability_database_differs`, `vulnerability_database_age_limit_differs`,
  `scanner_pin_differs`) aside. The
  results that hold come from the record's activity (`Activity.scanner_reports_results`), with `other_scanner_named`
  beside them. An activity that gives none gets `not_in_activity` when its stages keep no scanner report, and
  `no_scanner_report` otherwise. The `other_scanner_named` detail is the first problem `pinned_scanner_problems`
  lists, as `<where> <what>`, followed by the count of the rest, as for `kept_files_do_not_give_the_verdicts`.
  - For an `iac_change`, who ran the reports is judged per kept report: any kept report the pipeline ran gives
    `ran_by_pipeline`, even beside reports the Iltero CLI ran.
  - For an image build, the results come from its vulnerability scans. A Trivy report the pipeline ran gives
    `scanner_filters_stated_by_record`; a Grype report states the settings it ran with. A scan that kept a report in a
    run the tool opened gives `vulnerability_database_stated_by_record`. Both come before `ran_by_pipeline`, so a
    record of a local image shows them. When both hold, the `scanner_filters_stated_by_record` detail adds "no server
    served the vulnerability databases the scans matched against either, so which databases they were and when they
    were built are the record's word too". A build that names no scan, or whose scans kept no report, gives
    `no_scanner_report`.
  - For an image deploy, the results come from the scans its accepted build cites. A run the tool opened gives
    `run_opened_locally`, since no server accepted a build for it. A tracked run gives `ran_by_iltero_cli` when its
    build cites a scan, which only the Iltero CLI runs in a tracked build, and `no_scanner_report` when its build names
    no scan and the environment requires no scanner group. When the environment requires a group and the build names
    no scan, no scanner of that group read any platform image, so the deploy gives
    `scanner_requirement_not_met_for_a_platform_image`, naming its first platform image. An image deploy never gives
    `not_in_activity`.
  - For both, `scanner_requirement_not_met_for_a_platform_image` holds when no scanner of a group the stage requires
    read a platform image of the image; for a deploy, the groups are the environment's (`vulnerability_scan_settings`).
    Its detail names the group's scanners and the platform image, such as "no scanner of the required group of grype,
    trivy read the platform image sha256:…". The `kept_files_do_not_give_the_verdicts` detail is "the vulnerability
    findings do not follow from the kept scan files: " followed by the first problem `image_scan_problems` or
    `cited_scan_problems` lists, as `<where> <what>`, and the count of the rest.
- `iltero_schemas.models.iac.report_results.plan_apply_match_result(car)` gives the `plan_apply_match` result, from
  the post-deploy stage's one evaluation of `ILT.IAC.DEPLOYMENT.CONTENT.APPLIED_PLAN_MATCHES_EVALUATED_PLAN`.
- The `kept_exceptions_do_not_hold` detail is the first problem
  [`local_exception_problems`](#a-stage-that-applies-the-file) and
  [`served_exception_problems`](#checking-the-kept-copy) list, and the `kept_files_do_not_give_the_verdicts` detail
  of an `iac_change` the first problem [`scanner_evidence_problems`](#the-check-a-reader-runs) lists, as
  `<where> <what>`, followed by the count of the rest, such as " (and 1 more problem)" or " (and 2 more problems)".
  The `served_exception_relied_on` detail is the fixed sentence `report_results.SERVED_EXCEPTION_RELIED_ON`: "the
  kept copy gives each failure the record names as excepted; only the server that opened the run confirms that it
  served that copy, who approved each exception and whether one was revoked, and whether an exception was in force
  rests on the stage's reference time". The
  `served_exception_approved_by_run_starter` detail is `report_results.APPROVED_BY_RUN_STARTER`: "the kept copy says the
  person who approved an exception the record relies on started the run, and gives each failure the record names as
  excepted; unless a run statement that holds signs this copy, only the server that opened the run confirms that it
  served it and who approved each exception, and only that server confirms whether an exception was revoked after it
  served the copy". The
  `served_exception_approver_not_linked_to_run_starter` detail is `report_results.APPROVER_NOT_LINKED_TO_RUN_STARTER`:
  "the run's settings say such exceptions are recorded, and the copy the run statement signs says the server could not
  tell whether the person who approved an exception the record relies on started the run; whether an exception was
  revoked after the server served it stays the server's to confirm". The three stand only beside kept copies that hold:
  when `local_exception_problems` or `served_exception_problems` list a problem, these
  results carry no detail, and `kept_exceptions_do_not_hold` comes first anyway. The `scanner_requirement_not_met`
  detail names the stage and the group's scanners, sorted, such as "in the plan stage, the required group of checkov,
  trivy gave only gaps for a check". A detail never holds a value from a kept file.
- Call these functions on a record whose integrity holds: when it does not, every other property is
  `could_not_decide`.

### What a run statement changes

A run statement that verified and holds for the record covers the values it signs, so each result that rests on them
becomes `verified`, naming that basis (`iltero_schemas.verifier.UPGRADED_BY_RUN_STATEMENT`, and, for `exceptions`,
`exceptions_result(..., served_copy_signed=True)` in `iltero_schemas.verifier.record_results`). The detail stays the
one the record alone gives.

| Property | Result the record alone gives | Becomes |
| --- | --- | --- |
| `integrity` | `claimed_by_record`, `file_digests` | `verified`, `run_statement` |
| `source_identity` | `not_assessed`, `ci_job_held_by_server` | `verified`, `run_statement` |
| `approval_identity` | `claimed_by_record`, `approvals_listed` | `verified`, `run_statement` |
| `commit_review` | `claimed_by_record`, `reviewed` | `verified`, `run_statement` |
| `exceptions` | `claimed_by_record`, `served_exception_relied_on` | `verified`, `run_statement`, by the order above (`exceptions_result`) |
| `reference_time` | `claimed_by_record`, `server` | `verified`, `run_statement` |
| `bundle_used` | `claimed_by_record`, `server_bundle_named` | `verified`, `served_and_named_by_every_accepted_result` |
| `plan_age` | `claimed_by_record`, `plan_age_within_limit` | `verified`, `run_statement` |
| `apply_job_approval_order` | `claimed_by_record`, `approved_after_plan_stage_record_accepted` | `verified`, `run_statement` |
| `pinned_plan` | `claimed_by_record`, `evaluated_plan_is_pinned_plan` | `verified`, `pinned_and_named_by_accepted_record` |

`stage_completeness` is decided only for the stages the record holds. For the unit's subject that reports every stage
it expects, it is decided by the gaps the statement names of the unit, its unanswered results first, then its documents
never accepted: `run_statement`, `run_abandoned`, `required_results_unanswered` or `documents_never_accepted`. A
subject that lacks a stage keeps the result the record alone gives, `stage_not_reported`,
since the run ended and the stage will never be reported. A record a later one replaced, a counting record that is not
the subject or an earlier copy, holds none of the later stages: it gets `later_record_holds_the_later_stages`, and so
does its `check_after_deployment` in place of `stage_pending`.

A run statement that verified and differs from the record fails each property a difference is about, with the
difference's code as the reason. The first difference, in the comparison's order, gives the detail, its sentence
followed by how many more fail the same property, such as " (and 2 more differences)". Every other result stays as the
record alone gives it.

| Difference | Fails (`FAILED_BY_DIFFERENCE`) |
| --- | --- |
| `ci_job_differs`, `verified_source_differs` | `source_identity` |
| `reference_time_differs`, `reply_issued_before_token_issued` | `reference_time` |
| `bundle_differs` | `bundle_used` |
| `bundle_of_another_server` | `bundle_signature` |
| `expected_stages_differ`, `stage_not_listed`, `required_assertions_differ`, `required_results_left_out_not_listed` | `stage_completeness` |
| `scanner_check_mapping_differs`, `scanner_requirements_differ`, `vulnerability_database_differs`, `vulnerability_database_age_limit_differs`, `scanner_pin_differs`, `scanner_report_written_before_token_issued`, `scanner_report_written_after_run_ended`, `another_build` | `scanner_reports` |
| `exception_the_settings_refuse_served` | `exceptions` |

| Served part that differs | Fails, as `served_part_differs` (`FAILED_BY_SERVED_PART`) |
| --- | --- |
| `approvals` | `approval_identity`, `apply_job_approval_order` |
| `commit_review` | `commit_review` |
| `served_exceptions` | `exceptions` |
| `apply_job_details` | Every property about the apply job |

An exception the settings refuse (`exception_the_settings_refuse_served`) fails `exceptions`. A statement that signs an
accepted external image the settings refuse is refused (see the run statement rules), so it has no difference. The
differences that fail no property, another run, unit,
activity, environment, another external image than the one the server accepted, enforcement mode, checks enforced in
advisory mode or allowed pipeline definitions, a run the server did not open, and a record the statement does not list
as accepted, show only in the trust level and the statement's problems. A record the statement lists as refused fails
`integrity` with `refused_by_server`.

### Writing a report

`iltero_schemas.verifier.verification_report(car, files, *, reader_checks_hold, unpackaged_paths, statement, iltero,
operator, signature_check, verifier_version, verified_at)` writes the report of a record whose structure holds. It is
pure: it opens no file, reads no clock or environment, and holds no cryptography.

| Argument | Meaning |
| --- | --- |
| `car` | The record. |
| `files` | The files its stages kept, a [`KeptFiles`](#the-check-a-reader-runs). |
| `reader_checks_hold` | Whether the reader's own checks of the record found nothing: every file it cites is present with its digest and size, and the record is its own canonical form, among them. This function cannot make them. |
| `unpackaged_paths` | For a [packaged record](#a-packaged-record), the paths before packaging; `None` otherwise. Given, it also marks the record as finished: a stage it lacks will never be reported. |
| `statement` | The run statement's envelope, as read, or `None` when none was given. |
| `iltero` | Iltero's signing keys file, its keys and digest together: `iltero_schemas.trust.SHIPPED_TRUST_FILE`. |
| `operator` | The [operator trust file](#operatorsigningkeys) the reader was given, or `None`. |
| `signature_check` | The reader's ES256 check (`iltero_schemas.trust.SignatureCheck`). |
| `verifier_version`, `verified_at` | The report's `metadata`. |

It works out, in this order:

1. `integrity`: the reader's own checks and every check of
   [`kept_file_problems`](#checking-a-record-against-its-kept-files), against the trust set
   [`trusted_keys`](#combining-the-operators-keys-with-ilteros) gives. When either finds a problem, the integrity
   failed and no other property is decided.
2. The run statement: [verified](#verifying-a-run-statement) against the trust set, then
   [compared](#comparing-a-record-with-its-run-statement) with the record.
3. The [trust level](#trust-levels), and the trust root when the statement verified.
4. Each property: from the record alone, upgraded where a statement that holds covers it, or failed where the
   statement shows otherwise. A packaged record, or the subject of a statement that holds, is finished.

It raises `RunStatementError` when `statement` is not a run statement (a reason of `NOT_A_RUN_STATEMENT`),
`TrustFileError` when the operator's file cannot be combined with Iltero's, and `PackagedRecordError` when
`unpackaged_paths` do not make the record `car` was packaged from.

### What checking offline establishes

A reader checks a record offline: from the record, the files its stages kept, this package, its trust set and, when it
has one, the run statement of the record's run. Without a statement, that shows the record agrees with itself and with
its kept files. It does not show who wrote them: the record is `self_attested`, and anyone who can edit the record and
its files can make them agree. Only `bundle_signature` can then be `verified`, from the signature of each kept served
bundle.

With a run statement that verifies and holds for the record, the record is `policy_enforced`: the server that opened
the run signed that it accepted a record with this document digest, and signed the replies it served and held the run
to. That the server opened the run at all, `run.opened_by: server`, is otherwise the writer's claim. A run statement
says what the server accepted, never that what the record says is true or that the change met its checks.

What an organization keeps on Iltero Platform is private to that organization, and there is no public lookup of a
record.

| Property | What a reader recomputes offline | What a run statement that holds adds |
| --- | --- | --- |
| `integrity` | Every value the record derives from itself, such as its digests, counts, verdicts and evidence statuses, and that each file it cites holds the digest it names ([`kept_file_problems`](#checking-a-record-against-its-kept-files)). | That the server accepted a record with this document digest for the run and unit, or refused it. It cannot say who wrote the record. |
| `source_identity` | The repository, commit and project tree the record names, against the repository when the reader holds it. | The CI job the server verified held each stage's token, its commit and repository, and the pipeline definition the CI system's identity token named for it. |
| `approval_identity` | The approvals the pre-deploy stage lists, and the change digest they bind to. | That the stage's copy is the list the server served. |
| `bundle_signature` | The bundle each stage kept, by its digests and key, and its signature under the reader's trust set ([`read_signed_bundle`](#reading-a-pinned-bundle-back)); the trust data each stage names, against the reader's. | That the bundle's key belongs to the server that opened the run. |
| `bundle_used` | The bundle each evaluation names. | That the server held the run to that bundle. |
| `stage_completeness` | Which expected stages reported, and that the assertions each stage counts as required are those of its events; for the project's own assertions, against its files at the record's commit. | The stages the run expected, the assertions the server required of each, whether the run left a required result unanswered, and which later record holds the later stages. |
| `plan_apply_match` | Whether the plan digests the record names match. In a run the tool opened, also that each is the digest of a redacted plan the record keeps ([`kept_plan_digest_problems`](#plan-digests)), and, with the plan as the tool printed it and the record's policy, that the kept copy is that plan redacted, for the same rendering. In a run the server opened, only that the keyed digests are equal: which plan they name is the record's claim. The saved plan file's `artifact_digest`, when the record names one, against a held file. | Nothing: the statement does not sign the plans. |
| `check_after_deployment` | Whether the stage after the deployment reported, and what it recorded. | Nothing beyond the stages it accepted, which `stage_completeness` covers. The stage is the pipeline's word. |
| `deployment_coverage` | Nothing: one record cannot show a deployment that left no record. | For that run only, its gaps: the expected stages that accepted no record, counted in the report's `run_statement.run`. Nothing for a deployment outside any run. |
| `exceptions` | That each excepted failure is what the kept exceptions file or served copy gives it ([`served_exception_problems`](#checking-the-kept-copy), [`local_exception_problems`](#a-stage-that-applies-the-file)). | That the stage's copy is what the server served. A project's own exceptions stay the project's word. |
| `commit_review` | The outcome the pre-deploy stage kept. | That the stage's copy is the review the server served. |
| `reference_time` | The source each stage names for its reference time. | That each time from the server is the signed time its stage's activity binds it to: when the server issued the stage's token, or the reply it served the stage. |
| `evaluator_binary` | That each OPA evaluation names the pinned binary for its platform. | Nothing: which binary ran is the record's claim. |
| `scanner_reports` | That each scanner verdict follows from the kept report, plan and mapping ([`scanner_evidence_problems`](#the-check-a-reader-runs)), that each report the Iltero CLI ran names the pinned scanner, and the served mapping's signature. | That the served mapping is the one the run's settings name. Who ran each scanner and which program ran stay the record's claim (see [What these checks establish](#what-these-checks-establish)). |
| `plan_age`, `apply_job_approval_order`, `received_plan_file`, `rendered_plan`, `pinned_plan` | What the apply job's details and approvals the pre-deploy stage kept give, against the record's plan ([`apply_job_results`](#verificationreport)). | That the stage's copy of the details is what the server issued. Only the server's own times, limit and pinned plan are its word; the received plan file and rendered plan are what the apply job reported. |
| `replan_resource_actions` | What `change.replan_check` says, and that the record's other rules on it hold. | Nothing: the re-plan and its comparison are the pipeline's word. |

## ResourceIdentities

A resource identities document lists, for one unit after an apply, the resolved identity of each resource of its
IaC configuration: the resource tied to the cloud resource it created. A resource is resolved only by a resolver
verified for its type, and otherwise listed as unresolved with a reason. A resolver is the part of a tool that reads
identifiers for one cloud provider.

- **apiVersion:** `iltero.com/v1`, with `kind: ResourceIdentities`
- **Model:** `iltero_schemas.models.iac.resource_identities.ResourceIdentities`

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `ResourceIdentities`. |
| `metadata` | object | The `generator`: `name: iltero` and the writer's `version`. |
| `unit` | unit name | The unit. |
| `sources` | object | The `state` read (its `digest`, `digest_version`, IaC `tool` and `tool_version`); where it was read from (`read_from`: `state_file`, the state file the apply left, or `refresh_plan`, the state a refresh-only plan read back after the deployment, as the plan records it); and the applied `plan` (`digest`, `digest_version`), or `null` when no applied plan was read. `state.digest` is the [state digest](#state-digests) of what was read: in a run the server opened, the keyed digest of the bytes read, the state file or the refresh-only plan; in a run the tool opened, the digest of the state, or of the refresh-only plan's `prior_state`, as the record's redaction policy leaves it. A document on its own takes either form; in a record's `change.identity`, the identities' state is the deployment's; the post-verify stage's document is checked as [Checking the kept post-verify identities](#checking-the-kept-post-verify-identities) says. |
| `resolvers` | list | One resolver per cloud provider, sorted by provider, at most 16. Each names its `provider`, `version` (at most 18 characters) and the resource types verified for it (`supported_resource_types`). |
| `resolved` | list | Each managed resource in the state after the apply that was resolved (`ResolvedIdentity`): `iac` (`tool`, `unit`, `address`), `cloud` (per provider) and `resolution: resolved`. |
| `unresolved` | list | Each managed resource that was not resolved: `address` and `reason`. |
| `removed`, `removed_unresolved` | list or null | Each object that left the state during the apply, by its identity before the apply (`RemovedIdentity`, or `RemovedUnresolved` when it was not resolved), with its `removal` (`deleted` or `forgotten`). |
| `tool_data` | object | What only the state's IaC tool says, keyed by `tool`, which must be `sources.state.tool`. For `terraform`: `deposed_deleted` (integer or null), how many deposed objects the apply deleted, and `deposed_remaining`, how many the state still holds. |

Key rules:

- `resolved` and `unresolved` are sorted by address and name each resource once: "resolved and unresolved are sorted
  by address and name each resource once". A resource is in one of them only: "a resource is resolved or unresolved,
  never both". The same holds for `removed` and `removed_unresolved`.
- No two entries of `resolved` name the same cloud identity: the same `provider`, `identifier.scheme` and
  `identifier.value`, compared exactly as written: "no two entries of resolved name the same cloud identity". The same
  holds within `removed`. The two lists are not compared with
  each other: for example, a resource destroyed and created again under the same name in one apply appears in both.
  The removed entry's `removal` says whether the old object was deleted or only forgotten.
- A resource is resolved only for a resource type its provider's resolver lists in `supported_resource_types`.
- Every entry of `resolved` and `removed` names the tool in `sources.state.tool` in `iac.tool` ("every resolved
  identity names the tool that wrote the state it was read from"), and the document's `unit` in `iac.unit` ("every
  resolved identity belongs to the unit").
- An unresolved `reason` is the first that holds, in this order: `no_resolver`, `provider_untrusted`,
  `resolver_unverified`, `identifier_sensitive`, `identifier_invalid`, `identifier_missing`,
  `identifier_ambiguous`.
- For `aws`, `cloud` holds the `resource_type` (`s3_bucket`, `rds_instance`, `security_group`, `iam_role` or
  `kms_key`) and the `identifier` (`scheme: aws_arn`, `value`). Each ARN must match its type's published
  naming rule, holds no wildcard and is at most 2048 characters. An S3 bucket name and an RDS instance identifier are
  lowercase, as AWS stores them.
- `removed`, `removed_unresolved` and `tool_data.deposed_deleted` are `null` exactly when `sources.plan` is
  `null`.
- Identities read from a refresh-only plan (`read_from: refresh_plan`), a plan that reads the resources back and
  changes nothing, name no applied plan: `sources.plan` is `null`, and so are the removed lists. Otherwise the
  document is refused: "identities read from a refresh-only plan name no applied plan".
- `sources.plan.digest_version` is the version of the plan digest rule for `sources.state.tool` that the digest's form
  names (see [Plan digests](#plan-digests)), since the tool that wrote the state wrote the applied plan. Any other
  version is refused.
- The document carries identifiers only. The state file it was read from never leaves the machine that read it.

A document the post-verify stage of a record keeps is checked against the record's run and drift check (see
[Checking the kept post-verify identities](#checking-the-kept-post-verify-identities)).

## ScannerCheckMapping

A scanner check mapping says which scanner checks decide which assertion. It lists assertion mappings: each names one
assertion and lists its scanner checks entries. A scanner checks entry says: these checks of this tool, at a version
the constraint admits, read from this kind of input, together decide the assertion at this stage. Nothing is run for
a mapped check: the scanner already ran in the pipeline, and its results become one evaluation of the assertion,
beside the assertion's own rule when it has one (see [How evaluators combine](#how-evaluators-combine)).

A scanner check mapping is a lookup table, never a requirement: a stage uses the reports it was given, and a scanner
with no report adds nothing unless a scanner requirement names it (see [Evaluations from a scanner's
results](#evaluations-from-a-scanners-results)). A check mapped nowhere is not an error: its result is kept as
evidence, never turned into a verdict.

- **apiVersion:** `iltero.com/v1`, with `kind: ScannerCheckMapping`
- **Model:** `iltero_schemas.models.iac.scanner_check_mapping.ScannerCheckMapping`

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `ScannerCheckMapping`. |
| `metadata` | object | The mapping's `id` and `version` (`MappingMetadata`). |
| `spec.assertion_mappings` | list | 1 to 10,000 assertion mappings (`MAX_ASSERTION_MAPPINGS`), sorted by assertion id, each assertion once. |

Each assertion mapping (`AssertionMapping`):

| Field | Type | Meaning |
| --- | --- | --- |
| `assertion` | object | The assertion it decides: its `id`, `version` and the `digest` of its document. |
| `scanner_checks` | list | 1 to 32 scanner checks entries (`MAX_SCANNER_CHECKS`), sorted by stage in lifecycle order, then by tool, one per tool and stage. |

Each scanner checks entry (`ScannerChecks`):

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | `checkov` or `trivy`. |
| `stage` | stage | The stage at which the checks decide the assertion. |
| `rule_ids` | list | The tool's own check ids, such as `CKV_AWS_16`, 1 to 16 (`MAX_RULE_IDS`), sorted, each once, compared exactly as the tool writes them. All of them decide together: any that fails fails the assertion, and all of them must pass for it to pass. |
| `tool_version_constraint` | string | A PEP 440 (Python's version specification) specifier with an upper bound, such as `>=3,<4`. A result from a version outside it decides nothing. |
| `input_kind` | string | What the scanner read, in the contract's words: `plan` (the values the plan settled on) or `deployed_resources`. |
| `subject_match` | string | How a result finds the subject it decides: `exact_address` (the result's resource is the subject) or `plan_configures` (the result is about a resource whose configuration refers to the subject, such as an S3 bucket's public access block). |
| `paths_read` | list | The attribute paths the checks read on the resources their results are about, 1 to 32, with `/` between names and `*` for any list element (`ingress/*/cidr_blocks`), sorted, each once. A result that passes while one of these values is known only after the deployment does not pass. |

Key rules:

| Rule | Refused with |
| --- | --- |
| A scanner checks entry reads the input its stage stands for (`STAGE_INPUT_KINDS`): `plan` at `plan`, `deployed_resources` at `runtime`. No other stage reads scanner input. | "a scanner checks entry at plan reads plan input", "a scanner checks entry at pre_deploy reads no scanner input" |
| `tool_version_constraint` is a version specifier, bounded from above. | "is not a version specifier", "bounds the version from above, such as <4" |
| `rule_ids` and `paths_read` are sorted, each once. | "rule_ids is sorted, each check once", "paths_read is sorted, each path once" |
| An assertion mapping's scanner checks entries are one per tool and stage, in order. | "scanner_checks are in lifecycle order of their stage, then by tool, one per tool and stage" |
| Each assertion is mapped once, in id order. | "assertion_mappings are sorted by assertion id, each assertion once" |
| A tool's check is used once per stage across the whole mapping. | "two assertion mappings use the same check of the same tool at the same stage" |
| No assertion mapping decides an assertion in `iltero_schemas.assertions.NOT_DECIDED_BY_SCANNERS` (see [AssuranceEvent](#assuranceevent)). | "no scanner checks decide ILT.COMMON.CHANGE.APPROVAL.PRODUCTION_APPROVED: a scanner's result never decides it" |

- A tool's word is a decision only as `iltero_schemas.models.iac.scanner_check_mapping.TOOL_DECISIONS` lists it:

  | `tool` | Words |
  | --- | --- |
  | `checkov` | `PASSED` is `pass`, `FAILED` is `fail` |
  | `trivy` | `PASS` is `pass`, `FAIL` is `fail` |

- A pre-release version, a local build (`3.2.1+patched`) or a version string not written as the tool releases it
  (`v3.2.1`) satisfies no constraint (`constraint_met`).
- An event decided through a scanner checks entry names it in `provenance.scanner_checks` by
  `AssertionMapping.scanner_checks_digest(entry)`: the digest of
  `{"assertion": <the assertion mapping's assertion>, "scanner_checks": <the entry>}`, each as the model dumps it, so
  an edit to either is visible. `ScannerCheckMapping.by_digest` finds an entry, with its assertion mapping, by that
  digest.
- That an entry's stage is one of the assertion's stages needs the assertion's document, so a reader checks it with
  the document (see [The check a reader runs](#the-check-a-reader-runs)).
- A mapping read from a project's own file decides only the project's own assertions
  (`iltero_schemas.models.iac.scanner_check_mapping.check_project_mapping`). Its id's namespace is not `ILT` and does
  not start with `ILT` ("a project's own id has a namespace of its own, not ILT or one starting so"). No assertion
  mapping in it decides an assertion whose namespace starts with `ILT`, since only the mappings Iltero ships map
  Iltero's assertions ("a project's scanner check mapping decides only the project's own assertions, not
  ILT.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED", with the id).
- The package ships one mapping, `ILT.SCANNER_CHECKS.STARTER`
  (`iltero_schemas.scanner_check_mappings.SHIPPED_MAPPING`). It maps nine starter assertions about AWS resources to
  checks of Checkov (`>=3,<4`), Trivy (`>=0.72,<1`) or both. A record names it with `origin: shipped`, and its digest
  is `SHIPPED_MAPPING_DIGEST`. `SHIPPED_SCANNER_CHECKS` gives the digest of each of its scanner checks entries, and
  `SHIPPED_MAPPING_ASSERTIONS` the version and document digest each of its assertion mappings cites.
- `iltero_schemas.scanner_check_mappings.load_scanner_check_mapping` reads a mapping from YAML text with the loader of
  a [TechnicalAssertion](#technicalassertion), under the same rules: one document of at most 256 KiB, nested at most
  32 levels, with no anchors, aliases, tags, merge keys or duplicate keys, and no value written other than as `null`.

```yaml
apiVersion: iltero.com/v1
kind: ScannerCheckMapping
metadata:
  id: ACME.SCANNER_CHECKS.PAYMENTS
  version: "1.0.0"
spec:
  assertion_mappings:
    - assertion:
        id: ACME.IAC.RESOURCE.AWS.RDS.STORAGE_ENCRYPTED
        version: "1.0.0"
        digest: "sha256:<digest of the assertion's document>"
      scanner_checks:
        - tool: checkov
          stage: plan
          rule_ids: [CKV_AWS_16]
          tool_version_constraint: ">=3,<4"
          input_kind: plan
          subject_match: exact_address
          paths_read: [storage_encrypted]
```

## ScannerObservations

Scanner observations are what a stage read from one scanner's report, in one shape for every tool. The Iltero CLI
reads the report once and keeps what a verdict can rest on: for each result, the check, the tool's own word for its
outcome and the decision that word names, what the tool read, the resource address the tool wrote, and the plan
address it resolves to, or why it resolves to none. Titles, severities and source locations are not kept.

- **apiVersion:** `iltero.com/v1`, with `kind: ScannerObservations`
- **Model:** `iltero_schemas.models.iac.scanner_observations.ScannerObservations`. The readers
  `iltero_schemas.models.iac.scanner_reports.checkov.read_checkov` (a `checkov -o json` report) and
  `iltero_schemas.models.iac.scanner_reports.trivy.read_trivy` (a `trivy config --format json` report) build it from
  a report, the plan's resource addresses (`plan_resource_addresses`) and an
  `iltero_schemas.models.iac.scanner_reports.common.Source`: the report, plan, rules and configuration digests, who ran
  the tool, and `input_kind`, the input the Iltero CLI gave the tool, given exactly when the Iltero CLI ran it (`None`
  when the pipeline ran it): "a reader is given the input the tool read exactly when the Iltero CLI ran it". When
  `input_kind` is set, the observations name exactly it; the kept-file check rebuilds the observations of a report the
  Iltero CLI ran with it.

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `ScannerObservations`. |
| `tool`, `tool_version` | string, identifier | The scanner and the version it wrote into its report. |
| `ran_by` | string | Who ran the tool: `pipeline` or `iltero_cli`, as the report entry's `ran_by` says. |
| `rules_digest` | digest or null | The digest of the tool's separately downloaded checks (Trivy's checks bundle). When the pipeline ran the tool, `null` means the stage was not given it, never that none was used. When the Iltero CLI ran it, `null`: only the checks built into the pinned release ran. |
| `configuration_digest` | digest or null | The configuration digest of the [pinned run](02-conformance-vectors.md#the-pinned-scanner-runs) the Iltero CLI ran the tool with, the one its report entry names; `null` when the pipeline ran the tool. |
| `report_digest` | digest | The report as the stage kept it, in the contract's [kept form](#the-report-a-stage-keeps). |
| `kept_plan_digest` | digest | The plan the stage evaluated, by the digest of the copy it kept, redacted: the digest of an entry of the evidence register, not a [plan digest](#plan-digests). |
| `input_kinds` | list | What the tool read, translated into the contract's words (`TOOL_INPUT_KINDS`), sorted, each once. When the Iltero CLI ran the tool, the one input it gave the tool, even when the tool found nothing: "observations of a scanner the Iltero CLI ran name the one input it gave the scanner". When the pipeline ran it, the inputs its results cover. |
| `malformed_results` | integer | Results of the report the reader could not read for a reason other than hidden text, which decide nothing: a value of the wrong type, a redaction marker of anything but hidden text, a word for what the tool read that is not text or that a result's fields refuse, a status that disagrees with the list the result came from, more evaluated keys than `MAX_EVALUATED_KEYS` (32), a value the result's fields refuse, or a result the reader could not take apart. The limit on evaluated keys counts each redaction marker in the list as a key of its own. |
| `redacted_results` | integer | Results of the report whose every unread value is hidden text, a redaction marker of type `string` whose `present` is `true`, which decide nothing. A result that also holds a malformed value is counted in `malformed_results` instead, so a redaction never hides a defect. |
| `results_about_other_inputs` | integer | Results whose word for what the tool read names an input no scanner checks entry reads, such as Checkov's `secrets` or `dockerfile` and Trivy's `dockerfile` or `kubernetes`, which decide nothing. The tool wrote them as it should, so they are not malformed; the reader reads nothing else of them, so a result about another input is counted here whatever else it holds. |
| `written_configuration_results` | integer | Results about the IaC configuration as written (not the tool's own settings), which no stage reads, counted and left out of `results`. |
| `tool_parsing_errors` | integer or null | Files the tool says it could not parse, or `null` when the tool does not say (Trivy). |
| `results_not_listed` | integer or null | Results the tool's own summary counts that its report does not list, or `null` when the tool writes no counts (Trivy). It is the tool's own word: 0 does not show that every check ran, only that every result the tool counts is listed. |
| `results` | list | At most 200,000 results, sorted by check, then input kind, then the tool's address (a result with none first), each once. |

Observations name a `configuration_digest` exactly when the Iltero CLI ran the scanner, and then no `rules_digest`:
"observations name the configuration a scanner ran with exactly when the Iltero CLI ran it, and then no separately
downloaded checks".

The property `read_in_full` is true when `malformed_results`, `redacted_results`, `results_about_other_inputs`,
`tool_parsing_errors` and `results_not_listed` are each 0 or `null`: the stage read every result the report holds or
counts. A report not read in full leaves a subject with no listed failure `unknown` with `scanner_report_incomplete`,
unless an earlier rule decides it (see [How a scanner's results decide a
subject](#how-a-scanners-results-decide-a-subject)). `tool_parsing_errors` and `results_not_listed` are `null` exactly
when the tool writes no counts (`TOOLS_THAT_WRITE_NO_COUNTS`, Trivy): "the counts of unparsed files and of results not
listed are given exactly when the tool writes counts".

Each result (`ScannerResult`):

| Field | Type | Meaning |
| --- | --- | --- |
| `rule_id` | string | The check, as the tool names it. |
| `tool_status`, `decision` | identifier, string or null | The tool's own word, and the decision it names (`pass` or `fail`), or `null` for a word that is not a decision. |
| `suppressed` | boolean | The tool skipped the check because the scanned source asked it to. A suppressed result is no decision. |
| `input_kind` | string | What the tool read for this result. |
| `scanner_address`, `plan_address`, `unresolved_reason` | string or null | The address the tool wrote, the plan address it resolves to, or `null` with `not_in_plan`, `ambiguous` or `no_address` (see [How a scanner's results decide a subject](#how-a-scanners-results-decide-a-subject)). |
| `connected_scanner_address`, `connected_plan_address` | string or null | For a check about two resources, such as a recorder status and its recorder, the other resource's address as the tool wrote it and as it resolves. |
| `evaluated_keys` | list | The attribute paths the tool says it read, sorted, each once, at most 32. |

Each tool's words for what it read (`TOOL_INPUT_KINDS` for `plan`, `TOOL_CONFIGURATION_WORDS` for the configuration
as written):

| `tool` | `plan` | Configuration as written, counted in `written_configuration_results` |
| --- | --- | --- |
| `checkov` | `terraform_plan` | `terraform` |
| `trivy` | `terraformplan` | `terraform` |

A result whose word for what it read is text not listed here is counted in `results_about_other_inputs`. One whose word
is not text, or is text a result's fields refuse, such as empty text, or that cannot otherwise be read, is counted in
`malformed_results`; one whose word is hidden text, and that holds nothing malformed, in `redacted_results`. A Checkov
`resource_address` that is present and neither text nor `null` makes its result malformed; only an absent, `null`,
hidden `null` or empty `resource_address` gives way to `resource`. A report
that gives one check twice for one address, from a tool that writes each resource once per check (Checkov), covers
more than one plan and is refused.

A Trivy `CauseMetadata` or a Checkov `connected_node` that is present but neither an object nor `null` makes its result
malformed: the reader cannot tell which resource the result is about, and never reads it as absent.

Checkov writes a `summary` for each framework, and the reader requires it. Each summary gives four counts, each a
whole number from 0: `parsing_errors`, the files Checkov could not parse, and `passed`, `failed` and `skipped`, the
results Checkov holds in each list. `tool_parsing_errors` is the sum of `parsing_errors` over every framework, so for
Checkov it is never `null`. Run with `--quiet`, Checkov writes only `failed_checks`, while its summary still counts the
passed and skipped results. For each framework and each of its three lists, the count less the list's length is a
result the summary counts and the report does not list; `results_not_listed` is their sum over every framework and
list. Each list is compared with its own count, so a surplus in one list never hides a shortfall in another.

For example, Checkov 3.3.8 run with `--quiet` on the RDS plan of the conformance vectors
(`scanner_reports/iac/rds_quiet_checkov.json`) lists 47 failures and counts 37 passes it does not list, so
`results_not_listed` is 37. The stage did not read that report in full, so each subject it lists no failure for is
`unknown` with `scanner_report_incomplete`, and a skip the scanned source asked for, which the report does not list,
never gives `suppressed_in_source`.

Run Checkov without `--quiet`. A quiet report passes no subject: each subject of a mapped assertion that it lists no
failure for stays `unknown`, so the stage cannot be `met` while such a subject is in scope. The reader accepts the
report so that the record states what it holds, not so that a stage relies on it.

| Framework summary | Refused with |
| --- | --- |
| Left out, `null`, a hidden `null`, or not an object. | "the checkov report gives a framework no summary, or one that is not an object" |
| A count left out, `null`, a hidden `null`, below 0, or a truth or text in place of a count. | "the checkov report's summary gives no count of files it could not parse, or one that is not a count", or the same for its count of passed checks, of failed checks or of skipped checks |
| A redaction marker other than a hidden `null` in place of the summary or a count. | "the report hides a framework's summary, where its reader expects an object", or "the report hides the summary's count of passed checks, where its reader expects a count", or the same for its other counts |
| A count lower than the length of its list. | "the checkov report's summary counts fewer passed results than the report lists", or the same for failed or skipped results |

When no framework has a result and no file failed to parse, Checkov writes one summary object with no framework:
exactly `passed`, `failed`, `skipped`, `parsing_errors` and `resource_count`, each the count 0, and `checkov_version`.
Checkov 3.3.8 writes it for an empty plan, for `{}`, for `[]`, for a file that is not JSON, for an unknown check id, and
for a `--check` or `--skip-check` filter that matches nothing on a plan with resources. A missing file is different:
Checkov writes a whole framework with `parsing_errors` 1, which reads as `scanner_report_incomplete`. The reader reads
the summary as a report with no result, whose `tool_version` is `checkov_version` and whose `tool_parsing_errors` and
`results_not_listed` are 0,
so a plan that changes nothing can be given a Checkov report. Every subject of such a report is `not_evaluated` with
`no_result_in_the_report` (see [How a scanner's results decide a subject](#how-a-scanners-results-decide-a-subject)).
The summary does not say why nothing was checked, so a record cannot tell a plan that changes nothing from a run set
up wrongly, such as one given a file that is not the plan or a check filter that matches nothing.

| Summary with no framework | Refused with |
| --- | --- |
| A count other than 0, or a truth or text in place of a count. | "the checkov report is a summary with no framework, whose counts are not all the number 0" |
| A key left out, or a key added. | "the checkov report is not one or more framework objects with results" |
| A redaction marker in place of a count. | "the report hides the summary's count of resources, where its reader expects a count", or the same for its count of passed, failed or skipped checks or of files it could not parse |

### Hidden objects, lists and counts

A redaction marker where a reader expects an object, a list or a count makes the report unreadable as a whole, and
the reader refuses it (`iltero_schemas.models.iac.scanner_reports.common.opened` raises `ReportError`), whatever the
marker's `present` says: read as empty or absent, a hidden list could hide a failure. The message names the place and
what the reader expects there, such as "the report hides the list of results, where its reader expects a list". A
marker whose `type` is `null` (`HIDDEN_NULL_TYPE`) and whose `present` is `false` is the one exception: it reads as
the `null` it stands for. A marker of type `null` whose `present` is `true` claims a value that was never there, and
is refused like any other. A
marker in place of a value the reader reads, such as a rule id or an address, makes only that result unreadable. Only
a marker of hidden text, of type `string` with `present` `true`, counts it in `redacted_results`: the tool writes text
there, so any other marker shows a value of the wrong type, and counts it in `malformed_results`. At an address, a
hidden `null` reads as no address. A result that also holds a malformed value is counted in `malformed_results` instead,
so a redaction never hides a defect. The [kept form](#the-report-a-stage-keeps) keeps a marker as a marker and any
other value of the wrong type as its truth, so a kept report gives the same counts as the report it was kept from.

| Tool | Places where a marker other than a hidden `null` refuses the report |
| --- | --- |
| `checkov` | The whole report (an object or a list); each framework of a list of them; a framework's `results` and `summary`; each count of a framework's `summary` (`parsing_errors`, `passed`, `failed` and `skipped`); each of the `passed_checks`, `failed_checks` and `skipped_checks` lists; each result in them; a result's `check_result` and `connected_node`; `check_result.evaluated_keys` (a list); each count of a summary with no framework. |
| `trivy` | The whole report; `Trivy`; `Results`; each element of `Results`; its `Misconfigurations`; each misconfiguration; its `CauseMetadata`. |

A record whose kept report its reader refuses is refused with "names a report its reader cannot read".

Key rules:

| Rule | Refused with |
| --- | --- |
| A result resolves to a plan address, or names why it resolves to none. | "a result resolves to a plan address, or names why it resolves to none" |
| It resolves to no address exactly when the tool wrote none. | "a result resolves to no address exactly when the tool wrote none" |
| A suppressed result is no decision. | "a suppressed result is no decision" |
| Its decision is the one the tool's word names. | "a result's decision is the one checkov's word for it names, or none" |
| Its input kind is one the observations name. | "a result is of an input kind the observations name" |
| Results are sorted, each once. | "results are sorted by check, input kind and address, each once" |

Whoever ran the tool (`ran_by`), the report is the record's own claim: nothing in the observations shows that the tool
read the plan they name.

## ImageScannerReport

An image scanner report is the form a stage keeps a container image scanner's report in: what Trivy or Grype found in
one platform image, holding only what Iltero's checks read. The scanner's own report (its **given** report) is never
sent; a stage keeps it as canonical JSON (RFC 8785) and sends that.

- **apiVersion:** `iltero.com/v1`, with `kind: ImageScannerReport`, and `tool` `trivy` or `grype`
- **Models:** `iltero_schemas.models.image.scanner_reports.trivy.TrivyReport` and
  `iltero_schemas.models.image.scanner_reports.grype.GrypeReport`
- **Readers:** `iltero_schemas.models.image.scanner_reports.readers.kept_image_report(tool, report)` gives the canonical
  bytes of the kept form of the bytes a scanner wrote (`trivy image --format json`, `grype -o json`).
  `read_kept_image_report(data, *, size_bytes, named_digest, policy)` reads a kept report back as a stage sends it. Both
  raise `iltero_schemas.models.image.scanner_reports.common.ReportError` with a fixed sentence that names the field,
  never a value the report holds. A report the reader cannot read whole is refused: no reader keeps part of a report.

Every kept report holds:

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind`, `tool` | string | `iltero.com/v1`, `ImageScannerReport`, and `trivy` or `grype`. |
| `tool_version` | identifier | The version the scanner wrote into its report. |
| `report_time` | timestamp | When the scanner says it wrote the report, read with its offset from UTC and written in UTC with its fraction of a second as the scanner wrote it. |
| `configuration_digest` | digest | The digest of the image's configuration the report names. |
| `platform` | object | The platform the image's configuration names: `os`, `architecture`, and `variant` or `null`. It is the record's claim: Grype's is read from the configuration it embeds, which the kept report drops, and Trivy's from the configuration it parsed, so no reader of a kept report can check it again. |
| `findings` | list | Each vulnerability found (see below), in the order of its canonical JSON. |
| `suppressed_findings` | list | Each finding the scanner hid, with what hid it, in the order of its canonical JSON. |

A finding:

| Field | Type | Meaning |
| --- | --- | --- |
| `vulnerability_id` | identifier | The scanner's id for the vulnerability. |
| `related_ids` | list | The other ids it names for the same vulnerability: Trivy's `VendorIDs`, Grype's `relatedVulnerabilities`. At most 32, sorted, each once. |
| `package_type` | identifier | The scanner's word for the kind of package: Trivy's result `Type` (such as `alpine` or `jar`), Grype's package `type` (such as `apk` or `java-archive`). |
| `package_name` | identifier | The package's name. |
| `package_url` | string or null | The package URL without its qualifiers (`?arch=…&distro=…`), which can name an internal registry; its subpath is kept. At most 2,048 characters. `null` when the scanner wrote none. |
| `installed_version` | string | The installed version, as the scanner wrote it. |
| `fixed_versions` | list | The versions the scanner says fix it, at most 32, sorted, each once: Trivy's `FixedVersion` split on commas, Grype's `fix.versions`. |
| `tool_status` | string | The scanner's word for whether a fix exists: Trivy's `Status`, Grype's `fix.state`; empty when the scanner wrote it empty. |
| `tool_severity` | string | The scanner's severity word, such as `HIGH` or `Negligible`. |
| `severity_source` | identifier or null | Where the severity came from: Trivy's `SeveritySource` (`null` when it names none); for Grype, the match's `namespace`. Under `--by-cve` Grype gives the CVE id but keeps the severity of the advisory it matched, which the namespace names. |
| `locations` | list | Where in the image the package was found, at most 256, sorted, each once: every location path Grype names; for Trivy, the package's `PkgPath`, or, for a language's package with none, its result's `Target`. Empty when the scanner names none, as for Trivy's operating-system packages. |

Every string a kept report holds is at most 256 characters (a package URL, a location or a statement at most 2,048)
and holds no control character, the characters `CONTROL_CHARACTERS` lists. A report lists at most 15,000 findings,
found and suppressed together (`MAX_FINDINGS`), four times the 3,035 Trivy found in the largest image captured.

A Trivy report (`trivy image --format json`) also holds:

| Field | Type | Meaning |
| --- | --- | --- |
| `operating_system` | object or null | The operating system Trivy detected (`Metadata.OS`): `family` (`none` when Trivy knows the files but not the system), `name` (its version), and `end_of_support`, `true` when Trivy marks it past its end of support (`EOSL`). `null` when Trivy detected none. |
| `results` | list | One entry per result: `result_class` (`os-pkgs`, the operating system's packages, or `lang-pkgs`, a language's), `type` (such as `alpine` or `jar`) and `package_count`, how many packages Trivy listed for it with `--list-all-pkgs` (on by default in Trivy 0.76.2), or `null` when the result lists no `Packages` at all, as a report run with `--list-all-pkgs=false` lists none: then the report cannot show whether Trivy read any package, and a count of zero is never read from it. At most 1,024, in the order of their canonical JSON. No package is named. |
| `suppressed_findings` | list | Each finding of `ExperimentalModifiedFindings` (written with `--show-suppressed`): `finding`, `status` (`ignored` for an ignore file, `not_affected` for a VEX statement), `statement` and `source`, the file it came from as Trivy names it. |

A Grype report (`grype -o json`) also holds:

| Field | Type | Meaning |
| --- | --- | --- |
| `manifest` | string | The manifest Grype read, as Grype embedded it: base64 of its bytes, byte for byte. |
| `manifest_digest` | digest | The digest of that manifest, the platform image's digest. |
| `distribution` | object | The distribution Grype detected (`distro`): `name` and `version`, empty when it detected none, and `id_like`, the distributions it says this one is like, sorted, or `null` when it detected none. |
| `alerts` | list | Each distinct alert Grype gave (`alertsByPackage`), once, without its packages: `type` (`distro-eol`, a package of a distribution past its end of life), and the `name` and `version` of the distribution it names. |
| `database` | object | The database Grype matched against (`descriptor.db`): `schema_version` and `built` (its build time in UTC) from its status, `valid` (always `true`), `loaded_from` (Grype's `from`, `manual import` for a database imported from an archive), and `providers`, each provider whose data it holds, by `name`, with `captured`, when the database's build captured that provider's data, in UTC, sorted by name. The database's age is the age of its build time. The database's path on the runner is never kept. |
| `configuration` | object | The values of a closed list of the settings Grype ran with (`descriptor.configuration`), in Grype's own spelling: `add-cpes-if-none`, `by-cve`, `default-image-pull-source`, `dev`, `distro`, `exclude`, `exp`, `file`, `fix-channel`, `from`, `ignore`, `ignore-wontfix`, `include-matcher-suppressions`, `match`, `match-upstream-kernel-headers`, `only-fixed`, `only-notfixed`, `output`, `output-template-file`, `platform`, `show-suppressed`, `vex-add`, `vex-documents`, `alerts.enable-eol-distro-warnings`, `db.auto-update`, `db.validate-by-hash-on-start`, `externalSources.enable`, and `search.scope`, `search.indexed-archives` and `search.unindexed-archives`: each setting that can change what Grype matches, the fix state it gives, or what it hides or reports. Grype 0.122.1 writes `exp` as `{}` and `dev` as `{"db": {"debug": false}}`. |
| `unknown_configuration_keys` | list | The settings the echo holds that neither that list nor the list of the other settings of Grype 0.122.1 knows, such as one a later release adds, sorted: a top-level key, or `<section>.<key>` within `alerts`, `db`, `externalSources` or `search`. |
| `suppressed_findings` | list | Each of `ignoredMatches`: `finding`, and `applied_ignore_rules`, the rules Grype says hid it, as Grype wrote them, from 1 to 64. |

Grype's report lists no packages; the CycloneDX output of the same run gives the [package counts](#packagecounts).

Reading a Trivy report, the reader refuses:

| Rule | Refused with |
| --- | --- |
| At most 80 MiB and 1,200,000 values, four times the largest captured, read before it is parsed, and one JSON value with nothing after it. | "the trivy report cannot be read: the document is larger than documents of its kind may be", "… nests deeper or holds more values than documents of its kind may", "… is not strict JSON with one value and nothing after it" |
| The keys of a Trivy 0.76.2 report only, at the top level, in each result and in each suppressed finding. | "the trivy report holds a key this reader does not know", "result `<n>` holds a key this reader does not know", or the same naming a suppressed finding |
| `ArtifactID` is the configuration digest `Metadata.ImageID` names. | "the trivy report's ArtifactID is not the configuration its ImageID names" |
| `Metadata.DiffIDs` are the configuration's `rootfs.diff_ids`. | "the layers the trivy report names are not the layers of its image's configuration" |
| `SchemaVersion` 2. | "the trivy report is not of schema version 2" |
| `ArtifactType` `container_image`. | "the trivy report is not of a container image" |
| Each result of class `os-pkgs` or `lang-pkgs`. | "result `<n>` is not of the operating system's packages or a language's" |
| Each finding names its `Status`. | "result `<n>` vulnerability `<m>` names no Status: Trivy writes one for every finding" |
| `CreatedAt` is a time with `Z` or an offset from UTC. | "the report's CreatedAt is not a time with its offset from UTC" |
| A package URL starts with `pkg:`. | "result `<n>` vulnerability `<m>` PURL is not a package URL" |
| `EOSL`, when written, is `true` or `false`. | "the report's operating system EOSL is not true or false" |
| At most 15,000 findings. | "the trivy report lists more than 15000 findings" |
| Each field within its cap, with no control character. | "the trivy report cannot be kept: `<field>` is longer than a kept report holds", "… `<field>` must not contain control characters", "… `<field>` lists more items than a kept report holds" |

Reading a Grype report, the reader checks what the report embeds before it keeps anything, then drops the embedded
configuration, which can hold the build's environment. It refuses:

| Rule | Refused with |
| --- | --- |
| At most 48 MiB and 1,700,000 values, four times the largest captured, read before it is parsed, and one JSON value with nothing after it. | "the grype report cannot be read: …", as for Trivy |
| The keys of a Grype 0.122.1 report only, at the top level and in each match. | "the grype report holds a key this reader does not know", "match `<n>` holds a key this reader does not know", or the same naming an ignored match |
| `source.type` `image`, and `descriptor.name` `grype`. | "the grype report is not of a container image", "the grype report does not name Grype as its writer" |
| The echo's `from` names exactly one of `oci-dir`, `oci-archive` and `registry`. Grype makes its own manifest for an image a container engine such as the Docker daemon holds, and with no source named it tries the daemon first. | "the grype report is not of an image read from an image layout, an archive of one or a registry: Grype makes its own manifest for an image a container engine holds; pass --from oci-dir" |
| The embedded manifest and configuration are base64 in its one spelling: padded, and encoding back to the same text. | "the manifest Grype embeds is not base64", "the manifest Grype embeds is not base64 in its one spelling", or the same for the configuration |
| The embedded manifest hashes to `manifestDigest`. | "the manifest Grype embeds is not the manifest its manifestDigest names" |
| The embedded configuration hashes to `imageID`. | "the configuration Grype embeds is not the configuration its imageID names" |
| The embedded configuration is at most 128 KiB and 4,096 values, read before it is parsed. | "the configuration Grype embeds cannot be read: the document is larger than documents of its kind may be", "… nests deeper or holds more values than documents of its kind may" |
| The manifest names that configuration. | "the manifest Grype embeds names another configuration than the report's imageID" |
| The report's layers are the configuration's `rootfs.diff_ids`, in order, and as many as the manifest names. | "the layers the grype report names are not the layers of the configuration it embeds" |
| The embedded manifest is a [platform manifest](#platform-manifest). | the platform manifest's sentences, naming "the manifest Grype embeds" |
| The database is valid. | "the grype report names a database Grype did not find valid" |
| Each alert is of a kind the reader knows (`distro-eol`). | "the grype report holds a kind of alert this reader does not know" |
| Each match is of a kind of package the reader knows (`GRYPE_PACKAGE_URL_TYPES`, see [PackageCounts](#packagecounts)). | "match `<n>` names a kind of package this reader does not know" |
| A match names at most 256 places it found the package at. | "match `<n>` names more than 256 places it found the package at" |
| The report time and the database's build time are times with `Z` or an offset from UTC. | "the report's timestamp is not a time with its offset from UTC", "the database's build time is not a time with its offset from UTC" |
| At most 15,000 matches and ignored matches together, counted before any is read. | "the grype report lists more than 15000 findings" |
| Each field within its cap, with no control character. | "the grype report cannot be kept: …", as for Trivy |

A kept report's own rules, checked on every read (`read_trivy_image_report`, `read_grype_image_report` and
`read_kept_image_report`):

| Rule | Refused with |
| --- | --- |
| Results, findings, suppressed findings and alerts are in the order of their canonical JSON. | "a kept report lists its results and findings in the order of their canonical JSON", or the same naming its alerts |
| A finding's related ids, fixed versions and locations are sorted, each once. | "a finding lists its related ids, fixed versions and locations sorted, each once" |
| Grype: the manifest is base64 in its one spelling, and hashes to `manifest_digest`. | "the kept report's manifest is not base64", "the kept report's manifest is not base64 in its one spelling", "a kept report's manifest digest is the digest of the manifest it holds" |
| Grype: the manifest names `configuration_digest`. | "a kept report's configuration digest is the one its manifest names" |
| Grype: `configuration` holds only the listed settings, and its `from` names a source whose manifest is the image's own. | "a kept configuration holds only the settings its list names", "a kept configuration holds only the listed keys of each section", or the `from` sentence above |
| Grype: each alert once, each kind of package a known one, the providers and unknown keys sorted, each once. | "a kept report names each alert once", "a kept report names each package by a type this reader knows", "a database names its providers sorted, each once", "a kept report names the settings it does not know sorted, each once" |

The kept report's model refuses any other field, and a refusal names the field: "the `<tool>` report cannot be kept:
`<field>` is missing", "… is not a field of a kept report", "… is not a value a kept report holds".

`read_kept_image_report` reads a kept report as a stage sends it, with `read_sent_document` within
`KEPT_SCANNER_REPORT_LIMITS` (`iltero_schemas.models.image.sent_document_limits`), then refuses a document of no
scanner of a container image ("the document is not a kept report of a scanner of a container image"), a kept report in
which the record's redaction `policy` would hide a value or a key ("the kept report holds a value or a key the record's
redaction policy would hide"), and a Grype report whose manifest the policy would hide anything in ("the manifest the
kept Grype report holds holds a value or a key the record's redaction policy would hide"). A manifest is kept byte for
byte, since its digest is the image's own, so it can never be redacted.

What a kept report never holds: the image's configuration and layers, package lists, file paths on the runner,
licences, descriptions, references, scores, CPEs, Grype's risk score and its alerts' package detail, purl qualifiers,
and every setting of Grype's echo outside its list. In a run the pipeline ran the scanner, a kept report may still name
a path on the runner where the scanner wrote one into a field it holds: Grype's `file`, `output-template-file`,
`vex-documents` and each `ignore` rule's `package.location`, and the `source` of a suppressed Trivy finding. The
record's redaction policy is checked over the whole kept report. Whoever ran the scanner and whoever opened the run, a
kept report is the record's own claim: matching the report to its [platform image](#platform-manifest) shows which
image the report names, not that the scanner read every layer of it.

## TrivyDatabaseMetadata

Trivy database metadata is the form a stage keeps a Trivy database's `metadata.json` in (`db/metadata.json` for the
vulnerability database, `java-db/metadata.json` for the Java one): the database's schema version and when it was
built. A database's age is the age of its build time. The file also names when Trivy expects the next database
(`NextUpdate`), which no rule reads, and when this copy was downloaded (`DownloadedAt`), which changes with every
download, so the kept form never holds either, and neither the file's bytes nor its digest name a database.

- **apiVersion:** `iltero.com/v1`, with `kind: TrivyDatabaseMetadata`
- **Model:** `iltero_schemas.models.image.scanner_reports.trivy_database.TrivyDatabaseMetadata`.
  `kept_trivy_database_metadata(data)` gives the kept form from the bytes Trivy wrote;
  `read_trivy_database_metadata(data, *, size_bytes, named_digest)` reads it back as a stage sends it, within
  `TRIVY_DATABASE_METADATA_LIMITS`. Both raise `ReportError`.

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `TrivyDatabaseMetadata`. |
| `schema_version` | integer | The database's schema version (`Version`): 2 for Trivy's vulnerability database and 1 for its Java database, from 1 to 1,024. |
| `built` | timestamp | When the database was built (`UpdatedAt`), read with its offset from UTC and written in UTC with its fraction of a second as Trivy wrote it. |

| Rule | Refused with |
| --- | --- |
| At most 4 KiB and 64 values, read before it is parsed, and one JSON value with nothing after it. | "the trivy database metadata cannot be read: …", as for a scanner's report |
| The keys of Trivy 0.76.2's file only: `Version`, `NextUpdate`, `UpdatedAt` and `DownloadedAt`. | "the trivy database metadata holds a key this reader does not know" |
| `Version` a whole number from 1 to 1,024. | "the trivy database metadata Version is not a whole number", "the trivy database metadata cannot be kept: schema_version …" |
| `UpdatedAt` a time with `Z` or an offset from UTC. | "the trivy database metadata has no UpdatedAt", "the trivy database metadata UpdatedAt is not a time with its offset from UTC" |

## PackageCounts

Package counts say how many packages of each kind a scan found in one platform image. Grype's report lists only the
vulnerabilities it found, so a report with no finding cannot tell an image Grype read and found clean from one it read
nothing of. The same Grype run writes a CycloneDX file (`-o cyclonedx-json=packages.json`), a list of every package it
found; that file names packages and versions, so it is never sent, and a stage keeps the counts it gives instead. The
counts are derived from a file Iltero does not keep, so they are the record's own claim.

- **apiVersion:** `iltero.com/v1`, with `kind: PackageCounts`
- **Model:** `iltero_schemas.models.image.package_counts.PackageCounts`.
  `package_counts_of(cyclonedx)` gives the document from the bytes of the CycloneDX file;
  `read_package_counts(data, *, size_bytes, named_digest)` reads it back as a stage sends it, within
  `PACKAGE_COUNTS_LIMITS`. Both raise `PackageCountsError`.

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `PackageCounts`. |
| `subject` | digest | The file's subject (`metadata.component.version`): the digest of the manifest Grype read. |
| `operating_system` | object or null | The distribution the file's `operating-system` component names: `id` and `version_id`, the `ID` and `VERSION_ID` of the image's `os-release` file (`version_id` `null` when it names none). `null` when the file holds no such component, as for an image built from `scratch`. |
| `counts` | list | For each package URL type, `package_url_type` and `count`, how many components carry a package URL of that type, at least 1. Sorted by type, each once; a type with no package is not listed. At most 256. |

Only components that carry a package URL are counted, by its type, the part after `pkg:` and before the first `/`.
The reader refuses:

| Rule | Refused with |
| --- | --- |
| At most 96 MiB and 2,300,000 values, four times the largest captured, and one JSON value with nothing after it. | "the CycloneDX file cannot be read: …", as for a scanner's report |
| `bomFormat` `CycloneDX`. | "the file is not a CycloneDX document" |
| A subject, a digest. | "the CycloneDX file names no subject", "the CycloneDX file gives no counts document: subject is not as one holds it" |
| Components a list of objects, none nested inside another. | "the CycloneDX file's components are not a list of objects", "the CycloneDX file nests components inside a component" |
| Each package URL names its type. | "a component of the CycloneDX file carries a package URL with no type" |
| At most one `operating-system` component, naming its `os-release` id (`syft:distro:id`), each property once. | "the CycloneDX file names more than one operating system", "the CycloneDX file's operating-system component names no os-release id", "an operating-system component names one of its properties twice" |
| Counts sorted by type, each once. | "package counts are listed by type, sorted, each once" |

`check_counts_cover_report(counts, *, manifest_digest, package_types)` ties a counts document to the Grype report of
the same run. It refuses counts of another image ("the package counts are of another image than the Grype report"), a
kind of package no table names ("the Grype report matched a kind of package this reader does not know"), and counts
that count no package of a kind the report matched ("the package counts count no package of a kind the Grype report
matched"): a count of zero beside a match would say a kind of package was not read that the report found a
vulnerability in.

Grype's word for the kind of a package it matched is not a package URL type. `GRYPE_PACKAGE_URL_TYPES` maps each to
the type the CycloneDX file counts it under:

| Grype's word | Package URL type |
| --- | --- |
| `R-package` | `cran` |
| `alpm` | `alpm` |
| `apk` | `apk` |
| `binary` | `generic` |
| `deb` | `deb` |
| `dotnet` | `nuget` |
| `gem` | `gem` |
| `go-module` | `golang` |
| `java-archive` | `maven` |
| `npm` | `npm` |
| `php-composer` | `composer` |
| `python` | `pypi` |
| `rpm` | `rpm` |
| `rust-crate` | `cargo` |

`LANGUAGE_PACKAGE_TYPES` lists the package URL types of a language's packages: `cargo`, `cocoapods`, `composer`,
`conan`, `conda`, `cran`, `gem`, `golang`, `hackage`, `hex`, `maven`, `npm`, `nuget`, `pub`, `pypi` and `swift`. Any
other type, such as `apk`, `deb`, `rpm`, `alpm` or `generic`, counts as a type of operating-system packages, so a type
a later release adds is never read as a language's.

A scanner reads the package database the image holds: a package whose entry was removed from that database reads as
absent.

`iltero_schemas.models.image.distributions.DISTRIBUTIONS` lists the distributions whose operating-system packages a
scan can show it read, by the `os-release` id the counts name, with the name Grype gives each, the provider of Grype's
database that holds its data, Trivy's family for it, and the package URL type of its own packages. A distribution
outside the table is never read with Grype until a reviewed change adds it:

| `os-release` id | Grype's name | Grype's provider | Trivy's family | Package URL type |
| --- | --- | --- | --- | --- |
| `alpine` | `alpine` | `alpine` | `alpine` | `apk` |
| `arch` | `archlinux` | `arch` | none: Trivy does not read its packages | `alpm` |
| `debian` | `debian` | `debian` | `debian` | `deb` |
| `ubuntu` | `ubuntu` | `ubuntu` | `ubuntu` | `deb` |
| `wolfi` | `wolfi` | `wolfi` | `wolfi` | `apk` |

The package URL type is that of the distribution's own packages: a read of its operating-system packages counts at
least one package of that type, so an image whose `os-release` names Debian and whose counts hold only `generic`
packages has not had its Debian packages read.

## Platform manifest

A platform image's manifest names the image's configuration and its layers, each by digest. A **platform image** is
the image of one platform that an image index lists, or the image itself when it was pushed as a single manifest; its
digest is the SHA-256 of its manifest's bytes, so a manifest is kept byte for byte as the registry gave it, never
rewritten, and never redacted. It ties a scanner's report to the platform image: Trivy's report names the
configuration digest, and Grype's embeds the manifest.

- **Reader:** `iltero_schemas.models.image.platform_manifest.read_platform_manifest(data, *, size_bytes,
  named_digest, policy)` reads a manifest as a stage sends it, with `read_given_sent_document` within
  `PLATFORM_MANIFEST_LIMITS`, and returns a `PlatformManifest`: `digest` (of the bytes), `media_type`,
  `configuration_digest` and `layer_count`. `platform_manifest_of(data, policy, what)` reads the same from bytes alone.
  Both raise `PlatformManifestError`.

| Rule | Refused with |
| --- | --- |
| At most 64 KiB and 4,096 values, nested at most 64 deep, read before it is parsed, and strict JSON with one value: `read_platform_manifest` checks them as the register entry is read, and `platform_manifest_of` itself. | "the document is larger than documents of its kind may be", "the document nests deeper or holds more values than documents of its kind may", or, from `platform_manifest_of`, the same after "a platform image's manifest cannot be read: " |
| A JSON object. | "a platform image's manifest is not a JSON object" |
| Not an image index. | "a platform image's manifest is an image index, not the manifest of one platform image" |
| No `manifests` list, which only an index holds. | "a platform image's manifest lists manifests, as an image index does, not the manifest of one image" |
| An Open Container Initiative image manifest or a Docker version 2 manifest. | "a platform image's manifest is not an image manifest of a type this reader reads" |
| `schemaVersion` 2. | "a platform image's manifest is an image manifest of schema version 2" |
| At most 256 layers. | "a platform image's manifest lists at most 256 layers" |
| The configuration, each layer and the subject named by type, `sha256` digest and size. | "a platform image's manifest config names a file of the image by its type, digest and size", "… names a file of the image by its type and its size in bytes", "… names a file of the image by its sha256 digest", or the same for a layer or the subject |
| Annotations of plain text, at most 256. | "a platform image's manifest annotates the image with plain text only", "… annotates a file with plain text only" |
| Nothing the record's redaction policy would hide. | "a platform image's manifest holds a value or a key the record's redaction policy would hide" |

Keys other than these, such as one a registry adds to a descriptor (`x-osdp-filename`), are allowed: readers of a
manifest ignore them, and the redaction check reads them.

Both scanners read the first manifest of an image layout, or the one for the runner's platform, without saying which.
So a layout staged for one scan lists exactly one image manifest. `staged_manifest_digest(index)` gives the digest of
that manifest from the layout's `index.json`, and refuses an index outside a manifest's limits, read before it is
parsed ("a staged layout's index cannot be read: " and the limit's sentence), one that is not a JSON object ("a staged
layout's index is not a JSON object"), one that lists none or more than one ("a staged layout's
index lists exactly one manifest"), one that lists an index ("a staged layout's index lists the manifest of one
platform image, not an index"), and one that names its manifest by no `sha256` digest ("a staged layout's index names
its manifest by its sha256 digest").

The limits of the documents a stage that scans a container image sends, in
`iltero_schemas.models.image.sent_document_limits`. Each is at least four times the size measured on the largest image
captured, a 2.5 GB data science image of 45 layers with about 3,100 packages:

| Document | Limits | `max_bytes` | `max_values` | Measured |
| --- | --- | --- | --- | --- |
| A kept scanner report | `KEPT_SCANNER_REPORT_LIMITS` | 6 MiB | 200,000 | Trivy 980,636 bytes and 43,008 values; Grype 1,265,903 bytes and 49,078 values |
| A package counts document | `PACKAGE_COUNTS_LIMITS` | 16 KiB | 1,024 | 482 bytes and 29 values |
| A platform manifest | `PLATFORM_MANIFEST_LIMITS` | 64 KiB | 4,096 | 8,813 bytes and 188 values |
| A Trivy database's kept metadata | `TRIVY_DATABASE_METADATA_LIMITS` | 4 KiB | 64 | 121 bytes and 5 values |

## Vulnerability findings

`vulnerability_findings` is the part `vulnerability_findings_input` gives from the vulnerability scans of a container
image: what the scans found in each platform image, and the gaps that remain. Each scanner's scan of one platform image
is a **member**; the stage's scanner requirements are **groups** of scanners, one of each of which must read the
platform image.

- **Model:** `iltero_schemas.models.image.vulnerability_findings_input.VulnerabilityFindings`, a list of
  `PlatformImageFindings`
- **Function:** `vulnerability_findings_input(platform_images, scans, *, reference_time, reference_time_after_the_scans,
  age_limit_days, scanner_requirements)` gives the part from the image's platform images
  (`report_matches_platform.platform_images_of(image_digest, index)`), each platform image's scans
  (`scan_outcome.ToolScan`: the kept report, the platform image's kept manifest, the counts of Grype's package list,
  the build times stated for Trivy's databases, and whether the reader refused a report or a Grype package list given
  for the scan), the stage's reference time and whether it was taken after the scans ran
  (`reference_time_after_the_scans`), the age limit in days (`null` when none is set), and the groups of scanners
  (`ScannerRequirement`, none for no group). It is a pure function: every reader gives the same part from the same
  kept files.

Grype's **package list** is the CycloneDX file (a standard list of a program's packages) Grype writes in the same run;
a stage keeps only its [package counts](#packagecounts).

The part lists every platform image of the image, sorted by digest, each once, and never none: an image pushed as a
single manifest is its own one platform image. Each entry:

| Field | Type | Meaning |
| --- | --- | --- |
| `platform_digest` | digest | The platform image's digest. |
| `platform` | identifier or null | The platform the image index names for it, such as `linux/arm64` or `linux/arm64/v8`; `null` for an image pushed as a single manifest. It is the record's claim, never part of the match between a report and its platform image. |
| `scan_read` | boolean | `true` when at least one member read the platform image and every group met it. |
| `findings` | list | The findings of every member whose report is about the platform image, and a marker for each gap that remains. |

A finding, in the contract's words (`iltero_schemas.models.image.vulnerability_findings.VulnerabilityFinding`):

| Field | Type | Meaning |
| --- | --- | --- |
| `vulnerability_id` | identifier | The scanner's id for the vulnerability. |
| `package_url` | string or null | The package URL without its version and qualifiers, its subpath kept. |
| `package_name` | identifier | The package's name. |
| `installed_version` | string | The installed version. |
| `location` | string or null | The first place the scanner found the package; `null` for a package of the operating system (any package URL type other than a language's or `generic`), which is found once in the package database, and when the scanner names no place. |
| `severity` | string or marker | `critical`, `high`, `medium` or `low`, or the marker `severity_not_rated`. |
| `fix_state` | string or marker | `fix_available`, `no_fix_available`, `vendor_will_not_fix`, `vendor_says_not_affected` or `fix_state_unknown`; for a critical or high finding whose fix state is unknown, the marker `fix_state_not_stated`. |
| `vendor_says_not_affected` | boolean | `true` exactly when `fix_state` is `vendor_says_not_affected`, never a marker: "vendor_says_not_affected is true exactly when the fix state is vendor_says_not_affected". |

Two findings are one when every field is the same, so the two scanners' findings of one operating-system package are
listed once, and two copies of one library at two places are two findings. The findings are in the order of their
canonical JSON, whatever order the scanner wrote. A suppressed finding is not among them.

| Scanner word | Severity |
| --- | --- |
| Trivy `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`; Grype `Critical`, `High`, `Medium`, `Low` | `critical`, `high`, `medium`, `low` |
| Grype `Negligible` | `low` |
| Trivy `UNKNOWN`, Grype `Unknown`, an empty word, or any other word | the marker `severity_not_rated` |

| Trivy status | Grype fix state | Fix state |
| --- | --- | --- |
| `fixed` | `fixed` | `fix_available` |
| `affected`, `fix_deferred` | `not-fixed` | `no_fix_available` |
| `will_not_fix`, `end_of_life` | `wont-fix` | `vendor_will_not_fix` |
| `not_affected` | (none) | `vendor_says_not_affected` |
| `under_investigation`, `unknown`, empty, or any other word | `unknown`, empty, or any other word | `fix_state_unknown` |

### Combining the scanners of a platform image

Each scanner's scan of a platform image is a member. The stage's scanner requirements are groups of scanners, one of
each of which must read the platform image: at a build, the build's own; at a deploy, the environment's. A "not read"
reason of a member (below) is filled by a read of another member of its group, or of any other member for a scanner no
group names. A group no member of which read the platform image leaves `scan_read: false`.

| Groups | Trivy | Grype | Entry |
| --- | --- | --- | --- |
| `{grype, trivy}` | read the platform image | no report | `scan_read: true`: Trivy's read fills Grype's `platform_image_not_scanned`. |
| `{grype}`, `{trivy}` | read the platform image | no report | `scan_read: false`, with `platform_image_not_scanned` beside Trivy's findings: Trivy is not in Grype's group. |
| `{grype}` | read the platform image | no scan at all | `scan_read: false`, with `platform_image_not_scanned` beside Trivy's findings: the `{grype}` group has no member. |

### Markers and their reasons

A gap is written as a marker, `{"__unknown": true, "reason": "<reason>"}`, which the evaluator reads as `unknown` with
its reason. A gap of the platform image is a `PlatformImageNotCheckable` item in `findings`; a gap of one finding is a
`FindingNotCheckable` in place of its `severity` or `fix_state`
(`iltero_schemas.models.image.vulnerability_markers`). The evaluator decides a check over `findings` by any finding
before it looks at a marker: a critical finding beside a marker fails a check that no finding is critical or high,
while only low findings beside a marker leave it `unknown` with the marker's reason.

Each reason has a kind. A **not read** reason says a member did not read the platform image, or part of it; the read
of another member of its group fills it, or of any other member for a scanner no group names. A **cannot decide**
reason says what was read cannot be trusted to be complete or current; nothing fills it, so one scanner's settings can
leave a whole platform image undecided even when the other scanner read it cleanly. A group no member of which read the
platform image does not meet it, so `scan_read` is `false`; when the stage holds no scan by any scanner of the group,
the platform image is `platform_image_not_scanned`, beside the findings of the other groups' scans. The markers of a
platform image are written each once, in the order of this table, which is the order a reader shows them in: those
above the finding reasons first, then the findings, then the others. The row is the row of the scan outcome rules
(below) that gives the reason. The table's last column is the reason's display group.

| Row | Reason | Kind | Filled by | Group |
| --- | --- | --- | --- | --- |
| 1 | `platform_image_not_scanned` | not read | a member that read the platform image | `not_supplied` |
| 1 | `scanner_report_refused` | not read | a member that read the platform image | `input_incomplete` |
| 2 | `scan_names_another_image` | cannot decide | | `input_incomplete` |
| 3 | `scanned_image_not_confirmed` | cannot decide | | `input_incomplete` |
| 4 | `package_list_not_supplied` | not read | a member that read the platform image | `not_supplied` |
| 4 | `package_list_refused` | not read | a member that read the platform image | `input_incomplete` |
| 4 | `package_list_does_not_match_report` | cannot decide | | `input_incomplete` |
| 5, 6 | `operating_system_end_of_life` | cannot decide | | `scan_incomplete` |
| 7 | `operating_system_end_of_life_not_checked` | cannot decide | | `scan_incomplete` |
| 8 | `operating_system_read_as_another_distribution` | cannot decide | | `scan_incomplete` |
| 9, 10 | `java_packages_not_checked` | cannot decide | | `scan_incomplete` |
| 11 | `findings_hidden_by_scanner_ignore_rules` | cannot decide | | `scan_incomplete` |
| 12 | `scanner_run_with_other_settings` | cannot decide | | `scan_incomplete` |
| 13 | `vulnerability_database_build_time_not_stated` | cannot decide | | `not_supplied` |
| 14 | `vulnerability_database_build_time_after_reference_time` | cannot decide | | `input_incomplete` |
| 15 | `scanner_report_time_after_reference_time` | cannot decide | | `input_incomplete` |
| 16 | `vulnerability_database_build_time_after_report_time` | cannot decide | | `input_incomplete` |
| 17 | `vulnerability_database_age_limit_not_set` | cannot decide | | `not_supplied` |
| 18 | `vulnerability_database_older_than_limit` | cannot decide | | `out_of_date` |
| 19 | `severity_not_rated` (in a finding's `severity`) | cannot decide | | `not_supplied` |
| 19 | `fix_state_not_stated` (in a finding's `fix_state`) | cannot decide | | `not_supplied` |
| 20 | `no_packages_read` | not read | a member that read the platform image | `scan_incomplete` |
| 21, 22 | `operating_system_packages_not_read` | not read | a member whose operating-system test passes, or a Grype member whose package list shows the image holds nothing to read | `scan_incomplete` |

At an image deploy every reason but `vulnerability_database_older_than_limit` and
`vulnerability_database_age_limit_not_set` comes from the build's scans; the display words hold the note
`vulnerability_gap_from_the_build` to show beside them.

### Starters over the findings

Four starter assertions read `vulnerability_findings`: two at an image build's `plan` stage, about the `artifact`
target, and two at an image deploy's `pre_deploy` stage, about the `change` target (see
[The `image_build` body](#the-image_build-body) and [The `image_deploy` body](#the-image_deploy-body)). None is built
in: a project adds them.

| Assertion | Title | Fails when |
| --- | --- | --- |
| `ILT.IMAGE.ARTIFACT.VULNERABILITIES.EVERY_PLATFORM_IMAGE_SCANNED` | Every platform image of the built image has a vulnerability scan that Iltero read | Some entry has `scan_read: false`: no scan read the platform image, or a scanner group the stage requires did not read it. |
| `ILT.IMAGE.ARTIFACT.VULNERABILITIES.NO_CRITICAL_OR_HIGH` | The vulnerability scans of every platform image of the built image found no critical or high vulnerability | Some entry holds a finding whose `severity` is `critical` or `high` and whose `vendor_says_not_affected` is `false`: a finding the vendor says does not affect the image is left out. |
| `ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH` | The vulnerability scans of every platform image of the deployed build found no critical or high vulnerability | As the build's, over the deploy's part: a finding the vendor says does not affect the image is left out. The part is worked out again at the deploy's reference time, against the environment's scanner groups and age limit, so a build that passed can fail, or read `unknown`, at the deploy. |
| `ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_WITH_FIX_AVAILABLE` | The vulnerability scans of every platform image of the deployed build found no critical or high vulnerability with a fix available | Some entry holds a finding whose `severity` is `critical` or `high` and whose `fix_state` is `fix_available`. As for the other deploy starter, the part is worked out again at the deploy, so a build that passed can fail, or read `unknown`, there. |

How they decide:

- `scan_read` is always `true` or `false`, so the coverage starter passes or fails; a "cannot decide" marker beside the
  findings of a platform image a scan read does not fail it.
- A findings starter fails on one matching finding, whatever markers stand beside it, in that platform image or
  another. With no matching finding, a marker in an entry's `findings`, or in a finding's `severity` or `fix_state`,
  leaves it `unknown` with the marker's reason. With neither, it passes.
- A `vendor_says_not_affected` finding is the vendor's statement in the scanner's database, kept and shown; it fails no
  starter. The critical-or-high starters read the plain `vendor_says_not_affected` flag, never the fix state, so a
  critical or high finding whose fix state is the marker `fix_state_not_stated` fails them; it leaves the
  fix-available starter `unknown`.
- A build whose record names no scan fails the coverage starter and leaves the findings starter `unknown` with
  `platform_image_not_scanned`. At a deploy, the part is the unknown marker in a run the tool opened, so both deploy
  starters are `unknown` with `not_supplied_by_the_server`. In a run Iltero Platform opened, an accepted build that names
  no scans gives each platform image `platform_image_not_scanned`, and both are `unknown` with that reason; one that
  names scans gives what the files they cite show at the deploy, against the environment's age limit and scanner groups
  (see [Cited vulnerability scans](#cited-vulnerability-scans)). When Iltero Platform accepted no build, the part is the
  marker `no_build_accepted`, and both are `unknown` with that reason.

What each starter gives for a reason that stands in the part, when no finding has already failed it. A finding that
matches a findings starter fails it whatever reason stands beside it.

| Reason | Every platform image scanned | No critical or high, at the build or the deploy | No critical or high with a fix available |
| --- | --- | --- | --- |
| `platform_image_not_scanned`, `scanner_report_refused`, `package_list_not_supplied`, `package_list_refused`, `no_packages_read` | `fail`: a read by the scanner's group, or by any scanner for one no group names, fills them, and an unmet group leaves the platform image unread | `unknown` | `unknown` |
| `scan_names_another_image`, `scanned_image_not_confirmed`, `package_list_does_not_match_report` | `fail` when no other scanner read the platform image, or a scanner group is left unmet; otherwise `pass` | `unknown` | `unknown` |
| `operating_system_packages_not_read`, and every other reason of rows 5 to 18 of the scan outcome rules | does not change it: the scan read the platform image | `unknown` | `unknown` |
| `severity_not_rated`, in a finding | does not change it | `unknown`, unless the vendor says the package is not affected: then the finding does not count | `unknown` when its fix state is `fix_available`; otherwise the finding does not count |
| `fix_state_not_stated`, in a critical or high finding | does not change it | `fail`: the finding is critical or high | `unknown` |
| `not_supplied_by_the_server`, `no_build_accepted`, in place of a deploy's whole part | a build's starter, never run at a deploy | `unknown` | `unknown` |

A platform image fails coverage when any reason on it gives `fail`; `scan_read: false` always carries a reason of the
first two rows. The `vulnerability_findings` and `evaluation` [conformance vectors](02-conformance-vectors.md) hold
cases of these results.

### The scan outcome rules

`iltero_schemas.models.image.scan_outcome.scan_outcome(scan, platform_digest, *, group_counts, reference_time,
reference_time_after_the_scans, age_limit_days)` gives one member's `scan_read`, its reasons, the findings that
count, and whether it read the operating system's packages. Rows 1 to 4 end the member's reading. Rows 5 to 19 each
add their reason when they match. Rows 20 to 23 come after them; the first that matches gives the member's read.

1. Either scanner: no report: `platform_image_not_scanned`; or a report was given that the reader refused:
   `scanner_report_refused`.
2. Either: the report is about another image (Grype's manifest digest, or Trivy's kept manifest or its configuration,
   is not the platform image's), or Grype's package list is of another image: `scan_names_another_image`. Its findings
   do not count.
3. Trivy: no manifest was kept to match the report to the platform image: `scanned_image_not_confirmed`. Its findings
   do not count.
4. Grype: no package list: `package_list_not_supplied`; a package list was given that the reader refused:
   `package_list_refused`; or a package list that counts no package of a kind the report found a vulnerability in:
   `package_list_does_not_match_report`. Its findings count.
5. Trivy: the operating system is past its end of support: `operating_system_end_of_life`.
6. Grype: a `distro-eol` alert: `operating_system_end_of_life`.
7. Grype: its end-of-life alerts were off, or its database holds no `eol` provider data:
   `operating_system_end_of_life_not_checked`.
8. Trivy: Trivy names a family (neither empty nor `none`) other than the one the distribution table (see
   [package counts](#packagecounts)) gives the `os-release` id the Grype member's package list names, including an id
   the table gives no Trivy family: `operating_system_read_as_another_distribution`.
9. Trivy: a Java result (`jar`, `pom`, `gradle`, `sbt`) and no build time stated for the Java database:
   `java_packages_not_checked`.
10. Trivy: no Java result, while the Grype member's package list counts `maven` packages: `java_packages_not_checked`.
11. Either: Trivy hid a finding (by an ignore file or a VEX statement, a statement that a product is not affected), or
    Grype's settings hold an ignore rule other than its four built-in kernel-header rules, or a VEX document:
    `findings_hidden_by_scanner_ignore_rules`.
12. Grype: a setting other than the Iltero CLI's (below): `scanner_run_with_other_settings`.
13. Either: no build time is stated for Trivy's vulnerability database: `vulnerability_database_build_time_not_stated`.
14. Either: a database states a build time after the stage's reference time:
    `vulnerability_database_build_time_after_reference_time`. This compares with the reference time only when it was
    taken after the scans ran (`reference_time_after_the_scans`). The plan stage of a record of a run Iltero Platform
    opened takes its reference time when the server issues the stage's token, before the scans run: there a database
    built since is not a gap, its age counts as zero, and row 16 compares its build time with the report's own time.
15. Either: the report's own time, the time the report states it was produced, is more than 300 seconds
    (`RUNNER_CLOCK_ALLOWANCE_SECONDS`, for the runner's clock) after the stage's reference time:
    `scanner_report_time_after_reference_time`. It compares with the reference time only when it was taken after the
    scans ran, so it does not apply to the plan stage of a run Iltero Platform opened; a deploy's reference time is
    always after the build's scans, so it applies there.
16. Either: a database states a build time more than 300 seconds after the report's own time:
    `vulnerability_database_build_time_after_report_time`. It compares with the report's own time in every stage. A
    database whose build time is not stated is not compared.
17. Either: no age limit is set: `vulnerability_database_age_limit_not_set`.
18. Either: the oldest database the member used is older than the limit: `vulnerability_database_older_than_limit`.
19. Either: a finding with no severity rating gets the marker `severity_not_rated` in its `severity`, and a critical or
    high one whose fix state is unknown the marker `fix_state_not_stated` in its `fix_state`.
20. Either: no package read (Trivy listed no package and found nothing, a result Trivy listed no packages for counting
    as none; Grype's package list counts none): `no_packages_read`. A member with a finding has read a package.
21. Trivy: its operating-system test fails: `operating_system_packages_not_read`.
22. Grype: its operating-system test fails, and its package list does not show the image holds nothing to read:
    `operating_system_packages_not_read`.
23. Otherwise: read.

**Trivy's operating-system test:** Trivy names an operating system whose `Family` is neither empty nor `none`, and its
`os-pkgs` result of that family lists at least one package or holds a finding. A distribution Trivy reads as another,
such as a derivative of Debian it names `debian`, passes the test; without a Grype member, row 8 has no package list to
compare with, so a Trivy-only scan of such an image reads as Trivy read it.

**Grype's operating-system test:** the package list's `os-release` id is in the distribution table, Grype names the
distribution by the table's name, the database's providers include the table's provider, and the package list counts
at least one package of the distribution's own package URL type. The package list shows the image holds **nothing to
read** when it names no `operating-system` component and counts only language packages. That trusts the package
list: a package none of the catalogers of Syft (the package finder Grype runs) recognises is never counted.

**The databases a member used:** Grype its one database, from its report; Trivy its vulnerability database, and its
Java database only when it has a Java result and the Java database's build time is stated (without one, row 9 already
gives the reason). A database's age is the time from its build time to the reference time in whole days, rounded down,
compared to the nanosecond (`database_age.database_age_days`); it is older than the limit only when its age is
strictly greater than the limit.

**The Iltero CLI's Grype settings** (`iltero_schemas.scanners.image.grype_settings`): `REVIEWED_GRYPE_SETTINGS` holds
the value of each kept setting in the pinned Grype run over a container image. The run's environment settings
(`REQUIRED_SCANNER_SETTINGS`) and arguments (`--by-cve`, `--from`, `-o`) give their settings' values; every other
setting has the value Grype 0.122.1 gives it with an empty configuration file. `runs_with_the_cli_settings` compares
only the settings that can change what Grype matches, the fix states it gives, or the findings it shows: it leaves out
the ignore rules and VEX documents (row 11 reads them), `db.auto-update`, `dev` and `default-image-pull-source`, and of
the outputs checks only that Grype wrote its JSON report and one package list to a file. A setting the kept list does
not know also gives the reason. A local Grype report read with other matching settings, such as `--from registry`,
reads `scanner_run_with_other_settings`.

**Filters that leave no trace.** A local Trivy report run with a filter, such as `--severity CRITICAL`, holds only the
findings the filter left and shows no sign of it, so these rules read it as Trivy wrote it: the filters are the
record's claim.

In a tracked run the record's checks refuse a report with a suppressed finding, a report about another image, a refused
report or package list, and a missing package list, so the rows that give those reasons apply to a local record only.

## LocalExceptions

A local exceptions document holds the exceptions a project writes in its own files, for a run the tool opened. Each
exception says that an assertion does not have to hold for an environment and the resources it names, between two times,
why, and who the project says approved it. It is the project's own word: nothing outside the project approved it. A
stage applies the file only to the scanner results the scanned source suppressed, to name the exception each suppression
rests on; such a result stays `not_evaluated` with `suppressed_in_source`. An exception explains a gap, it never fills
it.

- **apiVersion:** `iltero.com/v1`, with `kind: LocalExceptions`
- **Model:** `iltero_schemas.models.iac.local_exceptions.LocalExceptions`. `read_local_exceptions(data, file_path)` reads
  the file's bytes (see [Reading the file](#reading-the-file)).

```yaml
apiVersion: iltero.com/v1
kind: LocalExceptions
metadata:
  name: payments-exceptions
spec:
  exceptions:
    - id: exc_0001
      status: approved
      scope:
        assertion:
          id: ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC
        environment: production
        resources:
          - scheme: terraform_address
            scope:
              unit: root
            value: aws_db_instance.payments
      valid_from: "2026-09-01T00:00:00Z"
      expires_at: "2026-12-01T00:00:00Z"
      approved_by:
        provider: github
        id: u_1
      reason: The database is reached only through a private network link.
```

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `LocalExceptions`. |
| `metadata.name` | string | The name the project gives the document: 1 to 63 lowercase letters, digits and hyphens, starting and ending with a letter or a digit. |
| `spec.exceptions` | list | 0 to 256 exceptions (`LocalException`), each with the fields below. An empty list is valid: a project with no exception keeps `exceptions: []`. |

| Exception field | Type | Meaning |
| --- | --- | --- |
| `id` | identifier | The exception's id, unique in the file. |
| `status` | string | Always `approved`. |
| `scope.assertion.id` | string | The assertion the exception is about, by its id: the exception covers every version of it. |
| `scope.environment` | identifier | The Iltero environment the exception holds in. |
| `scope.resources` | list | 1 to 256 resources, each by its identity (`scheme`, `value`, `scope`). |
| `valid_from`, `expires_at` | timestamp | When the exception starts and when it expires. |
| `approved_by` | object | Who the project says approved it: `provider` and `id`, each an identifier. |
| `reason` | string | Why the exception was granted: 1 to 1,024 characters. |

In this file, `status` and `approved_by` are what the project says: nothing checks them.

The rules below hold for every exception, a project's or one Iltero Platform serves
(`iltero_schemas.models.common.exception_terms.check_exception` and `check_exception_list`; the rule on resources is in
`iltero_schemas.models.iac.resource_exceptions`):

| Rule | Refused with |
| --- | --- |
| Each exception has an id of its own. | "each exception has an id of its own" |
| Each resource is named by its address in the IaC tool's configuration (`scheme: terraform_address`), with `scope` exactly `{"unit": <its unit>}`. A cloud identity is not accepted: a resource being created has none, and one that is replaced gets a new one. | "an exception names each resource by its address, scoped by its unit and nothing else" |
| No two exceptions cover the same assertion, environment and resource, or the same assertion, environment and [excepted finding](#an-exception-about-findings), at overlapping times, so the exception that covers a result is never a choice. An exception about resources and one about findings never cover the same thing. Two periods overlap when each starts no later than the other expires. | "no two exceptions cover the same assertion, environment and resource or finding at the same time" |
| An exception lasts at most 365 days of 24 hours from its `valid_from` (`MAX_EXCEPTION_DAYS`), compared to the nanosecond. A calendar year that holds 29 February is 366 days, longer than this limit. | "an exception lasts at most 365 days from when it starts" |
| An exception expires after it starts. | "an exception expires after it starts" |
| An exception never names a [built-in assertion](#assuranceevent) in `scope.assertion.id`. | "an exception never covers a built-in assertion: what it records is never waived" |

### Reading the file

`read_local_exceptions` reads the file as its name's suffix says, then validates it with the model. It raises
`ValueError` with the message below.

| Rule | Refused with |
| --- | --- |
| The file is named `.json`, read as JSON, or `.yaml` or `.yml`, read as YAML (`EXCEPTIONS_FILE_SUFFIXES`). | "a project's exceptions file is JSON or YAML, named .json, .yaml or .yml" |
| The file is at most 256 KiB (262,144 bytes, `iltero_schemas.ast.document.MAX_DOCUMENT_BYTES`), the limit of a [TechnicalAssertion](#technicalassertion). | "a project's exceptions file is at most 262144 bytes" |
| JSON is UTF-8 with no byte order mark, names each key once and holds no constant such as `NaN`. | "a project's exceptions file names each key once", or the message that names the other problem |
| YAML is UTF-8 text, read by the loader of a TechnicalAssertion under the same rules: one mapping, with no anchors, aliases, tags, merge keys or duplicate keys. | "a project's exceptions file is UTF-8 text", or the loader's message |

In YAML, write each time in quotes. An unquoted time is read as a YAML date and time, not as text, and the file is
refused.

### When an exception covers a result

`exception_in_force(exceptions, assertion_id, keys, environment, at)`
(`iltero_schemas.models.common.exception_terms`) gives the exception that covers one result, or `null` when none does.
A scope gives what it covers as keys, each starting with the scope's kind (`ScopeTerms.keys`, a `ScopeKind`); `keys`
are those the result is matched by. For a result about a resource, the one key is the resource's
(`iltero_schemas.models.iac.resource_exceptions.resource_scope_key`). An exception covers it when all of these hold:

- its `scope.assertion.id` is the assertion's id, at any version;
- one of its `resources` is the result's subject: the same `scheme`, `value` and `scope`, the subject's identity in
  the address scheme of the plan's IaC tool;
- its `scope.environment` is the name of the record's `subject.environment`. A run that names no environment has no
  exception in force;
- it is in force at the stage's `reference_time.value`: from `valid_from` up to and including `expires_at`, compared
  to the nanosecond (`iltero_schemas.models.common.exception_terms.in_force`).

At most one exception can cover a result. The reason none does is the first that holds: `exceptions_about` gives the
exceptions about the assertion and keys, and `why_not_in_force` the reason none of them covers the result, or `null`
when one does (`NotInForceReason`):

| Reason | When |
| --- | --- |
| `no_exception_for_the_assertion_and_resource` | No exception is about the assertion and the resource (`NO_EXCEPTION_FOR_THE_ASSERTION_AND_RESOURCE`). |
| `run_names_no_environment` | Some are, but the run names no environment. |
| `for_another_environment` | Every one that is names another environment. |
| `expired` | Every one for the run's environment expired before the reference time. |
| `not_yet_in_force` | None for the run's environment is in force, and one starts after the reference time: before the only one starts, or between two. |

### A stage that applies the file

A stage that applied the project's exceptions file names it in `scanners.local_exceptions`
(`LocalExceptionsUsed`) and keeps a byte copy of it:

| Field | Type | Meaning |
| --- | --- | --- |
| `file_path` | string | Where the file is in the project, relative to the project's directory: no `.`, `..` or empty part, no `:`, no `\` and no leading `/`. Its suffix is `.json`, `.yaml` or `.yml`: "a project's exceptions file is JSON or YAML, named .json, .yaml or .yml". |
| `digest` | digest | The SHA-256 of the file's raw bytes as the project wrote them, comments included, not of its canonical JSON. A reader can compare the copy with the file at the record's commit. |
| `copy_path` | string | Where the stage kept its byte copy, in the record's directory. It has the suffix of `file_path`: "the copy of a project's exceptions file has the file's own suffix". The copy is an entry of the evidence register, copied byte for byte from the file (see the register rules in [Change Assurance Record (CAR)](#change-assurance-record-car)). |

A scanner evaluation names an exception in `provenance.evaluator.local_exception` (`LocalExceptionRef`): its `id` and
the `file_digest` of the file it is in, which repeats the stage's `digest` so each event stands on its own. The model
refuses a record that breaks one of these rules:

| Rule | Refused with |
| --- | --- |
| Only a `suppressed_in_source` evaluation names an exception. | "a scanner's evaluation names a project's exception only for a suppressed check" |
| An evaluation names an exception only from the file its stage applied: its `file_digest` is that stage's `scanners.local_exceptions.digest`. | "a scanner result names an exception only from the project's exceptions file its stage applied" |
| A record of a run Iltero Platform opened (`run.opened_by: server`) names no exception from a project's files. | "a record of a run the server opened names no exception from a project's own files" |
| A record of a run Iltero Platform opened applies no exceptions file: every stage's `scanners.local_exceptions` is `null`. | "a record of a run the server opened applies no exceptions file of the project's own" |

The model does not read the copy. A reader does, with
`iltero_schemas.models.iac.exception_evidence.local_exception_problems(car, files)` (through
[`kept_file_problems`](#checking-a-record-against-its-kept-files)), given the copy's bytes in
[`KeptFiles`](#the-check-a-reader-runs)`.local_exceptions`: for each suppressed result of the stage it works out again
which exception covers it, and the record must name that one, or none when none covers it. It returns `(where, what)`
pairs:

| Where | What | Meaning |
| --- | --- | --- |
| `stages.<stage>.scanners.local_exceptions` | "the record does not keep an exceptions file with the digest the stage names" | No bytes are given under the stage's `digest`, or their SHA-256 is not that digest. The stage's suppressed results are not checked further. |
| `stages.<stage>.scanners.local_exceptions` | "is not a project's exceptions file the contract can read" | `read_local_exceptions` refuses the copy (see [Reading the file](#reading-the-file)). The stage's suppressed results are not checked further. |
| `events.<index>.provenance.evaluator.local_exception` | "names an exception the kept exceptions file does not give this result" | A `suppressed_in_source` evaluation names an exception, but the kept file gives the result none, or another one. |
| `events.<index>.provenance.evaluator.local_exception` | "names no exception, but the kept exceptions file gives this result one" | A `suppressed_in_source` evaluation names no exception, but the kept file gives the result one. |

## ServedExceptions

A served exceptions document holds the exceptions Iltero Platform served one stage of a run it opened. Each exception
(`ServedException`) says that an assertion does not have to hold for an environment and what its scope names, between
two times, why, who asked for it, who approved it in Iltero Platform, and when. A scope names resources
([An exception about resources](#an-exception-about-resources)) or findings of a container image's vulnerability scans
([An exception about findings](#an-exception-about-findings)). It names the assertion
document it was approved for by its id, version and digest. The list is empty when no exception is in force.

A served exception covers a failed result only of the assertion document it was approved for: the same id, version
and digest (see [When a served exception covers a failed result](#when-a-served-exception-covers-a-failed-result)).
The result stays `fail`: the exception is recorded beside it, never in its place. A stage whose every failed check
served exceptions cover in full, with nothing else open, is `not_met` with the reason `every_failure_excepted` (see
[Verdict and evidence status](#verdict-and-evidence-status)).

- **apiVersion:** `iltero.com/v1`, with `kind: ServedExceptions`
- **Model:** `iltero_schemas.models.common.served_exceptions.ServedExceptions`

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "ServedExceptions",
  "metadata": {
    "run_id": "be477ff2-92cb-561b-ae23-45f44dfb71de",
    "stage": "plan"
  },
  "spec": {
    "exceptions": [
      {
        "id": "exc_0001",
        "status": "approved",
        "scope": {
          "kind": "resources",
          "assertion": {
            "id": "ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC",
            "version": "1.0.0",
            "digest": "sha256:363672bedffd12abcb8ca4dde27fc253ea5d6180994c4a781a7ab382d2e5000e"
          },
          "environment": "production",
          "resources": [
            {
              "scheme": "terraform_address",
              "scope": {"unit": "root"},
              "value": "aws_db_instance.payments"
            }
          ]
        },
        "valid_from": "2026-11-01T00:00:00Z",
        "expires_at": "2027-02-01T00:00:00Z",
        "requested_by": {"provider": "iltero_pseudonym", "id": "1f2e3d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"},
        "approved_by": {"provider": "iltero_pseudonym", "id": "3a9e2b7c-1d4f-4c6a-8e5b-9d0c1f2e3a4b"},
        "approved_at": "2026-10-30T14:12:00Z",
        "requester_and_run_starter": "different_users",
        "approver_and_run_starter": "different_users",
        "reason": "The database is reached through a private link added in the next change.",
        "tracking_reference": "CHG-20418"
      }
    ]
  }
}
```

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `ServedExceptions`. |
| `metadata.run_id` | UUID | Iltero's id of the run the exceptions were served to. |
| `metadata.stage` | stage | The stage they were served to. |
| `spec.exceptions` | list | 0 to 256 exceptions (`ServedException`), each with the fields below. |

Iltero Platform serves no document larger than 16 MiB (16,777,216 bytes) of canonical JSON
(`iltero_schemas.models.common.served_exceptions.MAX_SERVED_EXCEPTIONS_BYTES`). The model does not check the size; a
reader of a kept copy does (see [Checking the kept copy](#checking-the-kept-copy)).

| Exception field | Type | Meaning |
| --- | --- | --- |
| `id` | identifier | The exception's id, unique in the document. |
| `status` | string | Always `approved`. |
| `scope.kind` | string | `resources`, an exception about the resources it names (`ResourcesScope`), or `vulnerability_findings`, an exception about findings (`VulnerabilityFindingsScope`). Any other value is refused: "does not match any of the expected tags: 'resources', 'vulnerability_findings'". |
| `scope.assertion` | object | The assertion the exception was approved for: its `id`, its `version` and the `digest` of its document. All three are required. |
| `scope.environment` | identifier | The Iltero environment the exception holds in. |
| `scope.resources`, or `scope.repository` and `scope.excepted_findings` | | What the exception covers, by its kind (below). |
| `valid_from`, `expires_at` | timestamp | When the exception starts and when it expires. |
| `requested_by` | object | Who asked for the exception, by the pseudonym Iltero issued their Iltero user for the organization (`Pseudonym`): `provider`, always `iltero_pseudonym`, and `id`, a UUID. |
| `approved_by` | object | Who approved it, in the same form. |
| `approved_at` | timestamp | When it was approved. |
| `requester_and_run_starter` | string | Whether the requester is the [run's starter](#the-runs-starter), as Iltero Platform found: `same_user`, when Iltero Platform links the starter's account to this Iltero user; `different_users`, only when Iltero Platform linked both to Iltero users and they differ, which shows two Iltero users, not two people; or `could_not_tell`, when it could not link them. `could_not_tell` never means they are different people, so no reader treats it as a sign that the two are independent. Any other value, `true` and `false` included, is refused: "Input should be 'same_user', 'different_users' or 'could_not_tell'". |
| `approver_and_run_starter` | string | Whether the approver is the run's starter, with the same values, meaning and refusal as `requester_and_run_starter`. |
| `reason` | string | Why the exception was granted: 1 to 1,024 characters. |
| `tracking_reference` | string or null | The reference the requester gave, to their own ticket or change request, with the request the approver approved; `null` when they gave none. Plain text of 1 to 256 characters (counted in Unicode code points) with no control character and no whitespace at either end, so an empty or blank string is refused: only `null` means none. Iltero does not check it against any ticketing system. The record keeps it, so it should hold no personal data. A reader shows it as given, as plain text, never as a link. |

A served exception follows every rule of a [project's exception](#localexceptions): an id of its own, no two covering
the same assertion, environment and resource or finding at the same time, at most 365 days long, ending after it
starts, and never about a built-in assertion. It also follows these rules:

| Rule | Refused with |
| --- | --- |
| An exception is approved no later than it expires. | "an exception is approved no later than it expires" |
| `requested_by` and `approved_by` are pseudonyms: `provider` is `iltero_pseudonym`. An account at an identity provider is refused. | "Input should be 'iltero_pseudonym'" |
| `requested_by` and `approved_by` name different `id`s. | "an exception is approved by someone other than who asked for it" |
| In one document, one Iltero user (one pseudonym `id`), as requester or approver, has one finding about the run's starter: every `requester_and_run_starter` and `approver_and_run_starter` about them has the same value. | "a run has one starter, so one Iltero user is found to be them, or not, in every exception" |
| In one document, at most one Iltero user is found to be the run's starter (`same_user`). | "a run has one starter, so at most one Iltero user is found to be them" |

A pseudonym is the one Iltero issued the user for the organization: the same for one Iltero user in every exception of
that organization, and unrelated to the same person's pseudonym in another, so records of two organizations cannot be
linked through their pseudonyms. Iltero keeps which user each pseudonym stands for, and erasing that removes Iltero's
link only. The person may still be identified without it: a pseudonym stays the same across the organization's
exceptions, and the record names the run's own continuous integration (CI) run and
attempt. The free-text `reason` can name a person too, and erasing the
link does not remove that.

Two different pseudonyms show two Iltero users, not two people; the model checks only that they differ.

### An exception about resources

A scope of `kind: resources` (`iltero_schemas.models.iac.resource_exceptions.ResourcesScope`) names
`resources`: 1 to 256 (`MAX_EXCEPTION_RESOURCES`), each by its identity (`scheme`, `value`, `scope`), its address in
the IaC tool's configuration with `scope` exactly `{"unit": <its unit>}`, as a [project's exception](#localexceptions)
names it: "an exception names each resource by its address, scoped by its unit and nothing else". Its
`scope.assertion.id` names an assertion of a change made with an IaC tool, its second segment `IAC`; an image or
`COMMON` assertion is refused, here and in a [project's exception](#localexceptions): "an exception about resources
names an assertion of a change made with an IaC tool: its id's second segment is IAC".

### An exception about findings

A scope of `kind: vulnerability_findings` (`iltero_schemas.models.image.vulnerability_exceptions.VulnerabilityFindingsScope`)
waives one of the two image deploy checks that read the findings of the deployed image's vulnerability scans
(`EXCEPTED_FINDINGS_ASSERTIONS`), `ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH` and
`ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_WITH_FIX_AVAILABLE`, for the findings it names, for the images it
covers: the builds of one source repository, or the external images accepted from one image repository.

```json
{
  "kind": "vulnerability_findings",
  "assertion": {
    "id": "ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH",
    "version": "1.0.0",
    "digest": "sha256:e215309e627f6e36930aa08708cca3800462fe7f4a0b2931a44379ef98be1ff9"
  },
  "images": {
    "kind": "builds",
    "source_repository": {"host": "github", "instance": "github.com", "repository_id": "7001"}
  },
  "environment": "production",
  "excepted_findings": [
    {"vulnerability_id": "CVE-2026-1001", "package_url": "pkg:apk/wolfi/openssl", "installed_version": "3.5.0-r0"}
  ]
}
```

The same exception for the external images of one image repository names `images` as:

```json
{"kind": "external_images", "image_repository": "docker.io/library/nginx"}
```

| Scope field | Type | Meaning |
| --- | --- | --- |
| `images` | object | The images the exception covers (`ImagesAnExceptionCovers`), told apart by `kind`: `builds` or `external_images`. Any other kind is refused. The server's accepted image decides which images a deploy has, never a repository the pipeline names. |
| `excepted_findings` | list | 1 to 256 findings (`MAX_EXCEPTED_FINDINGS`), each an `ExceptedFinding`, sorted by `vulnerability_id`, `package_url` and `installed_version`, each once. |

| Excepted finding field | Type | Meaning |
| --- | --- | --- |
| `vulnerability_id` | string | The vulnerability's id, such as `CVE-2026-1001`. |
| `package_url` | string | The package by its package URL without its version or qualifiers, its subpath kept, as a [finding](#vulnerability-findings) writes it. |
| `installed_version` | string | The installed version of the package. |

| Images field | Kind | Type | Meaning |
| --- | --- | --- | --- |
| `kind` | both | string | `builds` or `external_images`. |
| `source_repository` | `builds` | object | The source repository whose builds the exception covers, as the git host names it (`host`, `instance`, `repository_id`). It is compared with the `repository` of the build Iltero Platform accepted for the deploy (`change.build.repository`). |
| `image_repository` | `external_images` | string | The image repository whose accepted external images the exception covers, in its one spelling (`docker.io/library/nginx`, never a tag, a digest, upper case or another spelling of Docker Hub). It is compared with the `repository` of the external image Iltero Platform accepted for the deploy (`change.accepted_external_image.repository`). |

Each field is compared exactly as written, with no change of case, and an image repository only by equality:
`docker.io/library/nginx` does not cover `docker.io/library/nginx-unprivileged`. One excepted finding covers every copy
of that package version in the image, wherever it was found. An exception for an image repository covers every accepted
digest of it for the findings it names, and a new digest with other findings is covered only for those it names. An
exception for builds never covers an external image, nor one for external images a build. Exceptions of the two kinds
for the same finding, environment and time are served together; two for the same source repository, or two for the
same image repository, that overlap in time are refused.

| Rule | Refused with |
| --- | --- |
| `scope.assertion.id` is one of `EXCEPTED_FINDINGS_ASSERTIONS`. A built-in assertion, or a check of the built image, is refused. | "an exception about findings names one of the image deploy checks that read the findings of the deployed image: ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH, ILT.IMAGE.CHANGE.VULNERABILITIES.NO_CRITICAL_OR_HIGH_WITH_FIX_AVAILABLE" |
| `package_url` starts with `pkg:` and holds no version (`@`) or qualifiers (`?`) before its subpath (`#`). | "an excepted finding names its package by its package URL without version or qualifiers" |
| `excepted_findings` is sorted, each once. | "excepted_findings is sorted by vulnerability id, package URL and installed version, each once" |

### The run's starter

The run's starter is the account of the continuous integration (CI) system that triggered the run, not necessarily
the author of the change. Iltero Platform states in `requester_and_run_starter` and `approver_and_run_starter` whether
the requester and the approver are each the run's starter, or that it could not tell: `same_user` means Iltero
Platform links that account to this Iltero user. The fields do not cover who triggered a later attempt of the run; the
the CI run and attempt the record names show who triggered each attempt.

A requester found to be the run's starter is never refused; a reader judges it. What Iltero Platform does with an
approver found to be the run's starter (`same_user`), or one it could not tell from the run's starter
(`could_not_tell`), is the run's setting [`exceptions_approved_by_the_run_starter`](#run-statement): `recorded`, it
serves the exception and a reader judges it; `refused`, it serves none. An acceptance of an external image is held to
the same setting (see [Accepted external image](#accepted-external-image)).

Separation of duties rests on Iltero Platform and on a reader that checks these fields. The model reads the fields as
Iltero Platform's claims and does not check them.

### A stage that applies served exceptions

The stage that applies served exceptions is the `plan` stage of an `iac_change` and the `pre_deploy` stage of an
`image_deploy` (`iltero_schemas.change_types.common.activity.Activity.stage_that_applies_served_exceptions`). An
`image_build` applies none. Iltero Platform serves one document to every attempt of that stage, with the exceptions in
force when it opened the run; an exception approved later applies from a new run. In a record of a run Iltero Platform
opened, that stage names what it applied in `served_exceptions` (`ServedExceptionsUsed`), even when no exception was served:

| Field | Type | Meaning |
| --- | --- | --- |
| `digest` | digest | The digest of the served exceptions document's canonical JSON (RFC 8785). |
| `copy_path` | string | Where the stage kept those canonical bytes, in the record's directory. The copy is an entry of the evidence register (see the register rules in [Change Assurance Record (CAR)](#change-assurance-record-car)). |
| `excepted_failures` | list | Each failed result of the stage a served exception covers (`ExceptedFailure`), told apart by `kind`, each once, at most 100,000 (`MAX_EXCEPTED_FAILURES`), one per failed event of the stage, so no more than a record holds events. Sorted by assertion `id`, then `kind`, then the resource by `scheme`, `value` and unit (none for findings), then `engine`, each string compared by Unicode code point: a writer orders them with `iltero_schemas.models.common.served_exceptions.sorted_excepted_failures(failures)` rather than repeating the order. Empty when none is covered. |

A failed result about a resource (`kind: resources`, `iltero_schemas.models.iac.resource_exceptions.ExceptedResourceFailure`):

| Excepted failure field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `resources`. |
| `assertion` | object | The failed result's assertion: `id`, `version` and `digest`. |
| `resource` | object | The resource, by its address in the IaC tool's configuration (`scheme: terraform_address`), with `scope` exactly `{"unit": <its unit>}`, as an exception names it. |
| `engine` | string | The evaluator that gave the result, such as `opa` or `checkov`. |
| `exception_id` | identifier | The `id` of the served exception that covers it. |

A failed check of the deployed image's findings (`kind: vulnerability_findings`,
`iltero_schemas.models.image.vulnerability_exceptions.ExceptedFindingsFailure`):

| Excepted failure field | Type | Meaning |
| --- | --- | --- |
| `kind` | string | `vulnerability_findings`. |
| `assertion` | object | The failed check: one of `EXCEPTED_FINDINGS_ASSERTIONS`, by `id`, `version` and `digest`. |
| `engine` | string | Always `opa`. |
| `excepted_findings` | list | Each finding the check fails on, with the exception that covers it (`ExceptedPlatformImageFinding`): `platform_digest`, the platform image; `finding`, the finding's key (`FindingKey`: `vulnerability_id`, `package_url`, `package_name`, `installed_version` and `location`, as the [finding](#vulnerability-findings) writes them); and `exception_id`. At least 1, sorted by `platform_digest`, then by the canonical JSON of `finding`, each once. The whole failure takes at most 1,310,720 bytes of canonical JSON (RFC 8785) (`MAX_EXCEPTED_FINDINGS_FAILURE_BYTES`, a quarter of the most bytes a record may hold, so the failures of both deploy checks leave the record half its room), and names at most 15,000 findings (`MAX_EXCEPTED_FINDINGS_OF_A_FAILURE`, as many as one scanner report holds). A result whose failure would be larger is not covered: a stage never names a failure covered in part. |

The copy names the requester and the approver of each exception by the pseudonym Iltero issued their Iltero users for
the organization, and gives each exception's `reason`, so a record of a run Iltero Platform opened keeps those
pseudonyms and reasons among its files. Erasing which user a pseudonym stands for removes Iltero's link only (see
[ServedExceptions](#servedexceptions)).

The model refuses a record that breaks one of these rules (`iltero_schemas.models.common.provenance`,
`ServedExceptionsUsed`):

| Rule | Refused with |
| --- | --- |
| A record of a run the tool opened applies no served exceptions: every stage's `served_exceptions` is `null`. | "a record of a run the tool opened applies no exceptions the server served" |
| In a record of a run Iltero Platform opened, `served_exceptions` is set at the stage that applies served exceptions, and at no other stage. | "the served exceptions a run the server opened applies are named at the stage its activity applies them at, and only there" |
| That stage's `reference_time.source` is `server`. | "a stage that applies served exceptions reads its time from the server" |
| Each excepted failure about a resource is a `fail` event of the stage with that assertion, an identity of its subject equal to `resource`, and that `engine`. | "each failed result a served exception covers is a failed result of the stage, by its assertion, resource and engine" |
| Each excepted failure about findings is a `fail` event of the stage with that assertion and `engine`. | "each failed check of findings a served exception covers is a failed result of the stage, by its assertion and engine" |
| `excepted_failures` is sorted by assertion id, kind, resource and engine, each once. | "excepted_failures is sorted by assertion id, kind, resource and engine, each once" |
| An excepted failure about a resource names it by its address, scoped by its unit and nothing else. | "an excepted failed result names its resource by its address, scoped by its unit" |
| An excepted failure about findings is a failed result of one of `EXCEPTED_FINDINGS_ASSERTIONS`. | "an excepted failed result about findings is one of the image deploy checks that read the findings of the deployed image" |
| An excepted failure about findings lists them sorted, each once. | "an excepted failed result lists its excepted findings sorted by platform digest and finding, each once" |

### When a served exception covers a failed result

`served_exception_for(exceptions, assertion, keys, environment, at, nothing_close)`
(`iltero_schemas.models.common.served_exceptions`) gives the served exception that covers one failed result, matched by
`keys` (a resource, or a finding by its id or its alias), or the reason none does. A served exception covers it when it
covers the result as any exception does, by the assertion's id, the keys, the environment and the stage's reference
time (see [When an exception covers a result](#when-an-exception-covers-a-result)), and also:

- its `scope.assertion` is the result's assertion: the same `id`, `version` and `digest`;
- its `approved_at` is no later than the stage's `reference_time.value`.

The reason is the first that holds: `nothing_close`, the reason of the result's kind when no exception is about its
assertion and keys (`no_exception_for_the_assertion_and_resource`, or for findings
`no_exception_for_the_assertion_and_finding`); then the reasons `why_not_in_force` gives; then these
(`NoServedExceptionReason`):

| Reason | When |
| --- | --- |
| `approved_for_another_document_of_the_assertion` | The exception in force was approved for another version or digest of the assertion. |
| `approved_after_the_reference_time` | The exception in force was approved after the stage's reference time. |

### When a served exception covers a failed check of findings

At an image deploy's `pre_deploy` stage, `excepted_findings_failure(assertion, part, exceptions, related_ids,
repository=..., environment=..., at=...)` (`iltero_schemas.models.image.vulnerability_exception_coverage`) gives the
failed result of a check of `EXCEPTED_FINDINGS_ASSERTIONS` that the served exceptions cover, or `null`. `part` is the
evaluation input's [`vulnerability_findings`](#vulnerability-findings), `repository` is the accepted build's
`repository`, and `related_ids` are the ids the kept reports name beside each finding, in every copy of it
(`related_ids_of`).

A failed result is covered only when both hold:

- the part holds no unknown marker the check reads (`holds_no_marker`): it is not a marker, no platform image holds a
  marker, no finding's `severity` is a marker, and, for the check of findings with a fix available, no finding's
  `fix_state` is a marker;
- every finding the check fails on is covered: for `NO_CRITICAL_OR_HIGH`, each `critical` or `high` finding whose
  `vendor_says_not_affected` is false, a finding whose fix state is not stated among them; for
  `NO_CRITICAL_OR_HIGH_WITH_FIX_AVAILABLE`, each `critical` or `high` finding whose `fix_state` is `fix_available`.

The failure that names them must also fit within `MAX_EXCEPTED_FINDINGS_FAILURE_BYTES` of canonical JSON. Otherwise
nothing is covered, and the stage reads `not_met` without `every_failure_excepted`: an exception never covers
a failed check whose findings hold any unknown marker the check reads: a platform image not read or not decidable, or a
finding no scanner rated.

`served_exception_for_finding` gives the exception that covers one finding, or the reason none does. An excepted finding
matches a finding with the same `package_url` and `installed_version` and either the finding's own `vulnerability_id`
or its alias: the one CVE id (starting `CVE-`) among its related ids, when they name exactly one. A finding whose
related ids name several CVE ids has no alias. An exception for the finding's own id is looked for first. A finding
whose scanner wrote no package URL is never covered. The reasons are those of `served_exception_for`, with these for
findings (`NoFindingExceptionReason`):

| Reason | When |
| --- | --- |
| `no_exception_for_the_assertion_and_finding` | No exception is about the check and the finding, by its id or its alias. |
| `for_builds_of_another_source_repository` | No exception is about the check and the finding for the accepted images, and the closest is for the builds of a source repository the deployed image was not built from. |
| `for_external_images_of_another_image_repository` | No exception is about the check and the finding for the accepted images, and the closest is for the external images of another image repository, or the deployed image is a build. |

### Checking the kept copy

The model does not read the copy. `served_exception_problems(car, files)`
(`iltero_schemas.models.common.served_exception_problems`) does, on a record whose structure holds; a reader calls it through
[`kept_file_problems`](#checking-a-record-against-its-kept-files). `files` is a [`KeptFiles`](#the-check-a-reader-runs)
whose `served_exceptions` holds the bytes of each copy. For each such stage it checks that:

- the copy is kept and has the stage's `digest`;
- the copy is at most 16 MiB (`MAX_SERVED_EXCEPTIONS_BYTES`) and nests no deeper than 64 levels (`MAX_JSON_DEPTH`),
  both checked before it is parsed: a larger or deeper copy is `SERVED_NOT_READABLE`;
- the copy is canonical JSON and a valid `ServedExceptions` document;
- its `metadata.run_id` is the record's `run.id`, its `metadata.stage` is the stage, every exception's
  `scope.environment` is the name of the record's `subject.environment`, and every exception's `scope.kind` is the one
  kind the record's activity applies (`Activity.served_exception_scope_kind`: `resources` for an `iac_change`,
  `vulnerability_findings` for an `image_deploy`);
- `excepted_failures` is exactly what the record's activity works out from the copy
  (`Activity.served_exception_coverage`), at the stage's reference time: for an `iac_change`, what `served_exception_for`
  gives each `fail` event of the stage whose subject has an identity in the address scheme of the plan's IaC tool
  (`iltero_schemas.models.iac.exception_evidence.resource_failures_covered`); for an `image_deploy`, what
  `excepted_findings_failure` gives each failed check of `EXCEPTED_FINDINGS_ASSERTIONS`, from the part and the related
  ids the files the accepted build's or scan run's scans cite give
  (`iltero_schemas.change_types.image.excepted_findings`). A deploy whose cited files do not hold has no failure
  covered, and neither has one whose acceptance names no scan run. The accepted images the exceptions are matched
  with are the build's source repository or the external image's image repository as the server accepted them
  (`AcceptedImageScans.images_an_exception_covers`).

It returns `(where, what)` pairs:

| Where | What |
| --- | --- |
| `stages.<stage>.served_exceptions` | "the record does not keep, as canonical JSON, the served exceptions with the digest the stage names" (`SERVED_NOT_KEPT`) |
| `stages.<stage>.served_exceptions` | "is not a served exceptions document the contract can read" (`SERVED_NOT_READABLE`) |
| `stages.<stage>.served_exceptions` | "holds exceptions served to another run or stage, for another environment, or of a kind the stage does not apply" (`SERVED_ELSEWHERE`) |
| `stages.<stage>.served_exceptions.excepted_failures` | "names a failed result the kept served exceptions do not cover, or not with that exception" (`SERVED_NOT_GIVEN`) |
| `stages.<stage>.served_exceptions.excepted_failures` | "leaves out a failed result the kept served exceptions cover" (`SERVED_LEFT_OUT`) |

This shows that the record agrees with the copy it kept. It does not show that Iltero Platform served that copy, or
that Iltero approved the exceptions in it (see [What checking offline establishes](#what-checking-offline-establishes)).

## PolicySource

A policy source describes a directory of hand-written Rego policies, for rules the assertion language
cannot express. Each entry names the assertion a policy decides, the stage, the target and the one `.rego` file it
is written in.

- **apiVersion:** `iltero.com/v1`, with `kind: PolicySource`
- **Model:** `iltero_schemas.models.common.policy_source.PolicySource`

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `PolicySource`. |
| `metadata.name` | string | The name the project gives the document: 1 to 63 lowercase letters, digits and hyphens, starting and ending with a letter or a digit. |
| `spec.policies` | list | 1 to 512 entries, each described below. |

Each entry:

| Field | Type | Meaning |
| --- | --- | --- |
| `title` | string | What the policy claims, at most 200 characters. |
| `assertion` | object | The `id` and `version` of the assertion the policy decides; the version is at most 18 characters. |
| `stage` | stage | When the policy is evaluated. |
| `target` | object | The same shape as a TechnicalAssertion's `spec.target`. |
| `file` | string | A plain `.rego` file name inside the directory, with no directory part. |

Key rules:

- The entry's `assertion.id` is an [assertion id](#assertion-ids), checked against the entry's `target` as an
  assertion's id is against its `spec`. A policy names no change type of its own: it is read from the id's second
  segment (`iltero_schemas.models.common.assertion_id.change_type_of_id`), and any other segment is refused: "an assertion
  id's second segment names its change type: one of IAC, IMAGE, COMMON". The stage and the target kind form a
  combination that change type allows, or, for `COMMON`, one some change type allows (`VALID_COMBINATIONS`).
- The entry's assertion is the project's own: its namespace is not `ILT` and does not start with `ILT`
  (`check_project_id`): "a project's own id has a namespace of its own, not ILT or one starting so".
- One policy decides an assertion at a stage. Two policies are never written in the same file.
- Each file declares the package `iltero.assertions["<id>"]` of the assertion it decides.
- A record that ran a hand-written policy says so, and a replay runs the retained code, because nothing can derive
  it again.

## AssertionBundleDescriptor

A bundle descriptor is how Iltero Platform serves a signed assertion bundle. It carries the signed Open Policy Agent
(OPA) bundle tarball and each assertion's source, so a tool can recompile every assertion and compare the result
with the module in the tarball before it runs anything.

- **apiVersion:** `iltero.com/v1`, with `kind: AssertionBundleDescriptor`
- **Model:** `iltero_schemas.models.common.bundle.BundleDescriptor`

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `AssertionBundleDescriptor`. |
| `content_digest` | digest | The digest of the bundle's content: the `metadata.iltero` object of its `.manifest` file, which holds the `apiVersion`, `kind: AssertionBundle`, `compiler_version`, `capabilities_digest`, `minimum_cli_version`, `assertion_set_digest` and `assertions` (each without its `source`). The `.manifest` file carries the same value under OPA's key `revision`. |
| `tarball_digest` | digest | The SHA-256 of the decoded tarball bytes, signature included, never of their base64 text. |
| `key_id` | identifier | The key that signed the bundle. |
| `algorithm` | string | `ES256`. |
| `compiler_version` | identifier | The compiler version the modules were built with. |
| `capabilities_digest` | digest | The digest of the evaluator's allowlist of built-in functions the modules were built under. |
| `minimum_cli_version` | string | The oldest CLI version able to evaluate the bundle, such as `1.2.3`, at most 18 characters. |
| `assertion_set_digest` | digest | The digest of every assertion in the bundle, by id, version and document digest. |
| `assertions` | list | 1 to 1,024 assertions, sorted by id: `id`, `version`, `digest`, `source_digest`, `compiled_digest` and the YAML `source`. |
| `tarball` | string | The signed tarball, standard base64 with padding, at most 16 MiB decoded. |

Key rules:

- A bundle is identified by `content_digest` and `tarball_digest` together. Content has one `content_digest` but can
  have several `tarball_digest` values, because an ES256 signature can differ on each signing, under the same key or
  another.
- `content_digest` is recomputed from the assertions' sources (`iltero_schemas.bundle.check_descriptor`); a
  descriptor whose value differs is refused.
- `tarball_digest` is taken over the bytes served, because compression libraries can write different bytes for the
  same files. A descriptor whose `tarball_digest` is not the SHA-256 of its decoded `tarball` is refused.
- `assertion_set_digest` names everything in the bundle.
- `check_descriptor` refuses a descriptor whose `compiler_version` is not `iltero_schemas.compiler.COMPILER_VERSION`:
  `the bundle was compiled by another compiler version; this package's is <version>`.
- `check_descriptor` refuses a descriptor whose `capabilities_digest` is not `iltero_schemas.opa.CAPABILITIES_DIGEST`:
  `the bundle was built under another allowlist; this package's is <digest>`. The content digest covers the
  allowlist, so the same assertions built under another allowlist have another `content_digest`.
- The signing key must be in the trust set, with the purpose `check_definitions`, and must not be revoked:
  `check_descriptor` refuses a key the trust set does not hold, or holds revoked, with "the descriptor's key_id names a
  key not trusted to verify bundles", and a key of another purpose with "the descriptor's key_id names a key that is
  not for signing assertion bundles".
- A descriptor is at most 64 MiB as canonical JSON (`iltero_schemas.models.common.bundle.MAX_DESCRIPTOR_BYTES`); a larger
  one is refused. The limit is applied to the parsed descriptor, so a tool also caps the bytes it reads before parsing.

The bytes a key signs for a bundle are `iltero_schemas.bundle.files_signing_input(files, *, key_id)`: each file's name
and SHA-256 digest, by name, every file but the signature, under `key_id` and the bundle signing scope.
`signing_input(bundle, *, key_id)` gives the same for a built bundle. `signature_in(files)` gives the signed bytes and
the raw signature of the `.signatures.json` among a tarball's files.

### Reading a pinned bundle back

A run pins its bundle by `tarball_digest` and `key_id`. That key may later be retired or revoked.
`iltero_schemas.bundle.read_signed_bundle(tarball, *, tarball_digest, key_id, keys)` reads the bundle back under any
status of its key, for showing a run's bundle, and compiles nothing. It raises `BundleError` naming the first rule that
fails, in this order:

| Rule | Refused with |
| --- | --- |
| The tarball's SHA-256 is `tarball_digest`. | "the tarball is not the one the run pinned" |
| `key_id` names a key in the trust set `keys`, whatever its status. | "the pinned key_id names a key the trust set never held" |
| That key's purpose is `check_definitions`. | "the pinned key_id names a key that is not for signing assertion bundles" |
| The tarball and its `.signatures.json` read as `check_descriptor` reads them, and the signature is in its low-S form. | The refusals `check_descriptor` gives for the tarball and its `.signatures.json`, such as "the tarball holds no .signatures.json", and "an ES256 signature is written in its low-S form: s at most half the curve order" |
| The tarball holds `.manifest`, `.signatures.json` and assertion modules (`.rego` files), and nothing else. | "the tarball must hold .manifest, .signatures.json and assertion modules, nothing else" |
| The `revision` of `.manifest` is the digest of its `metadata.iltero` object. | "the revision .manifest names is not the digest of its metadata" |
| The signature covers exactly the tarball's files under `key_id` (`files_signing_input`). | "the signature does not cover exactly this tarball's files under the pinned key_id" |

It returns a `ReadBackBundle`: the `key` the trust set holds, the `signed` bytes, the raw `signature`, the
tarball's `files` and the `content_digest`, the manifest's `revision`. The caller verifies the signature over `signed`
with `key.public_key_der`. Nothing in the result may be evaluated: a bundle is evaluated only through
`check_descriptor`, which recompiles every assertion and refuses a key that may not verify.

A record keeps the tarball of the served bundle each stage ran over. A reader reads the kept tarball back, verifies its
signature and checks it against the stage and its events with
[`served_bundle_problems`](#checking-the-kept-served-bundles).

## ScannerCheckMappingDescriptor

A scanner check mapping descriptor is how Iltero Platform serves a signed [scanner check
mapping](#scannercheckmapping). In a run Iltero Platform opens, a stage applies only the mapping served this way. The
descriptor carries the mapping, its digest, the key that signed it and the signature. A tool checks the descriptor and
verifies the signature before it reads any scanner result with the mapping.

- **apiVersion:** `iltero.com/v1`, with `kind: ScannerCheckMappingDescriptor`
- **Model:** `iltero_schemas.models.iac.scanner_check_mapping_descriptor.ScannerCheckMappingDescriptor`
- **Check:** `iltero_schemas.scanner_check_mappings.check_scanner_check_mapping_descriptor`

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `ScannerCheckMappingDescriptor`. |
| `mapping` | object | The ScannerCheckMapping document, as a JSON object. At most 8 MiB of canonical JSON (see below). |
| `digest` | digest | The digest of `mapping`'s canonical JSON. |
| `key_id` | identifier | The key that signed the mapping. |
| `algorithm` | string | `ES256`. |
| `signature` | string | The ES256 signature over the signing input: the raw 64 bytes `r` then `s`, in base64url with no padding (86 characters), in its low-S form. |

ES256 is ECDSA (the Elliptic Curve Digital Signature Algorithm) on the P-256 curve with SHA-256. The signature form
and the bytes a key signs are shared with assertion bundles (`iltero_schemas.signing`).

The model refuses a `mapping` larger than 8 MiB as canonical JSON (`MAX_SERVED_SCANNER_CHECK_MAPPING_BYTES`): "the
mapping is at most 8388608 bytes of canonical JSON". It refuses a mapping that has no canonical form, such as one
nested too deeply to encode: "the mapping is a JSON object that has a canonical form". The limit is applied to the
parsed descriptor, so a tool also caps the bytes it reads before parsing.

### What the key signs

The signing input (`iltero_schemas.scanner_check_mappings.iac.descriptor.signing_input(mapping, key_id=...)`) is a
JSON Web Signature (JWS) header and payload, each written as canonical JSON in base64url with no padding, joined by a
dot:

| Part | Value |
| --- | --- |
| Header | `{"alg": "ES256", "kid": <key_id>, "typ": "JWT"}` |
| Payload | `{"digest": <the mapping's digest>, "keyid": <key_id>, "scope": "iltero-scanner-check-mappings"}` |

The signer computes SHA-256 over these bytes and signs that digest. The scope names the kind of document signed: a
verifier asks for exactly the scope of the document it checks, `iltero-scanner-check-mappings` for a mapping and
`iltero-assertions` for a bundle, so a signature over one is never accepted for the other.
`iltero_schemas.scanner_check_mappings.iac.descriptor.descriptor` writes the descriptor, with the signature in its
low-S form whichever form the signer returned.

### Checking a served descriptor

`check_scanner_check_mapping_descriptor(served, keys)` takes the descriptor, read with its model, and the trust set:
`iltero_schemas.trust.SIGNING_KEYS`, the set [`trusted_keys`](#combining-the-operators-keys-with-ilteros) gives with an
operator trust file, or a development tool's own set. It checks everything but the signature's
mathematics and raises `ScannerCheckMappingDescriptorError` naming the first rule that fails, in this order:

| Rule | Refused with |
| --- | --- |
| `key_id` names a key in the trust set. | "the descriptor's key_id names a key that is not trusted, or is revoked" |
| That key's purpose is `check_definitions`. | "the descriptor's key_id names a key that is not for signing scanner check mappings" |
| That key is not revoked. | "the descriptor's key_id names a key that is not trusted, or is revoked" |
| `mapping` is a valid ScannerCheckMapping. | "the descriptor's mapping is not a scanner check mapping" |
| The mapping's id starts `ILT.SCANNER_CHECKS.` and is not `ILT.SCANNER_CHECKS.STARTER`, the mapping the package ships. | "a served scanner check mapping's id starts ILT.SCANNER_CHECKS. and is not ILT.SCANNER_CHECKS.STARTER" |
| `digest` is the digest of `mapping`. | "the descriptor's digest is not the digest of its mapping" |
| `signature` decodes as base64url with no padding. | "a signature is base64url text with no padding" |
| `signature` is spelled the one way this package writes its bytes: no padding, and the unused bits of its last character zero. A last character with an unused bit set spells the same bytes another way. | "a signature is written in its one base64url spelling: no padding, and the unused bits of its last character zero" |
| `signature` is 64 bytes, its `r` and `s` each between 0 and the curve order, in its low-S form (`s` at most half the curve order). | "an ES256 signature's r and s each lie between 0 and the curve order", "an ES256 signature is written in its low-S form: s at most half the curve order" |

The model refuses a `signature` that is not 86 characters long or holds a character outside base64url, such as the
padding `=`. Its message names the field, `signature`.

The check returns an `UnverifiedScannerCheckMapping`:

| Field | Meaning |
| --- | --- |
| `key` | The trusted key `key_id` names. |
| `signed` | The signing input, the bytes the signature is over. |
| `signature` | The raw 64-byte signature. |
| `mapping` | The mapping, read with its model. |
| `descriptor_digest` | The SHA-256 of the RFC 8785 canonical JSON of the descriptor object as served, signature included, written `sha256:<hex>`. A record's `scanners.scanner_check_mappings` entry for the served mapping names this value as its [`descriptor_digest`](#change-assurance-record-car), with the descriptor's `key_id` and `signature`. `iltero_schemas.scanner_check_mappings.iac.descriptor.descriptor_digest(served)` computes it. |

The tool then verifies the ES256 signature over `signed` with `key`. No scanner result is read with the mapping until
it verifies.

`check_scanner_check_mapping_descriptor` first refuses a key that is not trusted, is of another purpose or is
revoked, then reads the descriptor with `read_scanner_check_mapping_descriptor`.

### Reading a pinned mapping back

`iltero_schemas.scanner_check_mappings.read_scanner_check_mapping_descriptor(served, *, key_id, keys)` reads a
descriptor back as the mapping a run pinned under `key_id`, under any status of that key, for showing a run's mapping,
not for applying one. It raises `ScannerCheckMappingDescriptorError` naming the first rule that fails. It first refuses
a descriptor whose `key_id` is not `key_id`, or names a key the trust set `keys` never held: "the descriptor's key_id is
not the pinned one, or names a key the trust set never held", and a key of another purpose: "the descriptor's key_id
names a key that is not for signing scanner check mappings". It then applies the mapping, digest and signature-form
rules of the table above, in that order, and returns the same `UnverifiedScannerCheckMapping`. The caller still
verifies the signature with the key's public key.

### Starter assertions in a served mapping

A stage of a run Iltero Platform opened applies only the served mapping, so the starter assertions this package ships
(`iltero_schemas.assertions.SHIPPED_ASSERTIONS`) are decided by scanner checks only when the served mapping carries
their entries. Those entries have one source, the [shipped mapping](#scannercheckmapping): for each starter assertion
the shipped mapping decides, the served mapping holds that entry unchanged, and it decides no other starter assertion.
An entry for an assertion that is not a starter is the served mapping's own and is not compared.

`iltero_schemas.scanner_check_mappings.served_mapping_problems(mapping)` takes a ScannerCheckMapping, read with its
model, and returns `(where, what)` pairs. It refuses nothing. A publisher can call it before signing a mapping to serve,
and a reader can call it on the mapping a checked descriptor carries.

| `where` | `what` |
| --- | --- |
| `spec.assertion_mappings` | "leaves out the shipped entry for `<id>`": a starter assertion the shipped mapping decides has no entry. |
| `spec.assertion_mappings.<index>` | "is not the shipped entry for its starter assertion": the entry differs from the shipped mapping's. |
| `spec.assertion_mappings.<index>` | "decides a starter assertion the shipped mapping does not decide". |

Problems are listed with the left-out entries first, sorted by assertion id, then the others by index. The list is
empty for a mapping built from the shipped one, such as the vector `scanner_check_mappings/iac/served_catalog.json`;
the [conformance vectors](02-conformance-vectors.md#vector-folders) in `scanner_check_mappings_served_invalid/` give
the list for changed copies of it.

## SigningKeys

The trusted signing keys file lists the public keys that may sign what Iltero Platform serves and the run statements it
signs, and the keys that no longer may. It ships inside the package as `iltero_schemas/trust/signing-keys.json`, so a
tool that pins one package version also pins the keys it trusts, and never fetches trust over the network. The shipped
file lists no key.

- **apiVersion:** `iltero.com/v1`, with `kind: SigningKeys`
- **Reader:** `iltero_schemas.trust.parse_signing_keys(raw, *, development)`, with the shipped keys in
  `iltero_schemas.trust.SIGNING_KEYS`, the digest of the file's bytes in `iltero_schemas.trust.TRUST_FILE_DIGEST`,
  both together in `iltero_schemas.trust.SHIPPED_TRUST_FILE` (a `TrustFile`: `keys` and `file_digest`), and its `kind`
  in `iltero_schemas.trust.TRUST_FILE_KIND`. `read_trust_file(raw, *, development)` reads any signing keys file into a
  `TrustFile`.

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `SigningKeys`. |
| `keys` | list | The keys, in key-id order. Each has exactly the fields below. |

| Key field | Type | Meaning |
| --- | --- | --- |
| `key_id` | string | The key's id: 1 to 128 lower-case letters, digits, `.`, `_` and `-`, starting with a letter or a digit (`iltero_schemas.trust.KEY_ID_PATTERN`, for any program that names a key id). |
| `algorithm` | string | `ES256`. |
| `public_key` | string | An uncompressed P-256 SubjectPublicKeyInfo, standard base64. |
| `spki_sha256` | digest | The SHA-256 of the decoded `public_key` bytes. |
| `purpose` | string | What the key signs (`KeyPurpose`, see below). |
| `server` | string | The server the key belongs to, by its host name (see below). |
| `status` | string | `active`, `retired` or `revoked`. |
| `valid_from` | timestamp | When the key's trust began. |
| `retired_at`, `revoked_at` | timestamp or null | When it was retired, when it was revoked. |
| `revocation_reason` | string or null | A short lower-case code, such as `key_compromised`: present exactly when the key is revoked. |

A key has one purpose:

| `purpose` | What the key signs |
| --- | --- |
| `check_definitions` | The check definitions Iltero Platform serves: [assertion bundles](#assertionbundledescriptor) and [scanner check mappings](#scannercheckmappingdescriptor). Each signature names the kind of document it is over, so one is never accepted for the other. |
| `run_statement` | The [run statement](#run-statement) a server signs when a run ends. |
| `audit_package` | The list of files of an [audit package](#audit-package): the files a server gathers for the audit of one period. Every other check on this page refuses a key of this purpose. |

Every checker takes the key a document names from the trust set with
`iltero_schemas.trust.key_of_purpose(keys, key_id, purpose)`, whatever its status. It raises `KeyNotHeldError` when the
set holds no key with that id, and `KeyOfAnotherPurposeError` when it holds one of another purpose. So a key that
signs run statements never verifies a bundle, and the reverse, and an `audit_package` key verifies neither.

A key's `server` is a lower-case host name: labels of letters, digits and `-`, not starting or ending with `-`, joined
by `.`, at most 253 characters (`iltero_schemas.trust.SERVER_NAME_PATTERN`, `MAX_SERVER_NAME_LENGTH`). The bundle and
mapping checks do not tell servers apart. A stage's [trust data digest](#the-trust-data-a-stage-names) shows which keys
it checked against, and a run statement is accepted only from a key of the server it names as the one that opened the
run.

| Status | Signs | Its signatures verify |
| --- | --- | --- |
| `active` | Yes | Yes |
| `retired` | No | Yes |
| `revoked` | No | Never again, whenever the signature was made |

A signature carries no trusted time, so revocation applies to every signature the key ever made, and `revoked_at`
records when trust was withdrawn, not a cut-off. A key is revoked only when it is lost or compromised; routine rotation
retires it.

Key rules:

- The file has exactly the fields `apiVersion`, `kind` and `keys` ("must have exactly the fields apiVersion, kind
  and keys"), with this `apiVersion` ("apiVersion: must be iltero.com/v1") and this `kind` ("kind: must be
  SigningKeys").
- The file is read strictly: UTF-8 with no byte order mark ("a trust file is a JSON document in UTF-8, with no byte
  order mark"), each key once ("a trust file names each key once"), and no constant such as `NaN` or `Infinity` ("a
  trust file holds no NaN: it is plain JSON").
- Each key has exactly the fields above ("keys[0]: must have exactly the fields ..."), a `purpose` of the three above
  ("keys[0].purpose: must be one of audit_package, check_definitions, run_statement") and a `server` of the form above
  ("keys[0].server: must be a lower-case host name of at most 253 characters: labels of letters, digits and '-', not
  starting or ending with '-', joined by '.'").
- The keys are in key-id order, with no key id twice ("keys: must be in key-id order, with no key id twice"), and no
  public key under two ids ("keys: no public key may appear under two key ids"). A public key therefore has one
  purpose.
- A retired key has a `retired_at`, an active key none; `revoked_at` and `revocation_reason` are present exactly when
  the key is revoked; and `valid_from`, `retired_at` and `revoked_at` are in that order. A revoked key keeps its
  `retired_at`.
- A key id starting with `dev-` (`iltero_schemas.trust.DEVELOPMENT_KEY_PREFIX`) is a development key. The reader
  refuses it ("keys[0].key_id: a development key (dev-…) is not trusted here"), unless it is called with
  `development=True`, for a development tool's own local file; then every key must be a development key.
- Any change to the keys requires a new package version.

### Key history

Keys are never removed from the file, only moved forward, so the history of what was trusted stays readable.
`iltero_schemas.trust.key_history_problems(before, after)` compares one key in an earlier version of a file with the
same key in a later one and lists every way the later one breaks its history:

| Rule | Problem |
| --- | --- |
| A field of `FIXED_KEY_FIELDS` (`algorithm`, `public_key_der`, `purpose`, `server`, `valid_from`) never changes. | "`<field>` changed" |
| The status stays, or moves forward (`FORWARD_STATUS_MOVES`): `active` to `retired` or `revoked`, `retired` to `revoked`. | "status moved from `<before>` to `<after>`" |
| A field of `WRITTEN_ONCE_KEY_FIELDS` (`retired_at`, `revoked_at`, `revocation_reason`) never changes once written. | "`<field>` changed after it was written" |

## OperatorSigningKeys

An operator trust file gives the public keys of a self-hosted server: a server that runs the Iltero contract but is
not Iltero Platform. A tool given one combines its keys with Iltero's shipped keys into one trust set. The file cannot
weaken Iltero's keys: it adds keys of any purpose for its own server, `audit_package` included, and may revoke one of
Iltero's. The checkers do not tell servers apart, so an operator's `check_definitions` key verifies a bundle in any
record; a stage's trust data digest shows which files it checked against, and a verification report names which file
listed the key that signed its run statement.

- **apiVersion:** `iltero.com/v1`, with `kind: OperatorSigningKeys` (`iltero_schemas.trust.OPERATOR_TRUST_FILE_KIND`)
- **Reader:** `iltero_schemas.trust.parse_operator_signing_keys(raw)`, which gives an `OperatorSigningKeys`: the
  `operator`, the `server`, the `keys` by key id and the `file_digest`, the digest of the file's bytes

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `OperatorSigningKeys`. |
| `operator` | string | The operator's name, for people to read: 1 to 253 printable characters, with no space at either end (`MAX_OPERATOR_NAME_LENGTH`). |
| `server` | string | The server the operator runs, by its host name, in the form of a key's `server`. |
| `keys` | list | Keys in the shape and under the rules of the [signing keys file](#signingkeys). |

```json
{
  "apiVersion": "iltero.com/v1",
  "kind": "OperatorSigningKeys",
  "operator": "Example Operator",
  "server": "iltero.operator.example",
  "keys": [
    {
      "key_id": "operator-check-definitions",
      "algorithm": "ES256",
      "public_key": "<base64 SubjectPublicKeyInfo>",
      "spki_sha256": "sha256:<hex>",
      "purpose": "check_definitions",
      "server": "iltero.operator.example",
      "status": "active",
      "valid_from": "2026-11-24T00:00:00Z",
      "retired_at": null,
      "revoked_at": null,
      "revocation_reason": null
    }
  ]
}
```

The parser opens no file and reads no environment: the tool reads the file's bytes and passes them. It refuses, with
`TrustFileError`:

| Rule | Refused with |
| --- | --- |
| The file is at most 64 KiB (`MAX_OPERATOR_TRUST_FILE_BYTES`). A tool applies the limit before it reads the bytes, and the parser applies it too. | "an operator trust file is at most 65536 bytes" |
| The file is read strictly, as the signing keys file is, with exactly these fields. | "must have exactly the fields apiVersion, kind, operator, server and keys" |
| `operator` follows the form above. | "operator: must be 1 to 253 printable characters, with no space at either end" |
| `server` is a host name. | "server: must be a lower-case host name of at most 253 characters: ..." |
| No key is a development (`dev-`) key. | "keys[0].key_id: a development key (dev-…) is not trusted here" |

### Combining the operator's keys with Iltero's

`iltero_schemas.trust.trusted_keys(iltero, operator)` gives the trust set every checker uses, by key id, read-only:
Iltero's keys and, when `operator` is given, the operator's. Each key of the set is a `TrustedKey`, a signing key with
`listed_in` (`iltero` or `operator`, the file that lists it) and `revoked_by_operator`. Keys are compared by public key
as well as by id, so a key Iltero lists stays as Iltero lists it, or revoked, under any id. A key the operator adds
keeps its purpose: an `audit_package` key joins the set as a key of that purpose, and every checker of another purpose
refuses it. It raises `TrustFileError` when the operator's file breaks a rule:

| Rule | Refused with |
| --- | --- |
| The file's `server` is not one Iltero's keys belong to. | "server: names a server that Iltero's own keys belong to" |
| A key the file adds does not start with `iltero-` (`ILTERO_KEY_PREFIX`), an id kept for Iltero's own keys. | "key `<id>`: an id starting iltero- is kept for Iltero's own keys" |
| A key the file adds names the file's `server`. | "key `<id>`: names another server than the operator trust file" |
| The file names none of Iltero's key ids or public keys under another public key or id. | "key `<id>`: Iltero's keys hold its id or its public key under another" |
| The file gives one of Iltero's keys only as Iltero lists it, or that entry revoked. A copy of Iltero's entry changes nothing. | "key `<id>`: an operator trust file may only revoke one of Iltero's keys" |

A key the operator revoked stays `listed_in: iltero`, with `revoked_by_operator` set, and verifies nothing.

### The trust data a stage names

`iltero_schemas.trust.trust_data_digest(iltero_file_digest, operator_file_digest)` gives the digest of the trust data a
tool checked against. With no operator trust file, it is the digest of Iltero's file. With one, it is the digest of the
RFC 8785 canonical JSON of the two files' digests, sorted: `["sha256:<lower>","sha256:<higher>"]`. A stage that loads
the server's bundle names it as its `execution.bundle.trust_data_digest`, and a verification report names the one its
reader holds in its `trust_root`, when a run statement verified. It raises `ValueError` when a digest is not `sha256:`
and 64 lowercase hex digits.

## Run statement

A run statement is what the server that opened a run signs when the run ends: Iltero Platform, or a self-hosted server
whose keys an [operator trust file](#operatorsigningkeys) gives. It names, in the server's words, the records the
server accepted, which run ended and how, what the server held the run to, what each stage of each unit was served,
and what the run left unanswered or refused. It is the one document a verifier reads to know that a server accepted a
record, and the basis of the [trust level](#trust-levels) `policy_enforced`.

A run statement is an [in-toto](https://in-toto.io/) Statement, version 1, signed in a Dead Simple Signing Envelope
(DSSE), version 1. The statement's `predicateType`, `https://iltero.com/statements/run-close/v1`, names the document;
it is never fetched.

- **Model:** `iltero_schemas.models.common.run_statement.RunStatement`
- **Envelope:** `iltero_schemas.statement.envelope`
- **Verify:** `iltero_schemas.statement.verify_run_statement`
- **Compare with a record:** `iltero_schemas.statement.compare_record`

A record package keeps the statement beside it, never inside it, as `run-statement.json`
(`iltero_schemas.statement.RUN_STATEMENT_FILE_NAME`).

### The envelope

Every statement the contract signs uses this envelope (`iltero_schemas.envelope`). The run statement's own module
sets its size cap and refuses with `RunStatementError`, whose `reason` is the envelope's reason code.

The envelope is a JSON object with exactly three fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `payloadType` | string | `application/vnd.in-toto+json` (`PAYLOAD_TYPE`). |
| `payload` | string | The statement's bytes in standard base64 with padding, spelled one way. The bytes are the RFC 8785 canonical JSON of the statement. |
| `signatures` | list | Exactly one object with exactly `keyid`, the signing key's id, and `sig`, the signature in standard base64. |

The key signs the DSSE pre-authentication encoding of the payload type and the payload
(`dsse_signing_input(payload)`): `DSSEv1 <length> <type> <length> <payload>`, each length the byte count in ASCII
decimal, with ES256. The `sig` is the signature in strict ASN.1 DER form (the Distinguished Encoding Rules of Abstract
Syntax Notation One), as in-toto tools write it: one SEQUENCE of two positive INTEGERs, each in its shortest form and
at most 32 bytes, with nothing after it. `raw_signature(der)` reads it as the raw 64 bytes `r‖s` a signature check
takes, and `der_signature(raw)` writes raw bytes back as DER. A signature is accepted in its low-S form only, as
every signature of the contract.

The statement's digest is the SHA-256 of the payload bytes, written `sha256:<hex>`. A reader reads at most 16 MiB of
envelope (`MAX_RUN_STATEMENT_BYTES`). A signer never writes a larger one: `run_statement_payload` and `envelope` refuse
a payload longer than `MAX_RUN_STATEMENT_PAYLOAD_BYTES` (12,582,672 bytes), the largest whose envelope fits the cap at
the longest key id and signature, with `too_large` ("a run statement's payload is at most 12582672 bytes").
`envelope` also refuses a signature in its high-S form.

A signer builds the payload with `iltero_schemas.statement.run_statement_payload(subjects, predicate)`, which gives a
`RunStatementPayload`: the `statement`, its `payload` bytes, its `digest` and the `signing_input` the key signs. It
raises `pydantic.ValidationError` when the two do not make a run statement. The package never signs.

### Fields

Every field is required, nothing else is accepted, and every list is bounded. Fields that may be `null` say so.

| Field | Type | Meaning |
| --- | --- | --- |
| `_type` | string | `https://in-toto.io/Statement/v1`. |
| `subject` | list | The records the server accepted, one per unit that accepted one, sorted by unit, at most 64: each `name`, the unit (a unit name), and `digest`, `{"sha256": "<hex>"}`, the SHA-256 of the record's canonical JSON. |
| `predicateType` | string | `https://iltero.com/statements/run-close/v1`. |
| `predicate` | object | What the server states about the run (`RunClosePredicate`): `run`, `settings`, `settings_digest`, `retention`, `units`, `gaps`, `replaces` and `reissued_at`, below. |

A unit's subject is the record that counts at the unit's latest stage that accepted one
(`UnitStatement.final_record`). A unit that accepted no record has no subject. A record the server refused is never a
subject, since a tool that reads in-toto statements takes every subject as attested; it is listed under `gaps`.

`predicate.run` (`StatementRun`):

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | UUID | The run's id. |
| `server` | string | The server that opened the run, by its host name, as its keys name it. |
| `activity` | string | The run's [activity](#change-types-and-activities), such as `iac_change`. |
| `environment` | string or null | The environment's key: 1 to 50 lower-case letters, digits, `_` and `-`, starting with a letter or a digit. `null` exactly for an `image_build`. |
| `units` | list | Every unit name the Iltero Platform accepted or served for the run, sorted, each once, at most 64: the units of a units file the run declared, whether or not a token named one, and each unit named by a token, a record it kept (accepted or conflicting), a check result it kept, a resource identities document it kept, or a server reply it served. A unit that only a refusal names is never one of the run's units. Empty for a run that held no unit, however it ended. |
| `opened_at`, `ended_at` | timestamp | When the run opened and ended, by the server's clock. |
| `ending` | string | `closed`, by its pipeline, or `abandoned`, before every stage it expects reported. |
| `ending_reason` | string | A reason code: why the run ended. |

A reason code is a short lower-case code, `^[a-z][a-z0-9_]{0,63}$`, such as `completed`.

A declared unit no token named has every stage the run expects under `gaps.stages_never_accepted`. A run that held no
unit, closed or abandoned, accepted no record and names no subject: its statement lists each expected stage once under
`gaps.stages_never_accepted`, with no unit, and the records and uploads it refused.

`predicate.settings` (`RunSettings`), what the server held the run to:

| Field | Type | Meaning |
| --- | --- | --- |
| `bundle_content_digest`, `bundle_tarball_digest` | digest | The assertion bundle it served, by the digest of its content and of its tarball. |
| `scanner_check_mapping_descriptor_digest` | digest or null | The scanner check mapping it served, by the digest of its descriptor; `null` when it served none, whether or not the run requires a scanner. |
| `scanner_pin_digest` | digest or null | The digest of the [scanner pin](02-conformance-vectors.md#the-scanner-pin-digest) it held the run to; `null` when it served none, whether or not the run requires a scanner. |
| `required_assertion_digests` | object | By stage, the digest of the assertions the stage was required to evaluate (`canonical.required_assertion_digest`). It names every expected stage and no other, a stage the server required no assertion of by the digest of the empty set. |
| `excluded_assertions` | list | The assertions the server excluded from the run, sorted by id, each once: `id`; `reason`, `excluded_by_policy`, the environment's policy excluded it; `reason_text_digest`, the digest of the reason the policy gives in its own words, or `null` when it gives none; and `ends_at` (timestamp or null for no end). |
| `expected_stages` | list | The stages the run expects, each once, in the order of the lifecycle. |
| `scanner_requirements` | list | The groups of scanners it requires, in the shape of a stage's [`scanner_requirements`](#change-assurance-record-car). |
| `vulnerability_databases` | list | The vulnerability databases it served the run's scans (`ServedVulnerabilityDatabase`, below), sorted by `tool`, then `database`, each pair once: at most 3. Empty when it served none. Only an `image_build` and an `external_image_scan` name any (see below). |
| `vulnerability_database_age_limit` | object or null | The age limit the vulnerability databases are measured against (`VulnerabilityDatabaseAgeLimit`, below). `null` for an `iac_change`. |
| `enforcement_mode` | string | The enforcement mode of the stages before the deployment. Every stage after it enforces. |
| `checks_enforced_in_advisory_mode` | list | The checks, by assertion id, that stop the pipeline when those stages run in `advisory` mode, set by the environment's policy (the build policy for an image build): sorted, each once, at most 1024. It holds every check the activity always enforces in advisory mode (`enforced_in_advisory_mode`), and no excluded assertion. Empty for an image deploy whose administrator chose none. The statement signs the required assertions of a stage by digest, so the contract cannot refuse a check that is not required at a stage before the deployment: the server checks it when an administrator sets the policy. The record only names the list; a listed check the stage does not evaluate has no effect. "a run's settings name each check enforced in advisory mode once, sorted by id"; "the settings of a run statement of an `<activity>` run list every check the activity always enforces in advisory mode, and `<id>` is missing"; "the settings of a run statement list only checks the run requires, and `<id>` is excluded". |
| `allowed_pipeline_definitions` | list | The [pipeline definitions](#pipeline-definitions) the environment allows a run's job to come from, sorted, each once; an empty list sets no restriction. A run of no environment, an `image_build` or an `external_image_scan`, names none: "a run of no environment names no allowed pipeline definitions". |
| `exceptions_approved_by_the_run_starter` | string or null | What the server did with a served exception whose `approver_and_run_starter` is `same_user` or `could_not_tell`. `recorded`: it serves it, and a verification report flags one the record relies on. `refused`: it serves none, and accepts no external image either whose approver is the run's starter, so a `could_not_tell` approver, whom the server could not link to the run's starter, is dropped too; the requester is not judged, since the person who asks is often the one who runs the change. `null` exactly when the run's activity applies no served exception (an `image_build`); otherwise it is one of the two: "the settings of a run statement of an `<activity>` run say whether exceptions approved by the run's starter are recorded or refused: the run applies served exceptions" and, for a run that applies none, "say nothing of exceptions approved by the run's starter: the run applies no served exception". |
| `scanned_image` | object or null | The image the run was opened to scan (`DeployedImageRef`: `repository` and `digest`). Set exactly for an `external_image_scan` run, `null` for every other run. The scan's record names the image it scanned, and a record that names another image than this one differs from the statement (`another_scanned_image`, below), so the statement never holds for a scan of a substituted image. |
| `policy_digest` | digest | The digest of the environment's policy, which only the server reads. |

What the settings name of vulnerability databases depends on the run's activity
(`Activity.vulnerability_database_settings`):

| Activity | `vulnerability_database_settings` | What the settings name |
| --- | --- | --- |
| `image_build` | `databases_and_age_limit` | The databases the server served the build's plan stage, together with their age limit, set by the server's default or its build policy, since a build is of no environment. Settings that name databases name `scanner_pin_digest` too: the pin the build ran its scans under. |
| `external_image_scan` | `databases_and_age_limit` | As for an `image_build`: a scan of no environment names the databases the server served its plan stage, their age limit and the scanner pin. |
| `image_deploy` | `age_limit_only` | No database: a deploy downloads none. The age limit, set by the server's default or the environment's policy, is the one the pre-deploy stage measures the databases of the accepted build's or scan run's scans against, and `scanner_requirements` are the environment's groups. The databases and the scanner pin are those of the accepted build's scans, which the statement signs in the unit's `accepted_build`, or of the scan run an accepted external image names, which it signs in the unit's `accepted_external_image`. |
| `iac_change` | `reads_no_scan` | No database and no age limit. |

An age limit (`VulnerabilityDatabaseAgeLimit`):

| Field | Type | Meaning |
| --- | --- | --- |
| `days` | integer | How many days old a database may be, from 1 to 30 (`MAX_VULNERABILITY_DATABASE_AGE_LIMIT_DAYS`). A record's stage is compared with this number only. |
| `source` | string | Where the limit came from (`SettingSource`): `server_default`, the server's default; `build_policy`, the server's build policy, only for a run of no environment; or `environment_policy`, the environment's policy, only for a run in an environment. |
| `policy_version` | identifier or null | The id of the policy version that set the limit. `null` exactly when `source` is `server_default`. |

A served database (`ServedVulnerabilityDatabase`):

| Field | Type | Meaning |
| --- | --- | --- |
| `tool` | string | The scanner that matches against it: `grype` or `trivy`. |
| `database` | string | `vulnerability_database` or, for Trivy only, `java_database`: Grype has no Java database. |
| `declared_by` | string | Who chose where the database is downloaded from: `iltero`, or `organization`, the organization the run belongs to, which may choose a mirror. A database downloaded from a mirror names `organization`. |
| `registry` | string | Where the database is downloaded from, as a record's [database](#vulnerability-scans) names it. It holds no `@`, `?` or `#`: no user information, query string or fragment. A `registry` that is not its publisher location's `download_base`, or inside it, is a mirror. |
| `published_at` | string | Where the server saw the publisher publish a database with this `digest`: the `published_at` of one of the publisher locations below for its scanner and role, as written. Neither publisher signs its databases, so this is what the server says it observed, not proof that the publisher made the database. |
| `digest` | digest | The SHA-256 of the database the Iltero CLI checks: for Trivy the database file itself, for Grype the archive it imports. |
| `size_bytes` | integer | The size of that file or archive, in bytes. |
| `schema_version` | identifier | The database's schema version, as the scanner names it. |
| `built` | timestamp | When the database was built, in UTC. |

The publisher locations are written only in `iltero_schemas/scanners/image/DATABASE_PUBLISHERS.json`, loaded as
`iltero_schemas.scanners.image.database_publishers.DATABASE_PUBLISHERS`, and the
[scanner pin digest](02-conformance-vectors.md#the-scanner-pin-digest) covers the file. Each location names:

- `published_at`: where the server reads which database the publisher published, and its digest. For Trivy it is the
  repository; the server resolves the database through the tag of the schema Trivy 0.76 reads, `:2` for `trivy-db`
  and `:1` for `trivy-java-db`. For Grype it is the listing the server reads the archive's digest from.
- `download_base`: where the publisher serves the database itself. For Trivy it is the repository; for Grype it is
  the folder the listing's archive paths are relative to.

| Scanner | Database | `published_at` | `download_base` |
| --- | --- | --- | --- |
| `grype` | `vulnerability_database` | `https://grype.anchore.io/databases/v6/latest.json` | `https://grype.anchore.io/databases/v6/` |
| `trivy` | `vulnerability_database` | `docker.io/aquasec/trivy-db`, `ghcr.io/aquasecurity/trivy-db`, `public.ecr.aws/aquasecurity/trivy-db` | The same as `published_at` |
| `trivy` | `java_database` | `docker.io/aquasec/trivy-java-db`, `ghcr.io/aquasecurity/trivy-java-db`, `public.ecr.aws/aquasecurity/trivy-java-db` | The same as `published_at` |

Every address is compared exactly, as written: another spelling of the same place, such as `index.docker.io` or
`registry-1.docker.io` for `docker.io`, is another address. A database is downloaded from its publisher
(`from_the_publisher`) when its `registry` is the location's `download_base`, or, for a base that ends in `/`, an
address inside it. Downloaded from anywhere else, such as `mirror.gcr.io`, it is from a mirror, which only the
organization declares.

The file names each scanner and database of `DATABASES_OF` and no other ("the database publishers file names each
scanner's databases, and no other"), each location by its `download_base` and `published_at` ("the database publishers
file names each location of `<tool>`'s `<role>` by its download_base and published_at"), at least one for each, sorted
by `published_at`, each once ("the database publishers file names the locations of `<tool>`'s `<role>` sorted, each
once").

A database a record names is a served one when a served entry of its scanner and role has the same `registry`,
`digest`, `size_bytes`, `schema_version` and `built`, `built` compared as the same instant.

The policy's own words stay in the policy, which `policy_digest` covers. `reason_text_digest` is
`iltero_schemas.canonical.digest_of(text)`: the SHA-256 of the RFC 8785 canonical JSON of the text as a JSON string,
written `sha256:<hex>`. It shows which text the policy gave to someone who holds it, but does not hide a short or
predictable text: anyone can compute the digest of a guess and compare.

`predicate.settings_digest` is the digest of `settings`. `predicate.retention` (`Retention`) says how long the run's
records are kept:

| Field | Type | Meaning |
| --- | --- | --- |
| `floor_days` | integer | The shortest time in days, at least 1, fixed when the run opened. |
| `citation` | text | The rule that sets `floor_days`. |
| `extension_days` | integer | The days the environment's policy adds when the run ends, at least 0; `0` when it adds none. |
| `extension_citation` | text or null | The rule that adds `extension_days`; `null` exactly when `extension_days` is `0`. |
| `ends_at` | timestamp | When the records may be deleted: exactly `floor_days` plus `extension_days` whole days of 24 hours after `run.ended_at`, to the nanosecond. |

Each `predicate.units` entry (`UnitStatement`), one per unit of the run, in the order of `run.units`:

| Field | Type | Meaning |
| --- | --- | --- |
| `unit` | unit name | The unit. |
| `stages` | list | Each stage of the unit the run expects, at most once, in the order of the lifecycle (`StageStatement`, below). |
| `accepted_build` | object or null | For an `image_deploy`, the build the server accepted for the environment, in the shape of a record's [`change.build`](#the-image_deploy-body); `null` when it accepted no build for the unit, which a record of the deploy names as `null` too, and for every other activity. |
| `accepted_external_image` | object or null | For an `image_deploy`, the external image the environment accepted by its digest, in the shape of a record's `change.accepted_external_image` ([Accepted external image](#accepted-external-image)); `null` when it accepted none for the unit, which a record of the deploy names as `null` too, and for every other activity. Never beside an `accepted_build`. |

Each `stages` entry (`StageStatement`):

| Field | Type | Meaning |
| --- | --- | --- |
| `stage` | stage | The stage. |
| `ci_job` | object | The CI job the server verified held the stage's token: `commit`, `ci_provider`, `ci_instance`, `repository_id`, `ci_run_id`, `ci_run_attempt`, `repository`, `pipeline_definition`, `job_definition` and `job_definition_admitted_by_protected_tag`, as in a verified source, with the `ci_job_id` (`null` when the CI system's identity names no job, as some CI instances send none). A `job_definition_admitted_by_protected_tag` is an entry of the run's `allowed_pipeline_definitions`: "a stage's CI job is admitted by a protected tag only by an entry of the run's allowed pipeline definitions". |
| `reply` | object or null | The server reply the server issued the stage: its `digest` and `issued_at` (see below). `null` when it issued none. |
| `token_issued_at` | timestamp | When the stage's token was issued. |
| `served_parts` | object | The digest of each part the server served the stage that a record keeps a copy of (`ServedPartDigests`): `approvals`, `commit_review`, `served_exceptions` and `apply_job_details`, each `null` for a part it did not serve the stage (see below). |
| `accepted_records` | list | The records the stage accepted, each once, at most 64: `digest`; `counts`, whether it is the one that counts; and `contract_version`, the version of the contract the server had installed when it accepted the record, whose rules the record passed. It is the server's contract, never the version the record names for itself (`compiler.contract_version`). Exactly one counts when any is listed. |
| `conflicting_uploads` | list | The digests of the uploads that conflicted with the one that counts, sorted, each once, none of them accepted. |

Which server reply a stage names depends on how its activity binds the stage's reference time
(`server_reference_times`):

- At a stage bound to `reply_issued_at`, the pre-deploy stage of an `iac_change` and of an `image_deploy`: the server reply
  issued at the reference time of the record that counts.
- At any other stage: the latest server reply issued to the token of the record that counts, no later than the
  server accepted that record.
- At a stage with a token but no accepted record: the latest server reply issued to its latest token, or `null` when
  none was.

`served_parts` are the parts of that same server reply.

The digest of a served part is `iltero_schemas.statement.served_part_digest(part)`: the digest of the RFC 8785
canonical JSON of the part as the record keeps it, a stage's list of `approvals` or its `commit_review`. A stage's
served exceptions are named by the digest of their copy, the record's `served_exceptions.digest`. The apply job's details
are named by `apply_job_details_digest(details)`, the digest of the apply job's details as the pre-deploy
stage keeps it under `apply_job_details`. `kept_served_parts(stage)` gives the same digests from a stage of a
record; a stage that keeps a marker or `null` in place of a part keeps no copy of it. An empty list of served
exceptions is served, so it has a
digest: at the stage its activity applies served exceptions at (`stage_that_applies_served_exceptions`),
`served_exceptions` is the `served_part_digest` of the whole served exceptions document, and `null` at every other
stage.

`predicate.gaps` (`Gaps`), what the run left undone or refused:

| Field | Type | Meaning |
| --- | --- | --- |
| `unanswered_results` | list | Each required assertion of a stage that accepted a record that the record that counts there holds no evaluation of, for any subject: `unit`, `stage` and `assertion`. An evaluation of any status, `not_evaluated` included, answers it. |
| `stages_never_accepted` | list | Each expected stage of each unit that accepted no record: `unit` and `stage`. For a run that held no unit, each expected stage once, with `unit` `null`; `unit` is never `null` otherwise. |
| `documents_never_accepted` | list | Each document other than the record that a stage which accepted a record was to send beside it, and that the server never accepted (`DocumentNeverAccepted`): `unit`, `stage`, `document`, `evidence_ref`, `reason` and `received_digest`, below. |
| `refused_records` | list | Each record the server read and refused: `unit`, below; `stage`, of the token it came with; `digest`, of its canonical JSON; `reason`, a reason code; and `contract_version`, the version of the contract the server had installed when it refused it, never the record's own. `unit` is the unit the record's token named. When the token named none, as in an `image_build` or `image_deploy` run, it is the unit the record names for itself if `run.units` holds it, and `null` otherwise. |
| `refused_uploads` | list | Each upload refused before it was read as a record: `unit`, the unit its token named, `null` when the token named none; `stage`; `digest`, of the bytes received; and `reason`, a reason code. |
| `upload_budget_exceeded` | object or null | The upload that exceeded the run's upload budget, the most uploads the server takes for one run before it refuses the rest (`UploadBudgetExceeded`): `stage`, an expected stage; `unit`, the unit its token named, `null` when the token named none; `received_at`, when the server received it, by the server's clock, no earlier than `run.opened_at` and no later than `run.ended_at`; and `received_digest`, the digest of the bytes received. `null` when no upload exceeded the budget. |

`documents_never_accepted` is the server's statement of what it did not accept; a reader that holds the files a
record kept checks those documents itself. Each entry is one document, never one name: two scanner reports a stage
never had accepted are two entries.

| Field | Type | Meaning |
| --- | --- | --- |
| `unit`, `stage` | unit name, stage | The unit and the stage that was to send the document. |
| `document` | string | The [document name](#change-types-and-activities): a required document of the stage other than the record (`required_documents`), or one its activity may send beside them (`documents_a_stage_may_send`). |
| `evidence_ref` | identifier or null | The `ref_id` of the entry of the record's evidence register the record names the document by (`named_documents`); `null` exactly for a required document, which the record names no entry for. |
| `reason` | string | `not_received`: the server kept no copy of it; once the run's upload budget was exceeded (`upload_budget_exceeded`, below), this includes a document refused for the budget. `refused`: the server refused it. |
| `received_digest` | digest or null | The digest of the bytes received, exactly when `reason` is `refused`: of the last copy refused, when it refused more than one. `null` for `not_received`. |

An entry names the document by its register entry, not by its digest: the `ref_id` is unique within the record, while
two entries may hold the same bytes, and the entry already gives the digest the record names. A record never accepted
is a stage never accepted or a refused record, never a document. A stage that accepted no record is a stage never
accepted, whatever documents it was to send. A document the server refused and later accepted is not listed.

When `upload_budget_exceeded` is set, that upload and every later upload of the run were refused, and none of them is
listed: after it, `refused_records` and `refused_uploads` may be incomplete. `stages_never_accepted`,
`documents_never_accepted` and `unanswered_results` stay complete. No refused record or refused upload names
`upload_budget_exceeded` as its reason. When `upload_budget_exceeded` is `null`, `refused_records` and
`refused_uploads` name every record and upload the server refused. The two lists together hold at most `MAX_REFUSALS`
entries: a server's upload budget for one run must allow no more.

A unit that only a refusal names is never one of the run's units. A refused record names the unit its token named;
when the token named none, as in an `image_build` or `image_deploy` run (`upload_tokens_name_a_unit`), the record's own
unit if `run.units` holds it, and otherwise none.

Each list names each entry once, sorted by unit (an entry with no unit first), then stage in the order of the
lifecycle, then assertion id, document and its evidence register entry (a required document's first), or digest. The
server takes an upload of a record it already accepted as that
record again, never as a refusal.

`predicate.replaces` (`RunStatementReplacement`) names the statement a [re-issued run statement](#a-re-issued-run-statement)
replaces, and `predicate.reissued_at` when the server re-issued it, by the server's clock. Both are `null` in a
statement that replaces none.

| Field | Type | Meaning |
| --- | --- | --- |
| `digest` | digest | The digest of the statement it replaces, the SHA-256 of that statement's payload. |
| `key_id` | string | The id of the key that signed the statement it replaces. |
| `reason` | string | Why the server re-issued it: `signing_key_revoked`, the only value, when the key that signed the statement it replaces was revoked. |

The model refuses a statement that breaks any of these rules:

| Rule | Refused with |
| --- | --- |
| `reissued_at` is set exactly when `replaces` is. | "a run statement names its re-issue time exactly when it replaces another" |
| The run's units are sorted, each once. | "a run statement names the run's units sorted, each once" |
| The run ends no earlier than it opened. | "a run ends no earlier than it opened" |
| Excluded assertions are sorted by id, each once. | "a run's settings name each excluded assertion once, sorted by id" |
| Expected stages are in the order of the lifecycle, each once. | "a run's settings name each expected stage once, in the order of the lifecycle" |
| Required assertions are named for every expected stage, and for no other. | "a run's settings name the required assertions of every expected stage, and of no other" |
| Vulnerability databases are sorted by `tool`, then `database`, each pair once. | "a run's settings name each scanner's database of each role once, sorted by scanner and role" |
| A served database is one its scanner matches against. | "a served database is one its scanner matches against: Grype has no Java database" |
| A served database's `registry` holds no `@`, `?` or `#`. | "a database's registry address names no user information, query string or fragment: it holds no @, ? or #" |
| A served database's `published_at` is the `published_at` of a publisher location of its scanner and role, as written. | "a served database names where the server saw its publisher publish it: one of the publisher locations this contract lists for its scanner and role, as written" |
| A served database downloaded from a mirror names `declared_by: organization`. | "a served database downloaded from anywhere but its publisher's download location is from a mirror the organization declared: declared_by is organization" |
| An age limit names `policy_version` exactly when a policy set it. | "a vulnerability database age limit names its policy version exactly when a policy set it, not the server's default" |
| An age limit's `source` is `build_policy` only for a run of no environment, and `environment_policy` only for a run in an environment. | "a run's database age limit is set by the server's default, by the build policy for a run of no environment, or by the environment's policy" |
| The settings of an `image_build` run name vulnerability databases exactly when they name an age limit. | "the settings of a run statement of an `<activity>` run name the vulnerability databases its scans are measured against exactly when they name the age limit they are measured with" |
| The settings of an `image_build` run that name vulnerability databases name `scanner_pin_digest` too. | "the settings of a run statement of an `<activity>` run that name vulnerability databases name the scanner pin too" |
| The settings of an `image_deploy` or `iac_change` run name no vulnerability database. | "the settings of a run statement of an `<activity>` run name no vulnerability database: the run downloads none" |
| The settings of an `iac_change` run name no age limit. | "the settings of a run statement of an `<activity>` run name no vulnerability database age limit: the run reads no vulnerability scan" |
| A stage names each accepted record once. | "a stage names each accepted record once" |
| Of the records a stage accepted, exactly one counts. | "of the records a stage accepted, exactly one counts" |
| Conflicting uploads are sorted, each once, and none was accepted. | "a stage names its conflicting uploads sorted, each once, and none it accepted" |
| A unit's stages are in the order of the lifecycle, each once. | "a unit names each of its stages once, in the order of the lifecycle" |
| Each gap list is sorted, each entry once. | "`<list>` names each entry once, sorted by unit, then stage in the order of the lifecycle, then assertion id, document and its evidence register entry, or digest" |
| A document never accepted names a digest exactly when it was refused. | "a document never accepted names the digest of the bytes received exactly when the server refused it" |
| A retention names the rule that extends it exactly when it is extended. | "a retention names the rule that extends it exactly when extension_days is not 0" |
| The records are kept until `floor_days` plus `extension_days` whole days after the run ended. | "a run's records are kept until floor_days and extension_days whole days after the run ended" |
| `settings_digest` is the digest of `settings`. | "settings_digest is the digest of the run's settings" |
| `units` names every unit of the run once, in the order of `run.units`. | "a run statement names every unit of the run once, in the order of run.units" |
| A unit names an accepted build only when the run is an `image_deploy`. | "a unit names an accepted build only when the run is an image deploy" |
| A unit names an accepted external image only when the run is an `image_deploy`. | "a unit names an accepted external image only when the run is an image deploy" |
| A unit names an accepted build or an accepted external image, never both. | "a unit names an accepted build or an accepted external image, never both" |
| A unit's accepted external image was approved no later than the run opened (`run.opened_at`), and expires after it. | "a unit's accepted external image was approved no later than the run opened, and expires after it" |
| A unit's accepted external image names a scan run scanned no later than the run opened (`run.opened_at`); a scan made at that very time counts. | "a unit's accepted external image names a scan run scanned no later than the run opened" |
| When the settings refuse an approval by the run's starter, a unit's accepted external image is approved by neither the run's starter nor someone the server could not tell from them. | "the settings of a run statement refuse an approval by the run's starter, so a unit's accepted external image is approved by neither the run's starter nor someone the server could not tell from them" |
| The run names an environment exactly when its activity changes something in one. | "a run names an environment exactly when its activity changes something in one" |
| The settings name `scanned_image` exactly when the run is an `external_image_scan`. | "the settings of a run statement of an external_image_scan run name the image the run was opened to scan"; for any other run, "the settings of a run statement of an `<activity>` run name no scanned image: the run scans no image" |
| The settings' `scanner_requirements` name only scanners of the run's activity (`scanner_tools` of its [activity](#change-types-and-activities)). | "the scanner requirements of the settings of a run statement of an iac_change run may name only scanners of its activity: checkov, trivy" |
| A unit's stages are stages the run expects. | "a unit's stages are stages the run expects" |
| Every gap, and the upload that exceeded the upload budget, names a stage the run expects and a unit of the run; a refused record, a refused upload, the upload that exceeded the budget and a stage never accepted of a run that held no unit may name no unit. | "a run statement's gaps name units of the run and stages it expects only" |
| `refused_records` and `refused_uploads` together list at most `MAX_REFUSALS` entries. | "a run statement lists at most 16384 refused records and refused uploads together" |
| In a run whose activity's upload tokens name a unit (`upload_tokens_name_a_unit`), every refused record names one. | "every upload token of an `<activity>` run names a unit, so every record the server refused names one" |
| No refused record or refused upload names the reason `upload_budget_exceeded`. | "no refused record or refused upload names the reason upload_budget_exceeded: the run statement names the upload that exceeded the run's upload budget in upload_budget_exceeded" |
| The upload that exceeded the upload budget was received between `run.opened_at` and `run.ended_at`. | "the server received the upload that exceeded the run's upload budget no earlier than the run opened and no later than it ended" |
| `stages_never_accepted` is exactly the expected stages of each unit that accepted no record, and for a run that holds no unit each expected stage once with no unit. | "stages_never_accepted names exactly the expected stages of each unit that accepted no record, and for a run that holds no unit each expected stage once with no unit" |
| `unanswered_results` names stages that accepted a record only. | "unanswered_results names results of stages that accepted a record only" |
| `documents_never_accepted` names stages that accepted a record only. | "documents_never_accepted names documents of stages that accepted a record only" |
| `documents_never_accepted` names only documents other than the record that the activity sends at the stage. | "documents_never_accepted names only documents other than the record that the run's activity sends at the stage; a record never accepted is a stage never accepted or a refused record" |
| A document never accepted names its register entry exactly when it is not a required document. | "a document never accepted names its evidence register entry exactly when the record names it beside the stage's required documents" |
| No refused record or upload is a record a stage accepted or an upload that conflicted. | "an upload the server refused is never a record it accepted or one that conflicted" |
| Subjects are sorted by unit, each once. | "a run statement names each subject once, sorted by unit" |
| The subjects are the record that counts at each unit's latest stage that accepted one. | "a run statement's subjects are the record that counts at each unit's latest stage that accepted one, and no other" |

Bounds: at most 64 units (`MAX_UNITS`), 64 uploads per stage (`MAX_UPLOADS_PER_STAGE`), as many refused records and
refused uploads together as every stage of every unit at that limit (`MAX_REFUSALS`, 16384), and as many
documents never accepted as every unit's
record has evidence register entries (`MAX_EVIDENCE_REFS`). The gap models are in `iltero_schemas.models.common.run_statement_gaps`.

### Verifying a run statement

`iltero_schemas.statement.verify_run_statement(data, keys, signature_check)` reads the envelope `data` and verifies it
against the trust set `keys` (`SIGNING_KEYS`, or [`trusted_keys`](#combining-the-operators-keys-with-ilteros) with an
operator's file). `signature_check` is the reader's ES256 check, as for [kept served
bundles](#checking-the-kept-served-bundles): this package holds no cryptography. It checks, in this order, and raises
`RunStatementError` for the first rule that fails, its `reason` a code and its message a sentence:

1. the envelope, read strictly;
2. the key the signature names, taken from the trust set for the `run_statement` purpose only;
3. the key is not revoked (a retired key still verifies what it signed);
4. the signature verifies with the key, over the signing input;
5. only then, the payload: a run statement, read strictly, whose bytes are exactly its canonical JSON, so no two
   readers read different content (`read_run_statement(payload)` reads one without verifying it);
6. the run's `server` is the server the key belongs to;
7. for a statement that replaces none, the run ended while the key was valid: no earlier than its `valid_from` and,
   for a retired key, no later than its `retired_at`. A signature carries no trusted time, so this check is one of
   consistency only. A [re-issued statement](#a-re-issued-run-statement) is checked against `reissued_at` instead.

It returns a `VerifiedRunStatement`: the `statement`, its `payload` bytes, its `digest` and the `key` of the trust set
that signed it, a `TrustedKey` with `listed_in` when the set came from `trusted_keys`. Whether the statement is the one
of a given record is [`compare_record`](#comparing-a-record-with-its-run-statement).

The reason codes fall in two groups (`iltero_schemas.statement.reasons`). `NOT_A_RUN_STATEMENT`: the bytes are not a
run statement. A verifier stops on these and writes no report.

| Reason | Message |
| --- | --- |
| `too_large` | "a run statement is at most 16777216 bytes" |
| `not_json` | The strict reader's message, such as "a run statement names each key once" |
| `not_an_envelope` | "a run statement is an envelope with exactly payloadType, payload and signatures", "a run statement's signatures are a list of objects with exactly keyid and sig" or "a run statement's signature names its key by a keyid" |
| `another_payload_type` | "a run statement's payloadType is application/vnd.in-toto+json" |
| `payload_not_base64` | "the envelope's payload is standard base64, with padding, spelled one way" |
| `payload_not_a_run_statement` | "the envelope's payload is not a run statement this contract reads", for any failure while reading the payload, such as a refused rule or a lone surrogate |
| `payload_not_canonical` | "the envelope's payload is not the canonical JSON (RFC 8785) of its statement" |

`RUN_STATEMENT_DOES_NOT_HOLD`: the bytes are a signed envelope that cannot be relied on. A verification report lists
the reason as the statement's one problem.

| Reason | Message |
| --- | --- |
| `not_exactly_one_signature` | "a run statement carries exactly one signature" |
| `signature_invalid` | "the run statement's signature does not verify with its key", "the envelope's signature is standard base64, with padding, spelled one way", or a DER or low-S refusal, such as "a DER signature's INTEGER is written in its shortest form" |
| `key_not_trusted` | "the run statement's key is not one the trust set holds" |
| `key_of_another_purpose` | "the run statement's key is trusted for another purpose than run statements" |
| `key_revoked` | "the run statement's key is revoked, so nothing it signed is trusted; a re-issued statement may exist for this run" |
| `key_of_another_server` | "the run statement's key belongs to another server than the one that opened the run" |
| `key_not_valid_at_the_run_end` | "the run statement says the run ended before its key's status began or after its key was retired" |

The group also holds the eight refusals of a [re-issued statement](#a-re-issued-run-statement).

### A re-issued run statement

A server re-issues a run statement when the key that signed it is revoked. A revoked key's signatures never verify
again, so without a re-issue the run would keep no statement a verifier accepts. The re-issue holds the same subjects
and the same predicate as the statement it replaces, adds `replaces` and `reissued_at`, and is signed with another key
of the same server.

`verify_run_statement` checks a re-issue against `reissued_at`, the time the server says it re-issued it, in place of
the run's end, so a later key may sign for an earlier run. A re-issue is accepted only when the key of the statement
it replaces is revoked, and it names when it was re-issued. Without the statement it replaces, a verifier does not
check that the key it names signed a statement for this run. A chain of re-issues still verifies: when the key that
re-issued a statement is in turn revoked, a third key re-issues the re-issue, and each link names a revoked key.

After the checks every statement passes (steps 1 to 6 of [Verifying a run statement](#verifying-a-run-statement)), it
checks, in this order, and refuses with the first that fails:

| Reason | Rule | Message |
| --- | --- | --- |
| `issued_before_the_run_ended` | `reissued_at` is no earlier than `run.ended_at`. | "the re-issued run statement says it was issued before its run ended" |
| `key_not_valid_at_the_reissue` | `reissued_at` is no earlier than the key's `valid_from` and, for a retired key, no later than its `retired_at`. | "the re-issued run statement says it was issued before its key's status began or after its key was retired" |
| `reissued_by_the_replaced_key` | `replaces.key_id` is not the key that signed the re-issue. | "the re-issued run statement is signed with the key of the statement it replaces" |
| `replaced_key_not_trusted` | The trust set holds `replaces.key_id`. | "the key of the run statement it replaces is not one the trust set holds" |
| `replaced_key_of_another_purpose` | That key is of the `run_statement` purpose. | "the key of the run statement it replaces is trusted for another purpose than run statements" |
| `replaced_key_of_another_server` | That key belongs to the server of the key that signed the re-issue. | "the key of the run statement it replaces belongs to another server" |
| `replaced_key_not_revoked` | That key is revoked. | "the key of the run statement it replaces is not revoked, so that statement still stands" |
| `replaced_key_retired_before_the_run_ended` | The run ended no later than that key's `retired_at` or, for a key revoked without being retired, its `revoked_at`. | "the key of the run statement it replaces was retired or revoked before the run ended" |
| `reissued_before_the_revocation` | `reissued_at` is no earlier than that key's `revoked_at`. A revoked key without a `revoked_at` is refused the same way. | "the re-issued run statement says it was issued before the key it replaces was revoked" |

Every time compared is the server's own word: a signature carries no trusted time.

A re-issue keeps the subjects and the predicate of the statement it replaces: a server's rule.
`iltero_schemas.statement.reissue_differences(replaced_envelope, reissued)` lists every way the statement `reissued`
is not the statement in the envelope `replaced_envelope` re-issued, in this order, each a `ReissueDifference` with a
`reason` and a sentence (`REISSUE_DIFFERENCES`). It reads the envelope as a run statement's envelope and checks no
signature:

| Reason | Message |
| --- | --- |
| `replaced_digest_differs` | "the run statement given is not the one the re-issued run statement replaces: its digest differs" |
| `replaced_key_differs` | "the run statement given was signed with another key than the one the re-issued run statement names", when the envelope's `keyid` is not `replaces.key_id` |
| `reissued_before_the_statement_it_replaces` | "the re-issued run statement says it was issued before the statement it replaces", when the statement given is itself a re-issue whose `reissued_at` is later |
| `subjects_differ` | "the re-issued run statement names other subjects than the one it replaces" |
| `predicate_differs` | "the re-issued run statement's predicate field `<field>` differs from the statement it replaces", once for each field of the predicate but `replaces` and `reissued_at` that differs, in the predicate's order |

The list is empty for a faithful re-issue, and the statement replaced may itself be a re-issue. It raises
`RunStatementError` with an envelope reason, `payload_not_a_run_statement` or `payload_not_canonical` when
`replaced_envelope` is not a run statement's envelope, and `ValueError` when `reissued` replaces none. The server's
signer runs it before it signs a re-issue. A reader that holds the statement a re-issue replaces can run it; a
verification report does not.

### Comparing a record with its run statement

`iltero_schemas.statement.compare_record(car, verified, keys, files, unpackaged_paths=None)` compares a record with a
statement `verify_run_statement` verified against the trust set `keys`, reading the files its stages kept from `files`
(`KeptFiles`): the evaluation inputs (`KeptFiles.inputs`) and the exceptions the server served
(`KeptFiles.served_exceptions`). It computes the record's digest
itself: of the record's canonical JSON, or, for a packaged record given with its `unpackaged_paths`, of the record it
was [packaged](#a-packaged-record) from. It never raises for a difference, and returns a `RecordComparison`. It raises
`PackagedRecordError` when the `unpackaged_paths` given do not rebuild the record it was packaged from.

| Field | Meaning |
| --- | --- |
| `record_digest` | The digest compared. |
| `listed_as` | How the statement lists that digest (`RecordListing`, below). |
| `replaced_by` | The record that replaced it: the subject, for a counting record that is not the subject; the stage's counting record, for an earlier copy; `null` otherwise. |
| `differences` | Every way the record says what the statement does not, as `StatementDifference` items: a `reason` code and a sentence. |
| `notes` | What the comparison says that is not a difference (`RECORD_NOTES`). |
| `not_compared` | Each part of a stage the comparison could not make, as `stage` and `part`: one the server signed that the record keeps no copy of (it keeps a marker or nothing), or `ci_job_of_the_evaluation_inputs` when a kept evaluation input of the stage is not given or cannot be read. |

| `listed_as` | The statement lists the record as |
| --- | --- |
| `subject` | Its unit's subject. |
| `counting_record` | The record that counts at a stage, a later record being the subject. |
| `earlier_copy` | A record a stage accepted that a later record replaced. The note `record_not_the_one_that_counts` says so: "a later record replaced this one at its stage". |
| `conflicting_upload` | An upload that conflicted with the record that counts. |
| `refused` | A refused record or upload. |
| `not_listed` | Nothing. |

A statement that names the upload that exceeded the run's upload budget adds a note, never changing how the record is
listed: the note `record_exceeded_the_upload_budget`, "this record's upload is the one that exceeded the run's upload
budget", for the record whose digest is its `received_digest`; and the note
`record_may_have_been_refused_for_the_upload_budget`, "the run exceeded its upload budget and the server refused every
later upload without listing it, so this record may have been refused for the budget", for any other record listed as
`not_listed`. A record of an image deploy that names an accepted external image has the note
`external_image_accepted_by_its_digest`, "the deployed image was accepted by its digest in place of an accepted
build, and no scan of it can be read", when the statement signs the record's acceptance too; one whose acceptance names
a scan run has the note `external_image_scanned` instead (see [Accepted external image](#accepted-external-image)).
`RECORD_NOTES` holds the five notes.

The first three list the record as accepted (`ACCEPTED_LISTINGS`). `compare_record` lists the differences in this
order; `RECORD_DIFFERENCES` is the set of their codes:

| Order | Reason | Sentence |
| --- | --- | --- |
| 1 | `another_run` | "the run statement is the statement of another run". Listed alone, since nothing else of the statement applies. |
| 2 | `run_not_opened_by_the_server` | "the record says the server did not open its run" |
| 3 | `another_unit` | "the record's unit is not a unit of the run statement". Left out for a record the statement lists as refused, whose unit need not be one of the run's. |
| 3 | `another_activity` | "the record's activity is not the run's" |
| 3 | `another_environment` | "the record's environment is not the run's" |
| 4 | `record_refused_by_the_server` | "the run statement lists this record as refused" |
| 4 | `record_is_a_conflicting_upload` | "the run statement lists this record as an upload that conflicted with the record that counts" |
| 4 | `record_not_listed` | "the run statement does not list this record" |
| 5 | `expected_stages_differ` | "the record's expected stages are not the run's" |
| 5 | `allowed_pipeline_definitions_differ` | "the pipeline definitions the record's environment allows are not those of the run's settings": the record's `subject.environment.allowed_pipeline_definitions` against the settings', for a record of an environment. The unknown marker a record of a run the tool opened holds is never the settings' list. |
| 6 | `stage_not_listed` | "the run statement lists no `<stage>` stage for this unit" |
| 6 | `served_part_differs` | "the `<stage>` stage's copy of its `<part>` is not the one the run statement signs", the part's name with spaces, such as "its served exceptions" or "its apply job details", also for a part the server signed `null` for that the record keeps a copy of |
| 6 | `ci_job_differs` | "the record's commit is not the one the CI job of the `<stage>` stage was verified for", then, when the record names a repository, "the record's repository is not the one the CI job of the `<stage>` stage ran in" |
| 6 | `verified_source_differs` | "the `<stage>` stage's evaluation input names another CI job identity than the one the run statement signs for that stage": an evaluation input the stage kept whose `verified_source` differs from the stage's signed `ci_job` in any field a verified source has (CI system, instance, repository id and name, run, attempt, commit, `pipeline_definition`, `job_definition` or `job_definition_admitted_by_protected_tag`). Listed once per stage. An input that is not kept or cannot be read is left to the [kept-input check](#checking-the-kept-evaluation-inputs). |
| 6 | `required_assertions_differ` | "the assertions the `<stage>` stage was required to evaluate are not those of the run's settings" |
| 6 | `required_results_left_out_not_listed` | "the `<stage>` stage left out required assertions that the run statement does not list as unanswered": the stage's `coverage.assertions_required.value` less the number of assertions its `coverage.subjects_per_assertion` names is more than the `unanswered_results` of the unit at that stage, counting only assertions the stage holds no evaluation of: an assertion the stage evaluated, with any status, answers itself, so listing it does not stand for one left out. The record names how many required assertions it left out, not which; their ids are only in the stage's kept assertion index, which this comparison does not read. Not compared at a stage where the statement lists the record as an earlier copy, since the record that counts there answers for it. |
| 6 | `reference_time_differs` | "the `<stage>` stage's reference time is not the time the run statement signs for its server time": a reference time from the server, against the signed time the stage's activity binds it to (below); a stage bound to `reply_issued_at` that was issued no reply differs |
| 6 | `bundle_differs` | "the `<stage>` stage loaded another bundle than the one the run's settings name" |
| 6 | `bundle_of_another_server` | "the `<stage>` stage loaded a bundle signed by a key that is not one of the server that opened the run": its `key_id` names no key of the trust set, or a key of another server than the run's |
| 6 | `enforcement_mode_differs` | "the `<stage>` stage ran in another enforcement mode than the run's settings", at the `plan` and `pre_deploy` stages only |
| 6 | `checks_enforced_in_advisory_mode_differ` | "the `<stage>` stage was held to other checks enforced in advisory mode than the run's settings list", at the `plan` and `pre_deploy` stages only |
| 6 | `scanner_check_mapping_differs` | "the `<stage>` stage applied another served scanner check mapping than the run's settings" |
| 6 | `scanner_requirements_differ` | "the `<stage>` stage names other scanner groups than the run's settings" |
| 6 | `vulnerability_database_differs` | "the `<stage>` stage names a `<scanner>` `<database>` whose `<part>` differs from the one in `<source>`", one for each database the stage's scans matched against that is none of the served entries of its scanner and role: the scanner `Trivy` or `Grype`, the database `vulnerability database` or `Java database`, and the first part that differs from the first such entry, in the order `registry`, `digest`, `size`, `schema version`, `build time`. Build times are compared as instants, so another spelling of the same instant is no difference; a build time the record could not state differs. When no entry of that scanner and role is served: "the `<stage>` stage names a `<scanner>` `<database>` that is not in `<source>`" |
| 6 | `vulnerability_database_age_limit_differs` | "the `<stage>` stage measured its vulnerability databases with another age limit than the run's settings" |
| 6 | `scanner_pin_differs` | "the `<stage>` stage's scans ran under another scanner pin than `<source>`" |
| 6 | `scanner_report_written_before_token_issued` | "A scanner report of a tracked stage was written before the run's token was issued, allowing 300 seconds for the runner's clock: run the scan again in this stage." At the `plan` stage of an `image_build` only: a scan's `report_time` more than 300 seconds (`RUNNER_CLOCK_ALLOWANCE_SECONDS`) before the stage's `token_issued_at`, compared to the nanosecond in UTC. The statement does not sign when the token expires, so the later bound is the end of the run (`scanner_report_written_after_run_ended`). |
| 6 | `scanner_report_written_after_run_ended` | "A scanner report of a tracked stage was written after the run ended, allowing 300 seconds for the runner's clock, so it cannot be a report of this run's stage." At the `plan` stage of an `image_build` only: a scan's `report_time` more than 300 seconds (`RUNNER_CLOCK_ALLOWANCE_SECONDS`) after the statement's `run.ended_at`, compared to the nanosecond in UTC. |
| 6 | `exception_the_settings_refuse_served` | "the run's settings refuse an exception approved by the person who started the run, or by someone the server could not tell apart from them, but the `<stage>` stage's kept copy of its served exceptions holds one": the settings say `refused`, and the stage's kept copy of its served exceptions holds an exception whose `approver_and_run_starter` is `same_user` or `could_not_tell`, relied on or not. A copy that is not kept or does not hold is left to `kept_exceptions_do_not_hold`. |
| 6 | `reply_issued_before_token_issued` | "the run statement says the server issued the `<stage>` stage its reply before it issued the stage's token": the stage's `reply.issued_at` is before its `token_issued_at`, which the server never signs, since the Iltero CLI asks for a stage's reply with its token |
| 7 | `another_build` | "the record's build is not the one the server accepted", for an `image_deploy` |
| 7 | `another_external_image` | "the record's accepted external image is not the one the server accepted", for an `image_deploy` |
| 7 | `another_scanned_image` | "the record's scanned image is not the one the run was opened to scan", for an `external_image_scan`: its `image` is not the settings' `scanned_image` |

The step 6 differences are listed for each stage of the record, in the order of the lifecycle, and in the order shown
within a stage. A `served_part_differs` difference is a `ServedPartDiffers`, which also names its `stage` and `part`.

`scanner_requirements_differ`, `vulnerability_database_differs`, `vulnerability_database_age_limit_differs` and
`scanner_pin_differs` compare what a stage says it was held to for its scanners (`Activity.stated_scan_settings`, see
[Change types and activities](#change-types-and-activities)) with what the statement signs. Scanner groups and the
age limit are compared with the run's settings. Databases and the scanner pin are compared with `<source>`: "the
run's settings", or, for a unit that names the build the server accepted, "the accepted build", or the external image it
accepted, "the scan run of the accepted external image", whose cited scans' databases (`served_by_accepted_scans`) and
`scanner_pin_digest` the statement signs in the unit's `accepted_build` or in the `scan` of its
`accepted_external_image`.
The pin in an image deploy's settings is not compared. A stage that states nothing is not compared:

| Activity | Stage | Compared |
| --- | --- | --- |
| `iac_change` | `plan` | Its scanner groups, with the settings; none when the stage names no scanners. |
| `image_build` | `plan` | Its scanner groups, with the settings; none when it names no vulnerability scans. When it names scans, also each database they matched against, their age limit and their scanner pin, with the settings. |
| `image_deploy` | `pre_deploy` | Whenever the deploy names `vulnerability_scan_settings`, whether or not its build names scans: the environment's scanner groups and age limit, with the settings; each database the cited scans matched against and the scanner pin the build's scans ran under, with the accepted build. |

A stage takes its reference time from the server only where its activity binds a signed time to it
(`Activity.server_reference_times`); a record whose other stage says `server` is refused ("the `<stage>` stage of an
`<activity>` record never takes its reference time from the server: only a stage its activity binds a signed server
time to does"):

| Activity | Stage | Signed time |
| --- | --- | --- |
| `iac_change` | `plan` | `token_issued_at`, when the server issued the stage's token |
| `iac_change` | `pre_deploy` | `reply.issued_at`, when the server issued the stage its reply |
| `image_build` | `plan` | `token_issued_at` |
| `image_deploy` | `pre_deploy` | `reply.issued_at`, when the server issued the stage its reply |

Every other stage takes its time from the runner's clock.

### A packaged record

A record package keeps every file a record cites at a path of its own, so it rewrites every path field of the record.
The server accepted the record as it was before it was packaged, so a run statement names that record's digest. The
rewrite is the contract's (`iltero_schemas.statement.packaged`):

- `record_path_fields(car)` gives every path field of a record, by its JSON Pointer (RFC 6901), with the path it holds:
  each evidence register entry's `path`, each stage's `events.path` and `assertions.index`, its scanner files'
  `copy_path`, `observations` and `redacted_plan`, and the `copy_path` of its copies of the exceptions it applied.
- `package_record(car, moved)` rewrites each to the new path `moved` gives for it, and returns a `PackagedRecord`: the
  `record`, and `unpackaged_paths`, the path each rewritten field held before, by its JSON Pointer. A package keeps
  `unpackaged_paths` beside the record.
- `unpackaged_record(packaged, unpackaged_paths)` puts them back, and `unpackaged_record_digest(packaged,
  unpackaged_paths)` gives the digest of the record the package was made from, the digest a statement names.

Each raises `PackagedRecordError`:

| Refused | Message |
| --- | --- |
| `moved` gives no new path for some of the record's paths. | "no place in the package is given for `<n>` of the record's files" |
| `unpackaged_paths` does not name exactly the packaged record's path fields. | "the paths given before packaging are not exactly those of the record's path fields" |
| The record with its paths rewritten is not a record. | "the record with its paths rewritten is not a record: `<the model's first message>`" |

Only the paths are put back: everything else the record says is the packaged record's.

## Audit package

An audit package is an archive of the files a server gathers for an audit of one period: the run statements of the
runs that ended in the period, the records they list, and any other file the server adds. Its audit package statement
is the one file that lists them all, each with its SHA-256 digest and size, and it is signed by a key of the
`audit_package` purpose. A reader who trusts that key knows which files the server listed, with the digest and size of
each, and that the list was not changed after it was signed. The list does not show that the server included every run
of the period.

An audit package statement is an [in-toto](https://in-toto.io/) Statement, version 1, signed in the same
[envelope](#the-envelope) as a run statement. Its `predicateType`, `https://iltero.com/statements/audit-package/v1`,
names the document; it is never fetched.

- **Model:** `iltero_schemas.models.common.audit_package.AuditPackageStatement`
- **Envelope:** `iltero_schemas.audit_package.envelope`
- **Build and read a payload:** `iltero_schemas.audit_package.audit_package_payload` and
  `read_audit_package_statement`
- **Layout:** `iltero_schemas.audit_package.layout`
- **Verify:** `iltero_schemas.audit_package.verify_audit_package_statement`

### Files in the archive

The archive's first file is the statement, kept as `audit-package-statement.json` (`STATEMENT_FILE_NAME`). It is the
one file the statement does not list. The contract defines only these files, under `runs/`:

| Path | File |
| --- | --- |
| `runs/<run id>/run-statement.json` | The [run statement](#run-statement) of a run that ended in the period, as its envelope. |
| `runs/<run id>/units/<unit>/car.json` | The record of one unit of that run, with the files the record cites at the relative paths the record names them by. |

The files a record cites are at the paths the record names them by, counted from its run's folder `runs/<run id>/`,
not from the record's own folder.

Every path outside `runs/` is a file the server added, in a format this contract does not define. Such a file is
listed, so its digest and size are signed, but a reader checks nothing about what it holds.

### Fields

Every field is required, nothing else is accepted, and every list is bounded. Fields that may be `null` say so.

| Field | Type | Meaning |
| --- | --- | --- |
| `_type` | string | `https://in-toto.io/Statement/v1`. |
| `subject` | list | The files of the archive but the statement, each once, sorted by path (`PackageFile`): `name`, the file's path in the archive; `digest`, `{"sha256": "<hex>"}`, the SHA-256 of its bytes; and `annotations`, `{"size": <bytes>}`. |
| `predicateType` | string | `https://iltero.com/statements/audit-package/v1`. |
| `predicate` | object | What the server states about the package (`AuditPackagePredicate`), below. |

`predicate` holds exactly these fields:

| Field | Type | Meaning |
| --- | --- | --- |
| `package_id` | UUID | The package's id. |
| `server` | string | The server that built the package, by its host name, as the keys that sign for it name it. |
| `organization_id` | UUID | The organization the package was built for, as the server states it. Run statements name no organization, so the contract does not tie a run to it. |
| `period_start`, `period_end` | timestamp | The period the package covers: the start is inside it and the end is not. A run belongs to the period by when it ended. |
| `issued_at` | timestamp | When the server issued the package, by the server's clock: a signature carries no trusted time. |
| `replaces` | object or null | The statement a re-issued package replaces (`AuditPackageReplacement`): `digest`, the SHA-256 of that statement's payload; `key_id`, the key that signed it; and `reason`. `null` for a package that replaces none. |

A re-issued package names one of two reasons:

| `reason` | Meaning |
| --- | --- |
| `signing_key_revoked` | The key that signed the statement it replaces was revoked. |
| `rebuilt` | The server built the package for the same period again. |

A server re-issues every affected package for as long as it keeps packages: a rule of the server, which this contract
does not check.

A re-issue keeps the package's `package_id`, `server`, `organization_id` and period, and is issued after the package it
replaces. A `signing_key_revoked` re-issue also keeps the list of files; a `rebuilt` package may list other files. A
rebuilt package does not withdraw the one it replaces, and nothing in that package says it was replaced: the newer names
the older by its digest and key.
`iltero_schemas.audit_package.audit_package_reissue_differences(replaced_envelope, reissued)` lists every way
`reissued` is not such a re-issue of the statement in the envelope `replaced_envelope`, in this order, each an
`AuditPackageReissueDifference` with a `reason` and a sentence (`REISSUE_DIFFERENCES`). It checks no signature, raises
`AuditPackageError` when `replaced_envelope` is not an audit package statement's envelope or its payload is not an
audit package statement, and `ValueError` when `reissued` replaces none:

| Reason | Message |
| --- | --- |
| `replaced_digest_differs` | "the audit package given is not the one the re-issued audit package replaces: its digest differs" |
| `replaced_key_differs` | "the audit package given was signed with another key than the one the re-issued audit package names" |
| `predicate_differs` | "the re-issued audit package's `<field>` differs from the audit package it replaces", once for each of `package_id`, `server`, `organization_id`, `period_start` and `period_end` that differs |
| `subjects_differ` | "the audit package re-issued for a revoked key lists other files than the one it replaces", for the reason `signing_key_revoked` only |
| `not_issued_after_the_package_it_replaces` | "the re-issued audit package is not issued after the audit package it replaces" |

### Verifying an audit package statement

`iltero_schemas.audit_package.verify_audit_package_statement(data, keys, signature_check)` reads the envelope `data` and
verifies it against the trust set `keys`, with the reader's ES256 `signature_check`, as for a [run
statement](#verifying-a-run-statement). It checks, in this order, and raises `AuditPackageError` for the first rule that
fails, its `reason` a code and its message a sentence:

1. the envelope, read strictly, at the audit package's size limit, with exactly one signature; a malformed signature
   is refused here;
2. the key the signature names, taken from the trust set for the `audit_package` purpose only;
3. the key is not revoked (a retired key still verifies what it signed);
4. the signature verifies with the key, over the signing input;
5. only then, the payload: an audit package statement, read strictly, whose bytes are exactly its canonical JSON;
6. the package's `server` is the server the key belongs to;
7. `issued_at` is while the key was valid: no earlier than its `valid_from` and, for a retired key, no later than its
   `retired_at`. A signature carries no trusted time, so this check is one of consistency only;
8. for a package that replaces another for the reason `signing_key_revoked`, the key of the package it replaces:
   1. is not the key that signed this package;
   2. is a key the trust set holds;
   3. is of the `audit_package` purpose;
   4. belongs to the same server;
   5. is revoked;
   6. was not retired or revoked before `period_end`, because the package it replaces was issued no earlier;
   7. was revoked no later than `issued_at`.

For a package built again (`rebuilt`), nothing about the replaced package or its key is checked here: `replaces.key_id`
and `replaces.digest` are the server's statement. A rebuilt package does not withdraw the one it replaces, and nothing in
that package says it was replaced. A reader holding the older package compares the two with
`audit_package_reissue_differences`, above.

Verifying compares neither `organization_id` nor the period with anything: the caller checks that they are the audit it
asked for. It checks no file of the archive either.

It returns a `VerifiedAuditPackageStatement`: the `statement`, its `payload` bytes, its `digest` and the `key` that
signed it. Each file's digest and size are checked against the statement separately. The reason codes of a statement
that is not an audit package (`NOT_AN_AUDIT_PACKAGE`) are those of the [run statement](#verifying-a-run-statement), with
`payload_not_an_audit_package` for a payload this contract does not read. The others (`AUDIT_PACKAGE_DOES_NOT_HOLD`):

| Reason | Message |
| --- | --- |
| `not_exactly_one_signature` | "an audit package statement carries exactly one signature" |
| `key_not_trusted` | "the audit package's key is not one the trust set holds" |
| `key_of_another_purpose` | "the audit package's key is trusted for another purpose than audit packages" |
| `key_revoked` | "the audit package's key is revoked, so nothing it signed is trusted; a re-issued audit package may exist for this period" |
| `signature_invalid` | "the audit package's signature does not verify with its key", "the envelope's signature is standard base64, with padding, spelled one way", or a DER or low-S refusal, such as "a DER signature's INTEGER is written in its shortest form" |
| `key_of_another_server` | "the audit package's key belongs to another server than the one that built it" |
| `key_not_valid_at_the_issue` | "the audit package says it was issued before its key's status began or after its key was retired" |
| `reissued_by_the_replaced_key` | "the re-issued audit package is signed with the key of the audit package it replaces" |
| `replaced_key_not_trusted` | "the key of the audit package it replaces is not one the trust set holds" |
| `replaced_key_of_another_purpose` | "the key of the audit package it replaces is trusted for another purpose than audit packages" |
| `replaced_key_of_another_server` | "the key of the audit package it replaces belongs to another server" |
| `replaced_key_not_revoked` | "the key of the audit package it replaces is not revoked, so that audit package still stands" |
| `replaced_key_retired_before_the_period_ended` | "the key of the audit package it replaces was retired or revoked before the package's period ended" |
| `reissued_before_the_revocation` | "the re-issued audit package says it was issued before the key it replaces was revoked" |

### Reading an audit package's archive

An audit package is one gzip stream that holds a POSIX ustar archive of plain files, written in records of 20 blocks
(10,240 bytes). Its first file is the statement, `audit-package-statement.json`; every other file is one the statement
lists, in any order.
`iltero_schemas.audit_package.read_audit_package(stream, keys, signature_check)` reads the archive from a binary stream
in order. It never seeks, and it holds no file in memory whole except the statement. It returns an `AuditPackageArchive`
whose `verified_statement` is the [verified statement](#verifying-an-audit-package-statement) and whose `files()` gives
each other file as an `ArchiveFile`: `path`, `size`, `digest` (the listed SHA-256) and `chunks`, an iterator of its bytes
in pieces of at most 65,536 bytes.

An archive is accepted only when `files()` ends without an error. After any `AuditPackageError` the caller discards
everything it wrote from the archive. Files given before a refusal each matched the statement, but the package was not
read whole. A refusal is final: the first one is raised again by every later step, and `complete` stays false. A caller
that misuses the reader gets a `RuntimeError`, never a refusal: `files()` asked for twice, or a file's `chunks` read
after the next file was asked for.

The reader checks only that each file is the one the statement lists, by path, size and digest. It reads nothing a file
holds: no run statement, record or cited file is verified here. It compares neither the statement's `organization_id`
nor its period with anything: the caller checks that they are the audit it asked for.

The reader checks, in this order, and raises `AuditPackageError` for the first rule that fails:

1. The input is a gzip stream, read in bounded pieces. The archive is refused as soon as the stream is larger than
   `MAX_AUDIT_PACKAGE_COMPRESSED_BYTES` or unpacks to more than `MAX_AUDIT_PACKAGE_ARCHIVE_BYTES`.
2. The first file is named `audit-package-statement.json` and is at most `MAX_AUDIT_PACKAGE_STATEMENT_BYTES`. It is
   verified before any other file is given.
3. Each file's 512-byte header is a POSIX ustar header: its checksum is right, its magic is `ustar` and a NUL with
   version `00` (GNU's magic is refused), its size is octal digits ended by NUL or space (the base-256 form is
   refused), its name and prefix are UTF-8 with only NULs after the first NUL, its link name is empty, and its name,
   joined to its prefix with a `/` when the prefix is set, is the path. Only a plain file (type `0` or NUL) is read.
   Every other type is refused at its header, among them directories, links, devices, sparse and contiguous files,
   and the PAX (`x`, `g`) and GNU (`L`, `K`) headers that carry a name or a size in a body, which is never read.
4. The file is one the statement lists, not read before, and its header size is the listed size. This is checked at the
   header, before any of the file's bytes are given. A path the statement can never list, such as an absolute path or
   one with `..`, is an unlisted file.
5. The file's bytes are hashed as they are given. When the file ends, a SHA-256 digest other than the listed one is
   refused. The refusal comes after the bytes, so a caller that wrote the file discards it. A caller that does not read
   a file's `chunks` leaves them to the reader, which reads and hashes them before the next header, so no file escapes
   the check. The padding that fills a file to a whole block is zeros.
6. The archive ends with two zero blocks. After them only the zeros that fill the last record to 10,240 bytes may
   follow, up to the end of the gzip stream. Any other byte, more zeros, a second gzip member or any byte after the gzip
   stream is refused.
7. Every listed file was read. `files()` ends with `ArchiveIncompleteError` (`listed_file_missing`) otherwise, whose
   `missing` lists a `MissingFile` (`path`, `digest`, `size`) for each file the archive did not hold, in the statement's
   order.

`MAX_AUDIT_PACKAGE_ARCHIVE_BYTES` (2,239,997,344 bytes) is computed from the other caps, not written by hand: the
statement's header and its largest size rounded up to a whole block; for each of at most `MAX_AUDIT_PACKAGE_FILES`
files, a 512-byte header and at most 511 bytes of padding; `MAX_AUDIT_PACKAGE_UNPACKED_BYTES`; the two 512-byte end
blocks; and the 10,240 bytes of zeros a tar writer adds to fill its last record. `MAX_AUDIT_PACKAGE_COMPRESSED_BYTES`
(2,240,168,272 bytes) adds what gzip adds to an archive it stores uncompressed: a 10-byte header, an 8-byte trailer, and
5 bytes for each 65,535-byte block and for the last, empty one.

| Reason | Message |
| --- | --- |
| `archive_not_gzip` | "the archive is not a gzip stream, or its gzip data is corrupt" |
| `archive_ends_early` | "the archive ends early", for a missing end block, a file cut short or a gzip stream cut short |
| `archive_too_large` | "the archive is larger than 2240168272 bytes" |
| `header_checksum_wrong` | "a file header in the archive has a wrong checksum" |
| `header_not_ustar` | "a file header in the archive is not a POSIX ustar header" |
| `header_unreadable` | "a file header in the archive gives a size that is not octal digits ended by NUL or space", "a file header in the archive names a file in bytes that are not UTF-8", "a file header in the archive holds bytes after the end of its name or its prefix" or "a file header in the archive names a link target for a plain file" |
| `first_file_not_the_statement` | "the archive's first file is not the audit package's statement" |
| `statement_file_too_large` | "the archive's first file is larger than the 31121540 bytes an audit package's statement can be" |
| `not_a_plain_file` | "the archive holds something other than a plain file" |
| `file_not_listed` | "the archive holds a file the audit package does not list" |
| `path_twice` | "the archive holds a path twice" |
| `file_size_differs` | "a file in the archive is not the size the audit package lists" |
| `file_digest_differs` | "a file in the archive is not the one the audit package lists" |
| `padding_not_zero` | "the archive holds data between a file and the next header" |
| `data_after_the_end` | "the archive holds data after its end" |
| `archive_unpacks_too_large` | "the archive unpacks to more than 2239997344 bytes" |
| `listed_file_missing` | "the audit package lists a file the archive does not hold", raised at the end of `files()` |

These reasons are `ARCHIVE_REFUSALS`. A statement that fails its own checks is refused with the reasons of
[verifying a statement](#verifying-an-audit-package-statement).

### Verifying an audit package

A reader that has an accepted archive verifies the runs it holds in these steps. A step checks only files the previous
one accepted.

1. Verify the statement and read the archive (`read_audit_package`), as above.
2. `packaged_runs(verified)` gives each run folder under `runs/` as a `PackagedRun`: the folder's run id, the path of its
   run statement (`None` when it holds none), the listed record file of each unit folder (`units/<unit>/car.json`) in
   `record_files`, and `other_file_paths`, the paths of every other file in the folder, which the records of the run
   cite. `server_files(verified)` gives the listed files outside `runs/`: the files the server added.
3. For each run, verify its statement with `verify_run_statement`. A statement it refuses is reported with that refusal's
   reason, and the run's folder is checked no further. When the folder holds no statement file, `None` is given.
4. Read each record with its integrity checks on (the default of `CAR.model_validate`, which keeps every cited path inside
   its unit's folder) and compare it with `compare_record`. Give `run_problems(packaged, statement, predicate, records)`
   what was read of each unit folder: `RecordRead.of(car, comparison)`, or `RecordNotRead()` for a record that could not
   be read. `records` has exactly the keys of `packaged.record_files`, or `ValueError`.
5. For each record, `cited_files(car, packaged, verified)` checks the files it cites. A cited file is looked for at
   `runs/<run id>/<path>`, the path the record names counted from its run's folder, and its digest and size are the ones
   in the record's evidence register. A file the package holds with another digest or size is a `cited_file_differs`
   problem: the record's integrity failed, and the record is given no trust level, as for a problem of the run. A file
   the package does not hold is given as a `NotPackagedFile` (`path`, `digest`, `size`), as the record names it, and is
   no problem.
6. When no cited file is missing and the record has no problem, give the record to `verification_report`, with its run
   statement. When some are missing, the reader prints the record's differences from the statement, if any, then the
   missing files, and gives it no trust level and no properties. Both sentences print only for a record with no
   problem: a record with differences prints `record_that_differs_without_its_cited_files` after them, and one with
   none prints `record_without_its_cited_files`. A record with a problem (`cited_file_differs`, or a problem of its
   run) prints its problems and neither sentence.

The record the package must hold for a unit is the one the run statement names as the unit's subject: the record that
counts at the latest stage of the unit that accepted one. A unit that accepted none has none. It is checked against the
digest the package lists for the unit folder's record file, the sha256 of the file the server signed. Whether the
statement lists a record as accepted for its unit is what `compare_record` found (`listed_as`).

A reader prints the sentences of the [display words](#displaywords) `audit_package` entry, filled with `render`, and
never a count of what verified or one overall "verified": each run and each record has its own result. `checks` says what
verifying checks, then each sentence of `does_not_prove`. `no_run` is printed for a package that holds no run, and
`server_file` after each file of `server_files`. For a record whose cited files are missing,
`record_without_its_cited_files` (a record that differs from nothing it could be compared with) and
`record_that_differs_without_its_cited_files` (a record that differs from its run statement in some way, printed after
the differences) take `unit`, `files` (`CitedFiles.listing`: each file as `<path> <digest> <size>`, separated by
commas) and `record_verify_command`, the command of the reader's own tool that verifies a record with its run
statement, which the contract does not name.

`signed_by` says who signed the package, by the trust file that lists the key that signed the statement
(`TrustedKey.listed_in`, `iltero` or `operator`): its placeholders are `key_id` and `trust_data_digest`, and for an
operator's key also `operator` and `operator_file`. A package that replaces another prints `replaced_package` for the
reason in `replaces.reason`, with `replaced_digest` and `replaced_key_id` as the statement gives them. Both reasons say
the packages were not compared. For `signing_key_revoked`, the key was checked as above (a trusted audit package key of
the same server, revoked) and the digest was not; for `rebuilt`, nothing about the replaced package or its key was
checked.

The problems of `run_problems` are the codes of `RUN_PROBLEMS`. A problem does not stop the check of the others, and a
reader relies on nothing in a run folder it found a problem in.

| Reason | Sentence |
| --- | --- |
| `run_statement_missing` | "the run folder holds no run statement", the one problem of such a folder |
| `run_folder_not_named_by_the_run` | "the run folder is not named by the run id its run statement names" |
| `run_ended_outside_the_period` | "the run ended at `<ended_at>`, outside the audit package's period, which starts at `<period_start>`, a time it includes, and ends at `<period_end>`, a time it does not" |
| `run_of_another_server` | "the run statement's server is not the audit package's server" |
| `unit_folder_not_named_by_its_unit` | "the unit folder `<folder>` is not named by the unit of the record it holds, `<unit>`" |
| `record_not_read` | "the record in the unit folder `<folder>` could not be read" |
| `record_not_listed_as_accepted` | "the record in the unit folder `<folder>` is not one the run statement lists as accepted for unit `<unit>`" |
| `accepted_record_not_packaged` | "the run statement lists an accepted record of unit `<unit>` that the package does not hold" |
| `file_cited_by_no_record` | "the file `<path>` in the run folder is cited by no record of the run", checked only when every record was read |

`cited_files` gives one problem, `cited_file_differs` (`CITED_FILE_PROBLEMS`): "a file the record cites is not the file
the record names", with the path as the record names it.

### Rules

A statement that breaks a rule is refused while it is read (`AuditPackageStatement`), with the sentence below.

| Rule | Message |
| --- | --- |
| The period ends after it starts. | "an audit package's period ends after it starts" |
| Each file is listed once, sorted by path. | "an audit package lists each file once, sorted by path" |
| At most `MAX_AUDIT_PACKAGE_FILES` (60,000) files. | "an audit package lists at most 60000 files" |
| The sizes come to at most `MAX_AUDIT_PACKAGE_UNPACKED_BYTES` (2 GiB). | "an audit package's files come to at most 2147483648 bytes" |
| A path is relative and each of its parts is a plain name of 1 to 255 ASCII letters, digits and `.`, `_`, `@`, `-`, other than `.` and `..`. | "a listed path is a relative path of plain names, with no '..' and no leading '/'" |
| The path fits a ustar name (`USTAR_NAME_BYTES` 100, `USTAR_PREFIX_BYTES` 155): it is at most 100 bytes, or it has a `/` with at most 155 bytes before it and at most 100 after it. So a path is at most `MAX_AUDIT_PACKAGE_PATH_BYTES` (256) bytes. | "a listed path is at most 100 bytes, or split at a '/' into at most 155 bytes before it and at most 100 after it" |
| No part is a name Windows reserves for a device, with or without an extension and in any case (`con`, `prn`, `aux`, `nul`, `com0` to `com9`, `lpt0` to `lpt9`), or ends in a dot. | "a listed path holds a name Windows reserves for a device, or a part that ends in a dot" |
| No two paths differ only by letter case. | "two listed paths differ only by letter case" |
| No path is the folder of another path, in any case. | "a listed path is the folder of another listed path" |
| The statement does not list itself, or any path whose first part is its name, in any case. | "an audit package does not list its own statement" |
| The first part of a path is not `runs` in another letter case. | "a listed path names the runs folder in another letter case" |
| A path inside `runs` lies in a run's folder: it has at least three parts. | "a listed path inside the runs folder lies in a run's folder: after runs it names the run's id and a file" |
| The package is issued after its period ends (`issued_at` is no earlier than `period_end`). | "an audit package is issued after its period ends" |

A unit name (`UnitName`) is held to the same device-name rule: "a unit name is not a name Windows reserves for a
device".

### The envelope

The statement is signed in the [envelope every statement uses](#the-envelope). A reader reads at most 31,121,540 bytes
of it (`MAX_AUDIT_PACKAGE_STATEMENT_BYTES`): the envelope of a statement that lists `MAX_AUDIT_PACKAGE_FILES` files,
each at the longest path and the largest size, with the largest predicate. The cap is computed from the other caps, not
written by hand. A signer never writes a larger one: `audit_package_payload(files, predicate)` and `envelope` refuse a
payload longer than `MAX_AUDIT_PACKAGE_PAYLOAD_BYTES` (23,340,915 bytes) with `too_large` ("an audit package
statement's payload is at most 23340915 bytes"), and `audit_package_payload` refuses any statement a reader would
refuse by the rules above. A refusal is an `AuditPackageError`, whose `reason` is a code:

| Reason | Message |
| --- | --- |
| `too_large` | "an audit package statement is at most 31121540 bytes" |
| `not_json` | The strict reader's message, such as "an audit package statement names each key once" |
| `not_an_envelope` | "an audit package statement is an envelope with exactly payloadType, payload and signatures", "an audit package statement's signatures are a list of objects with exactly keyid and sig" or "an audit package statement's signature names its key by a keyid" |
| `another_payload_type` | "an audit package statement's payloadType is application/vnd.in-toto+json" |
| `payload_not_base64` | "the envelope's payload is standard base64, with padding, spelled one way" |
| `payload_not_an_audit_package` | "the envelope's payload is not an audit package statement this contract reads", for any failure while reading the payload |
| `payload_not_canonical` | "the envelope's payload is not the canonical JSON (RFC 8785) of its statement" |

`read_audit_package_statement(payload)` accepts only a payload that is exactly the canonical JSON of its statement.

### Telling an audit package from a run statement

Both documents use the same payload type, `application/vnd.in-toto+json`. A consumer that reads a payload must check
its `predicateType`: `https://iltero.com/statements/audit-package/v1` for an audit package, and
`https://iltero.com/statements/run-close/v1` for a run statement. Each model accepts only its own predicate type, and
the key's purpose (`audit_package` or `run_statement`) tells them apart a second time.

### Checking the signature with a standard tool

The envelope is a standard DSSE envelope, so any DSSE library checks it:

1. Read the envelope's `payload` (standard base64) and its `signatures[0].sig` (DER-encoded ES256).
2. Build the signed bytes as `DSSEv1 <length of payloadType> <payloadType> <length of payload> <payload>`, where the
   payload is the decoded bytes and each length is its decimal byte count in ASCII.
3. Verify the signature over those bytes with the public key of the server's `audit_package` key.
4. Read the payload as JSON and refuse the envelope unless `_type` is `https://in-toto.io/Statement/v1` and
   `predicateType` is `https://iltero.com/statements/audit-package/v1`.
5. For each extracted file, compute its SHA-256 and compare it with the `digest.sha256` of the subject of the same
   `name`, and its length with `annotations.size`; refuse any extracted file that no subject names.

A standard tool does not check:

- the key's purpose, that it is not revoked, or that it was valid when the package was issued;
- that the archive holds no file the statement does not list, or lacks one it lists;
- that a path is safe to extract, with no link, `..` or absolute path.

## DisplayWords

The display words file holds the words every report shows for the codes the contract defines, so the Iltero CLI and
Iltero Platform say the same thing: the word and sentence for each result status, status reason, verdict, note, trust
level, signer, verification state and property result. It ships inside the package as
`iltero_schemas/display/words.json`, the only place the words are written. Like every package file, it is covered by
the contract digest a record names as `compiler.contract_digest` (`iltero_schemas.distribution`).

- **apiVersion:** `iltero.com/v1`, with `kind: DisplayWords`
- **Model:** `iltero_schemas.display.DisplayWords`
- **Reader:** `iltero_schemas.display.read_display_words(data)`, with the shipped words in `DISPLAY_WORDS`, the file's
  bytes in `DISPLAY_WORDS_BYTES` and the digest of those bytes in `DISPLAY_WORDS_DIGEST`

| Field | Type | Meaning |
| --- | --- | --- |
| `apiVersion`, `kind` | string | `iltero.com/v1` and `DisplayWords`. |
| `always_shown` | object | The sentences every report shows, whatever the record says: `compliance`, "A record says what was checked and how it came out; it never establishes compliance with a framework." |
| `result_statuses` | object | A word for each [evaluation status](#assuranceevent), such as `pass`. |
| `status_reason_groups` | object | Groups a display may show several status reasons as, each a `label` and a `sentence`: `known_later`, `hidden`, `not_supplied` and `input_incomplete`. |
| `status_reasons` | object | By status, a sentence for each status reason, and the `group` it reads in, or `null`. Only `unknown` reasons have groups. |
| `verdicts` | object | A word for each [verdict](#verdict-and-evidence-status), such as "Checks met" for `met`, kept apart from the result word "Met", and a sentence for each reason it may give. |
| `notes` | object | The notes a report adds to a result or a gate: `served_exception`, `project_exception`, `suppressed_in_source_excepted`, `suppressed_in_source_not_excepted`, `no_exception_in_force` (a sentence for each reason a served exception about a failed result did not cover it), `every_failure_excepted`, `advisory_let_through`, `incomplete_stopped`, and the [vulnerability notes](#vulnerability-notes). |
| `trust_levels` | object | A `label` for each [trust level](#trust-levels), and a sentence for each reason a verifier gives it. |
| `signed_by` | object | A sentence for each file that may list the key that signed a run statement: `iltero` and `operator`. |
| `reissued_run_statement` | object | A sentence for each reason a server re-issues a run statement, `signing_key_revoked`, shown beside a re-issued statement that verified. Its placeholders are `replaced_digest`, `replaced_key_id` and `reissued_at`. It says the server re-issued the statement after the run ended with another key than the revoked one, that it shows what the server's records said when it was re-issued, and that the verifier did not compare it with the statement it replaces. |
| `placeholder_words` | object | The words a display puts in a placeholder the record holds no value for: `platform_not_named` ("platform not named") for `{platform}` when the image was pushed as a single manifest or its index names no platform for the platform image, and `version_not_stated` ("version not stated") for `{installed_version}` when the scanner wrote none. |
| `verification_states` | object | A word for each [verification state](#verificationreport), whose sentence is the state's meaning. |
| `verification_properties` | object | For each property of a verification report, a `label` and a list of `results`: `state`, `reason` (or `null`) and `sentence`, one for each result a verifier gives it, the result of a record whose integrity failed included. |
| `audit_package` | object | The sentences a reader prints when it verifies an [audit package](#verifying-an-audit-package): `checks`, `does_not_prove` (a list), `record_with_its_cited_files`, `record_without_its_cited_files` and `record_that_differs_without_its_cited_files` (placeholders `unit`, `files` and `record_verify_command`), `signed_by` (`iltero` and `operator`), `replaced_package` (`signing_key_revoked` and `rebuilt`; placeholders `replaced_digest` and `replaced_key_id`), `no_run` and `server_file`. |
| `process_outcomes` | object | A word for each outcome of the Iltero CLI's process that no record holds: `stopped`, a stage that stopped before it could judge the change. Each outcome also has `reasons`, a sentence with its next step for each reason the Iltero CLI gives it (`iltero_schemas.display.model.PROCESS_OUTCOME_REASONS`): for `stopped`, `vulnerability_database_changed_during_scan`, "The vulnerability database folder changed while the scanner ran; the stage stops and writes no record. Run the stage again on a runner where no other step writes to the CLI's folders." |

A word (`Word`) has five fields:

| Field | Meaning |
| --- | --- |
| `word` | The word, such as "Verified", at most 64 characters. |
| `plain` | What a terminal with no colour and no icons prints: printable ASCII, a mark for the icon, a space and the word, such as `[ok] Verified`. |
| `tone` | `positive`, `negative`, `caution` or `neutral`: a meaning, never a colour. |
| `icon` | `check`, `cross`, `dash`, `question`, `circle`, `warning`, `info` or `stop`: a name a display draws its own way. |
| `sentence` | What the code means, as a sentence. |

A sentence (`Text`) is its `text`, at most 512 characters, and `placeholders`, the names in braces it holds, such as
`{key_id}`, sorted, each once. A brace appears only around a placeholder name, and `placeholders` lists exactly the
names the text holds.

`read_display_words` reads the file strictly, as the trust files are read, with its model, then applies
`completeness_problems(words)`: the file has exactly one entry for each code the contract defines, and none extra. It
raises `ValueError` with "the display words file is not complete: " and the first problem, such as "`<section>` has no
entry for `<code>`", "`<section>` has an entry for `<code>`, which the contract does not define", "status_reason_groups
has no group `<group>`", "no status reason reads in group `<group>`" or "group `<group>` holds reasons of more than one
status". A verification result in a problem reads "state `<state>` with reason `<reason>`", or "with no reason".

### Vulnerability notes

The vulnerability notes go beside the results of the vulnerability checks of an image build or deploy. Every value
comes from the record, the files its stage kept, the served exceptions it kept or the run statement; a display never
fills one in from anywhere else. `{platform}` is the platform the kept image index names for the platform image, as
`os/architecture`, with the variant after a third `/` (`linux/arm/v7`), never a digest
(`iltero_schemas.models.image.report_matches_platform.platform_images_of`). At a deploy it is the platform the accepted
build or the accepted external image names for the platform image (`platforms`, see
[The `image_deploy` body](#the-image_deploy-body)), and `platform not named` when it names none.

| Note | Shown | Sentence |
| --- | --- | --- |
| `vulnerability_finding_not_excepted` | At an image deploy, beside a failed check that an exception about vulnerability findings may name: one line for each finding the check fails on that no served exception covers. | "Vulnerability `{vulnerability_id}` in `{package_name}` `{installed_version}` (`{platform}`): not met, no exception covers it." |
| `vulnerability_finding_excepted` | Beside the same check: one line for each finding a served exception in force names, with the exception's id and when it expires. | "Vulnerability `{vulnerability_id}` in `{package_name}` `{installed_version}` (`{platform}`): not met, excepted by `{exception}` until `{until}`." |
| `vulnerability_findings_not_all_listed` | Beside a failed vulnerability check at an image deploy whose finding lines cannot explain it alone. | `findings_not_read`: "Not every finding is listed: the findings of one or more platform images could not be read, so the findings of those platform images are not listed." Shown when the part `vulnerability_findings`, or a platform image in it, is an unknown marker; a finding whose severity or fix state is not rated is still listed. `vulnerability_exception_coverage.findings_not_all_listed_reason` decides which applies, or none. `too_many_to_list`: "This check is not met although an exception covers every finding listed: it fails on too many findings for the record to name them as excepted, so the record does not name its failure as excepted." Shown when every finding the check fails on is covered and the failure that names them holds more than `MAX_EXCEPTED_FINDINGS_OF_A_FAILURE` findings or more than `MAX_EXCEPTED_FINDINGS_FAILURE_BYTES` bytes. |
| `vulnerability_database_age` | Beside the vulnerability checks of every stage whose scans matched against vulnerability databases, whatever the result. | `age`, then a `limit` sentence, then `downloaded_from_a_mirror` for each database served from a mirror (below). |
| `scan_names_another_image` | Beside a scan whose reason is `scan_names_another_image`, whose own sentence says to scan the platform image by its digest. | `manifest` or `configuration` (below). |
| `external_image_not_scanned` | At an image deploy of an image the environment accepted by its digest whose acceptance names no scan run, first of the notes. | "The deployed image was accepted by its digest in place of an accepted build, and no scan of it can be read, so its vulnerability checks are undecided. Run a scan of the accepted image." |
| `external_image_scanned` | At an image deploy of an image the environment accepted by its digest whose acceptance names a scan run. | "The deployed image was accepted by its digest in place of an accepted build. Its vulnerability checks read the most recent scan run of this digest that read every platform image without an undecided result, or the most recent one when none did, run by the organization's pipeline with the Iltero CLI. A scan shows what the scanners found in that digest on that day, not who built it or from what." It never says that Iltero scanned the image or vouches for what its report holds. |
| `external_image_scan` | Beside the vulnerability checks of the same deploy, from the facts `iltero_schemas.models.image.external_scan_facts.external_image_scan_facts(accepted, reference_time)` gives. | `scan_run`: "The scan run is `{scan_run_id}`, run by the pipeline definition `{pipeline_definition_path}` of `{pipeline_definition_repository}` in the repository `{ci_repository}`. The server counted `{scan_run_count}` scan runs of this digest, including any never recorded or refused (list digest `{run_ids_digest}`)."; `scan_age`: "The scan was made at `{scanned_at}`, `{scan_age_days}` whole days before the check." (beside the age of the oldest vulnerability database that `vulnerability_database_age` gives); `database`, for each database the scan matched against: "The scan matched against the `{scanner}` `{database}` with the digest `{digest}` and schema version `{schema_version}`, built at `{built_at}`." |
| `scanner_settings_not_checked` | In a local run, beside the vulnerability checks, for each platform image whose kept Trivy report came from a Trivy run by the pipeline, not by the Iltero CLI. | "The `{scanner}` report of `{platform}` came from a scanner the pipeline ran and does not show the settings it ran with, such as the severities or vulnerabilities it left out, so they were not checked." |

Which served exception covers a finding is
`iltero_schemas.models.image.vulnerability_exception_coverage.served_exception_for_finding`, given the finding's
related ids from `related_ids_of`. When none does, `served_exception_or_near_miss_for_finding` gives the same answer
with the exception a `no_exception_in_force` note names (`NoServedException`: its `reason`, and its `exception`, from
which the note shows the environment and the dates; `null` when no exception is about the finding). The exception a
note names, by the reason:

| Reason | The exception the note names |
| --- | --- |
| `expired` | Of the environment, the one that ended last. |
| `not_yet_in_force` | Of the environment, the one that starts next after the reference time. |
| `approved_for_another_document_of_the_assertion`, `approved_after_the_reference_time` | The exception in force. |
| `for_builds_of_another_source_repository`, `for_external_images_of_another_image_repository` | The one with the smallest id among those that name the finding for other images; the reason is the kind of images that exception covers. |
| `for_another_environment`, `run_names_no_environment` | The one with the smallest id (`exception_terms.near_miss_exception`). |

A finding line names an
exception only when a served exception in force names that finding; the check stays not met unless every finding it
fails on is excepted. A failed check's lines list every finding no exception covers first, then those an exception
covers, each part ordered by platform digest, then by the finding's key: `finding_line_order(platform_digest,
finding_key)` for the first part, `sorted_excepted_findings` for the second. A `no_exception_in_force` note about a
finding follows that finding's line.

A display delimits each value of a finding line as code, so a value never reads as the sentence's own words:
`iltero_schemas.display.render_with_code_values(entry, values, markup)` fills the sentence with each value in a
Markdown code span (`markdown`) or an HTML `code` element with the sentence's text and every value escaped (`html`);
the examples above show the Markdown form. Exceptions match findings by package URL, so two lines may read alike, such as
two copies of one package at two places; the kept files tell them apart.

`vulnerability_database_age` holds these sentences:

| Sentence | Shown when | Text |
| --- | --- | --- |
| `age` | The age of every counted database is known. | "The oldest vulnerability database, the `{database}`, had an age at the check, in whole days, of `{age_days}`." |
| `limit.server_default` | The source is `server_default`. | "The age limit, in days, was `{limit_days}`, set by the server's default." |
| `limit.build_policy` | The source is `build_policy`; `{policy_version}` is the limit's `policy_version`. | "The age limit, in days, was `{limit_days}`, set by the build policy, version `{policy_version}`." |
| `limit.environment_policy` | The source is `environment_policy`. | "The age limit, in days, was `{limit_days}`, set by the environment's policy, version `{policy_version}`." |
| `limit.this_run` | A local run given an age limit. | "The age limit, in days, was `{limit_days}`, set by this run's own setting." |
| `limit.source_not_shown` | A tracked run whose source no run statement shows, as below. | "The age limit, in days, was `{limit_days}`; no verified run statement that names who set it was read." |
| `downloaded_from_a_mirror` | At a build, for each database the run statement names whose `registry` is not its `published_at` location's download base. `{database}` is the scanner and role, such as "Trivy vulnerability database". | "The `{database}` was downloaded from `{registry}`; the server states it is the database the publisher published at `{published_at}`." |

The **counted** databases are those whose age the scan outcome rules measure: each scan's vulnerability database, and
Trivy's Java database only when Trivy found Java packages and its build time is stated. `age` names the oldest of them
at the stage's reference time, in whole days, rounded down, the first in the record's order of scans and databases on
a tie: `iltero_schemas.models.image.database_age.oldest_counted_database_age`, with `found_java_packages` of
`scan_outcome` for each kept Trivy report. At a deploy, the databases are those of the accepted build's cited scans.

`{limit_days}` is always the record's own limit: the build's `vulnerability_scans.vulnerability_database_age_limit_days`
or the deploy's `vulnerability_scan_settings.vulnerability_database_age_limit_days`. The source, and every mirror
sentence, come only from the settings of a run statement that holds for the record: the report's trust level is
`policy_enforced`, so its comparison with the record lists no difference, `vulnerability_database_age_limit_differs` and
`vulnerability_database_differs` among them. A reader takes them from `run_statement.settings` of the verification
report, which is `null` otherwise, and never parses the statement again. The source is
`settings.vulnerability_database_age_limit.source`. A tracked run with no such statement shows
`limit.source_not_shown` and no mirror sentence. A deploy's run statement names no served database, so a deploy
shows no mirror sentence. A local run given no limit shows no limit sentence: the status reason
`vulnerability_database_age_limit_not_set` says so beside the same checks.

`scan_names_another_image` holds two sentences:

| Sentence | Shown when | Values |
| --- | --- | --- |
| `manifest` | The kept files name another image's digest: the manifest digest of a Grype report, the subject of a Grype package counts document, or the digest of a Trivy scan's kept manifest. | `{scanner}`, `{platform}`, `{scanned_digest}` (the digest named) and `{platform_digest}`. |
| `configuration` | A Trivy report names another image configuration than the platform image's kept manifest. | `{scanner}`, `{platform}`, `{scanned_configuration_digest}` (the report's) and `{platform_configuration_digest}` (the manifest's). |

`read_display_words` also refuses a file whose `vulnerability_database_age.limit` has no entry for one of the five
keys (the three sources of `setting_sources.SettingSource`, `this_run` and `source_not_shown`), or an entry for another.

### Filling a sentence

`iltero_schemas.display.render(entry, values)` fills a sentence's placeholders in one pass: each value is shown as it
is, braces included, and never filled again. `values` names exactly the placeholders the sentence allows, each with
text. It raises `ValueError` naming the first placeholder at fault, in sorted order, by the first of these rules that
fails:

| Rule | Refused with |
| --- | --- |
| Every value names a placeholder of the sentence. | "the sentence has no placeholder named `<name>`" |
| Every placeholder has a value. | "the sentence needs a value for its placeholder `<name>`" |
| A value is text. | "the value for `<name>` is not text" |
| A value is not empty. | "the value for `<name>` is empty, and a sentence never shows a gap" |
| A value holds no control character, so it never starts a line of its own or hides text. | "the value for `<name>` holds a control character, which a sentence never shows" |

`iltero_schemas.display.render_with_code_values(entry, values, markup)` fills a sentence the same way and refuses the
same values, with each value delimited as code: `markup` is `markdown` (a code span, fenced by one more backtick than the
value's longest run of backticks) or `html` (a `code` element, the sentence's own text and the value escaped).

`iltero_schemas.display.result_sentence(words, name, state, reason)` gives the sentence for a property's result. It
raises `ValueError` with "the display words give no property named `<name>`", or "the display words give `<name>` no
result in state `<state>` with reason `<reason>`".

```python
from iltero_schemas.display import DISPLAY_WORDS, render

render(DISPLAY_WORDS.signed_by["iltero"], {"key_id": "<key id>", "trust_data_digest": "<trust data digest>"})
```
