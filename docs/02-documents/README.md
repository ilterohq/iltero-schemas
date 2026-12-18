# Documents

Every Iltero document is JSON, except an assertion, which you write in YAML. A document names itself by `apiVersion`
(always `iltero.com/v1`) and `kind`. A signed statement is an in-toto statement instead (a
standard JSON format for a signed claim about some files), named by its `predicateType`.
Read each document with its model: the model refuses any key it does not define and converts no value.

Pages are grouped like the package's code: `common/` for documents every change type shares, `iac/` for changes made
with an infrastructure-as-code (IaC) tool, and `image/` for container image builds and deployments.

## Main documents

- Common: [assertion](common/01-assertion.md), [evaluation input](common/02-evaluation-input.md),
  [event](common/03-event.md), [record](common/04-record.md), [run statement](common/05-run-statement.md),
  [verification report](common/06-verification-report.md),
  [audit package and run list](common/07-audit-package-and-run-list.md).
- IaC: [IaC change and runtime check](iac/01-iac-change-and-runtime-check.md),
  [scanner reports and scanner check mappings](iac/02-scanner-reports-and-mappings.md).
- Image: [image build](image/01-image-build.md), [image deploy](image/02-image-deploy.md),
  [image admission](image/03-image-admission.md).

## Every document

| `kind` or type | What it is | Change type | Read with |
| --- | --- | --- | --- |
| `TechnicalAssertion` | A rule, written in YAML | common | `models.common.assertion.TechnicalAssertion` |
| `AssuranceContext` | The input of one evaluation | common | `models.common.context.AssuranceContext` |
| event (no `kind`) | The result of one evaluation, inside a record | common | `models.common.event.AssuranceEvent` |
| `AssuranceEvents` | The events file a stage keeps | common | No model: `models.common.events_file.events_file_bytes` writes it |
| `ChangeAssuranceRecord` | The record of one change | common | `models.common.car.CAR` |
| `VerificationReport` | What a verifier found about one record | common | `models.common.verification.VerificationReport` |
| run statement (`…/run-close/v1`) | What Iltero Platform signs when a tracked run ends | common | `statement.verify_run_statement` |
| audit package statement (`…/audit-package/v1`) | The signed list of files in an audit package | common | `audit_package.verify_audit_package_statement` |
| run list (`…/run-list/v1`) | The signed monthly list of tracked runs | common | `run_list.verify_run_list` |
| `ServedExceptions` | The exceptions Iltero Platform serves a stage | common | `models.common.served_exceptions.ServedExceptions` |
| `PolicySource` | A folder of hand-written Rego policies | common | `models.common.policy_source.PolicySource` |
| `AssertionBundleDescriptor` | How Iltero Platform serves a signed assertion bundle | common | `models.common.bundle.BundleDescriptor` |
| `AssertionBundle` | The bundle's own description, in its `.manifest` file | common | `bundle.check_descriptor` |
| `SigningKeys` | The signing keys Iltero publishes, shipped with this package | common | `trust.parse_signing_keys` |
| `OperatorSigningKeys` | The signing keys of a self-hosted server | common | `trust.parse_operator_signing_keys` |
| `DisplayWords` | The words every report shows | common | `display.read_display_words` |
| `ResourceIdentities` | Each resource of a unit tied to its identifier in the cloud | iac | `models.iac.resource_identities.ResourceIdentities` |
| `UnresolvedResources` | Resources a runtime reading could not place in a unit | iac | `models.iac.unresolved_resources.UnresolvedResources` |
| `RuntimeEvaluations` | A numbered file of a runtime check's evaluations, kept beside its record | iac | `models.iac.runtime_evaluation_files.EVALUATION_FILES` |
| `RuntimeResolutions` | A numbered file of the resources a runtime check's reading resolves to its unit, kept beside its record | iac | `models.iac.runtime_resolution_files.RESOLUTION_FILES` |
| `ScannerCheckMapping` | Which scanner checks decide which assertion | iac | `models.iac.scanner_check_mapping.ScannerCheckMapping` |
| `ScannerCheckMappingDescriptor` | How Iltero Platform serves a signed scanner check mapping | iac | `models.iac.scanner_check_mapping_descriptor.ScannerCheckMappingDescriptor` |
| `ScannerObservations` | What a stage read from a scanner's report | iac | `models.iac.scanner_observations.ScannerObservations` |
| `LocalExceptions` | A project's own exceptions | iac | `models.iac.local_exceptions.LocalExceptions` |
| `ImageScannerReport` | The kept form of a Trivy or Grype image report | image | `models.image.scanner_reports.trivy.TrivyReport`, `…grype.GrypeReport` |
| `TrivyDatabaseMetadata` | The vulnerability database a Trivy scan used | image | `models.image.scanner_reports.trivy_database.TrivyDatabaseMetadata` |
| `PackageCounts` | How many packages a platform image holds | image | `models.image.package_counts.PackageCounts` |
| attached build record (OCI manifest) | A build's record and run statement attached to its image | image | `models.image.attached_build_record.read_attached_build_record` |

Every name in the last column is under `iltero_schemas`. A run statement, audit package statement and run list use
the predicate types `https://iltero.com/statements/run-close/v1`, `…/audit-package/v1` and `…/run-list/v1`.

A JSON Schema (a standard description of a JSON document's shape) for most kinds is in the package at
`iltero_schemas/json_schemas/<kind>.schema.json`, with `ImageScannerReport.trivy` and `ImageScannerReport.grype` for
the two image scanner reports. Each GitHub release attaches the same files and lists them in its `SHA256SUMS`. A
schema checks a document's shape only: a document that passes it can still be refused by its model.

Details: [docs.iltero.com](https://docs.iltero.com).
