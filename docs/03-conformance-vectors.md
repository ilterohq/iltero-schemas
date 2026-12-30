# Conformance vectors

A conformance vector is a sample input with the exact output a program that follows the contract must give. The
vectors ship inside the package, under `src/iltero_schemas/vectors/`, and you reach them at run time as
`iltero_schemas.vectors.VECTORS`. A program that reproduces every vector of the version it pins follows the
contract. A program that fails one must fail its build.

## Folders

The table lists every folder.

<!-- folders:start -->
| Folder | What it holds |
| --- | --- |
| `admission/` | Images with their attached build record, and whether a program must admit each one, and why. |
| `apply_job_timing/` | Apply job details and approvals, and the plan age and approval counts a program works out. |
| `arguments_left_out/` | Real Terraform plans, and the arguments a program must read as left out of their code. |
| `arguments_that_refer_to_a_resource/` | Real Terraform plans, and the arguments that refer to one other resource. |
| `assertion_applicability/` | Assertions and activities, and whether each activity evaluates each assertion. |
| `assertion_origins/` | Changes to an event, and whose assertion it evaluated, whichever key signed its bundle. |
| `assertions/` | Assertion documents that a program compiles and evaluates. |
| `assertions_invalid/` | Assertion documents a program must refuse, with the path and message of each refusal. |
| `attached_build_records/` | Image manifests holding a build record, and the record and run statement layers of each. |
| `attached_build_records_invalid/` | Image manifests that a program must refuse, with the refusal message. |
| `attestations/` | Build-provenance attestation files, and the image digests each names or why it is refused. |
| `audit_package_archives/` | Audit package archives, and what reading each gives or why it is refused. |
| `audit_package_period_reports/` | The facts of a period report for an audit package: counts, gaps, exceptions. |
| `audit_package_population_tables/` | The runs and units an audit package and its run lists name, as CSV files. |
| `audit_package_reissues/` | Pairs of audit packages, and the differences found when one replaces the other. |
| `audit_package_runs/` | Audit package file lists, the runs a program finds in them, and the problems to report. |
| `audit_package_with_cited_files/` | A signed audit package statement that lists a record and the files it cites. |
| `audit_packages/` | A sample audit package with its signed statements, files and digests. |
| `audit_packages_invalid/` | Audit package statements a program must refuse, with the message. |
| `audit_packages_valid/` | Signed audit package statements that must verify under their trust sets. |
| `audit_packages_with_given_files/` | Audit packages with their cited files given beside them, and each trust level. |
| `audit_packages_with_run_lists/` | Audit packages read with their run lists, and the problems or months to report. |
| `buildx/` | Docker Buildx metadata files, and the image digest and commit that reading each gives. |
| `canonical/` | Values with their canonical bytes and digests, and digest cases of plans, changes and files. |
| `compiler/` | Each assertion's abstract syntax tree (AST), digests and Rego, to reproduce byte for byte. |
| `contexts/` | Valid evaluation contexts, with the digest of each. |
| `contexts_invalid/` | Changes to a context that a program must refuse, with the message. |
| `csv_files/` | Rows of cells and the CSV file they give, with quoting and formula guarding. |
| `display_words/` | Sentence entries and their values, with the exact text a program must show. |
| `evaluation/` | Compiled assertions with an input, and the result the pinned Open Policy Agent must give. |
| `evaluation_fields/` | Policy answers, and the evaluation fields a program must write for each. |
| `evaluation_input_redaction/` | Evaluation inputs, a redaction policy for each, and the values it would still hide. |
| `evaluation_inputs/` | The inputs of an image stage worked out from its record, or the reason they cannot be. |
| `events/` | Valid evaluation events, with the digest of each. |
| `external_scans/` | Image scans, and the scan coverage, scan age and external image facts a program works out. |
| `identities/` | The resource identities document, with its digest. |
| `identities_invalid/` | Changes to the resource identities that a program must refuse, with the message. |
| `identities_valid/` | Changes to the resource identities that a program must accept. |
| `identity_resolution/` | Cloud identifiers, and the resource each resolves to from the applied resource identities. |
| `input_event_ties/` | Evaluation inputs and evaluations, and the problem found when they do not belong together. |
| `kept_assertion_applicability/` | Records with edited kept assertions, and the applicability problems to report. |
| `kept_attestations/` | Image build records with their kept attestation, and the problems to report. |
| `kept_build_metadata/` | Image build records with their kept metadata, and the problems to report. |
| `kept_bundles/` | Records with their kept assertion bundles and trust sets, and the problems to report. |
| `kept_files/` | The files each record and case keeps, by path: write them beside the record before reading. |
| `kept_identities/` | Records with their kept identities, and the problems to report. |
| `kept_inputs/` | Records with edited kept evaluation inputs, and the problems to report. |
| `kept_plans/` | Records with their kept plans, and the plan digest problems to report. |
| `kept_sent_documents/` | Records with an edited document their stage sent, and the problems to report. |
| `local_exceptions_invalid/` | Local exceptions that a program must refuse, with the message. |
| `numbered_files/` | Evaluations cut into numbered files, the lists of those files, and the problems to report. |
| `opa/` | The built-in functions a compiled policy must not call, and how the pinned Open Policy Agent is called. |
| `opa_output/` | Printed Open Policy Agent output, and the answers a program must read from it. |
| `plan_stage_recounts/` | Records with their kept plan and what the stage read from it, and the problems to report. |
| `policy_result_differences/` | Records with policy results decided again, and the differences a program must find. |
| `raw_plans/` | Raw Terraform plans, and the record whose plan digest each must reproduce. |
| `raw_states/` | Raw Terraform states, and the record whose redacted state digest each must reproduce. |
| `records/` | Complete records, with the digest of each. |
| `records_integrity_failed/` | Changes to a record that its integrity checks must catch, with the problems. |
| `records_invalid/` | Changes to a record that a program must refuse, with the message. |
| `records_valid/` | Changes to a record that a program must accept. |
| `redaction/` | Documents with the redaction policy, and the redacted copy a program must make. |
| `redaction_problems/` | Redacted documents, and the values a program finds the policy would still hide. |
| `replan_recounts/` | Records with their kept plans, and the re-plan recount problems to report. |
| `reports/` | Verification reports, as the verifier writes them for a record, with their digests. |
| `reports_expected/` | The result each property of a record must have in a verification report. |
| `reports_invalid/` | Changes to a report that a program must refuse, with the message. |
| `run_digest_keys/` | The published test key the keyed digests of tracked-run vectors use; never a real run's key. |
| `run_list_chains/` | Chains of signed run lists with their run statements and records, and the problems to report. |
| `run_list_reissues/` | Pairs of run lists, and the differences found when one replaces the other. |
| `run_lists/` | Sample signed run lists, with their trust sets and the digest of each. |
| `run_lists_invalid/` | Run lists a program must refuse, with the message or the reason. |
| `run_lists_valid/` | Signed run lists that must verify, with their month, listing and run count. |
| `run_statement_reissues/` | Pairs of run statements, and the differences found when one replaces the other. |
| `run_statements/` | Signed run statements, with the digest of the payload of each. |
| `run_statements_invalid/` | Signed run statements that a program must refuse, with the reason. |
| `run_statements_valid/` | Signed run statements that must verify under their trust sets. |
| `runtime_evaluation_files/` | The first numbered file of evaluations in each runtime check record. |
| `runtime_evaluation_files_invalid/` | Changes to an evaluation file that a program must refuse, with the message. |
| `runtime_resolution_files/` | The first numbered file of resolutions in each runtime check record. |
| `runtime_resolution_files_invalid/` | Changes to a resolution file that a program must refuse, with the message. |
| `saved_plans/` | A saved Terraform plan file that a record names by its digest. |
| `scan_documents_invalid/` | Image scan files and served databases a program must refuse, with the message. |
| `scanner_check_mapping_descriptors/` | Signed descriptors of a scanner check mapping the server serves. |
| `scanner_check_mapping_descriptors_invalid/` | Descriptors that a program must refuse, with the message. |
| `scanner_check_mappings/` | Scanner check mappings, with the digest of each. |
| `scanner_check_mappings_invalid/` | Changes to a scanner check mapping that a program must refuse, with the message. |
| `scanner_check_mappings_project_invalid/` | Project scanner check mappings a program must refuse, with the message. |
| `scanner_check_mappings_served_invalid/` | Changes to a served scanner check mapping, and the problems to report. |
| `scanner_evidence/` | Records with their kept scanner reports, and edits to each with the problems to report. |
| `scanner_observations/` | Scanner observations read from reports, with the digest of each. |
| `scanner_reports/` | Scanner reports, and the kept copy and observations each gives, or why it is refused. |
| `scanner_results_not_required/` | Plan checks, and whether each lacks a scanner result the run did not require. |
| `scanner_run_fills/` | Scanner runs filled with their values: the arguments, environment, files and folder. |
| `scanner_verdicts/` | Scanner checks and observations, and the status and reason each gives a subject. |
| `sent_document_splits/` | Stage files with sizes and limits, split into files within the limits and over one. |
| `sent_documents_invalid/` | Sent documents and size limits that a program must refuse, with the message. |
| `sent_documents_valid/` | Sent documents and size limits that a program must accept. |
| `served_exceptions/` | Valid served exceptions, with the digest of each. |
| `served_exceptions_invalid/` | Changes to served exceptions that a program must refuse, with the message. |
| `served_exceptions_kept/` | Records and their kept copies of served exceptions, and the problems to report. |
| `served_input_parts/` | Evaluation inputs, and the problems found where they differ from what the server served. |
| `signing_keys/` | Signing keys files: the public test keys the signed vectors verify under, and sample files. |
| `subjects/` | Subjects with their identities, and the key, a digest, that a program must compute for each. |
| `unit_records/` | Records of one unit cut after each stage, and where they disagree. |
| `unsigned_audit_package_archives/` | Unsigned audit package archives, and what reading each gives or refuses. |
| `unsigned_audit_package_statements/` | Unsigned audit package statements, read or refused with a reason. |
| `values_only_a_server_supplies/` | Checks, and whether each is unknown for want of a value from a server. |
| `vulnerability_exceptions/` | Vulnerability findings and exceptions, and the outcome a program gives each finding. |
| `vulnerability_findings/` | Image scans, and the vulnerability findings a program must build from them. |
<!-- folders:end -->

Each document folder has a `digests.json` that gives the digest of each file, keyed by its path in the folder.

## How a case is written

Most folders that test refusals hold a `cases.json`, some of them one in `iac/` and one in `image/`. Each case names a
base document, the values to change, and what must happen:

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
  --capabilities ./capabilities.json \
  --data ./ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC.rego \
  --stdin-input \
  'data.iltero.assertions["ILT.IAC.RESOURCE.AWS.RDS.NOT_PUBLIC"].evaluate' < ./input.json
```

`capabilities.json` ships as `iltero_schemas/opa/capabilities.json` (`iltero_schemas.opa.CAPABILITIES`), the `.rego`
file is in `compiler/`, and `input.json` is a case's `input` from `evaluation/`. OPA returns a list of one result.

Before every run, compare the SHA-256 of the OPA binary with the digest `iltero_schemas.opa.OPA_RELEASE_PIN` gives
for your platform, and refuse a binary that differs.

Vectors belong to the version that ships them. To upgrade, move your exact pin and reproduce the new version's
vectors.

Details: [docs.iltero.com](https://docs.iltero.com).
