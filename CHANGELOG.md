# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

The first release of `iltero-schemas`, the contract every Iltero tool shares.

### Documents and formats

- Models for every contract document, each named by `apiVersion: iltero.com/v1` and its `kind`.
- The Change Assurance Record (CAR), its events and its evaluation inputs.
- Records of infrastructure changes, container image builds and image deployments.
- Records of a scan of an image another party built, and the image a scan run's statement names.
- Scan an accepted external image by its digest, and read the scan at its deploys.
- A record of an infrastructure change in a run the tool opened leaves its pre-deploy stage out of scope
  (`needs_the_server`).
- In a run the server opened, only the environment's policy can leave out an infrastructure change's pre-deploy
  stage, never the project's own configuration.
- A record for a production environment always expects its pre-deploy stage.
- Assertion ids and versions, record units and the paths a record cites now fit the file names of an audit package:
  shorter ids and versions, unit names for every unit, stricter cited paths, and no two cited paths that differ only by
  letter case or lie inside one another.
- A record as uploaded cites only files inside a folder of its own unit's folder.
- The pre-deploy stage of an infrastructure change keeps the details of the job that applies it.
- An approval a CI deployment review gave names the CI job it approved.
- A reader checks the build tool's metadata file an image build keeps against its image, tag and commit.
- Resource identities, policy sources and the trusted signing keys file.
- A reader's check of the resource identities a post-verify stage keeps, against the run and its drift check.
- A reader's check of the served bundle each stage keeps: read back under the reader's trust set, its key not revoked,
  its signature verified by the reader's own check, and its content and allowlist digests held against the stage and
  the assertions its events ran.
- A record package, which moves every kept file, passes every reader check its record passes.
- A record says what was checked and how it came out; it names no trust level, issuer, signature,
  compliance determination or retention.
- Each stage that loads the server's bundle names the digest of the trust data it checked the bundle against.
- The record package's rewrite of a record's paths, and the record it was packaged from.

### Canonical digests

- RFC 8785 canonical JSON and SHA-256 digests of documents, plans, assertion sets and changes.
- Plan digests keyed per run: keyed with the run's digest key in a run the server opened, and of the redacted plan
  in a run the tool opened.
- Digests of files a record keeps redacted, or never keeps, other than the state, are keyed in runs the server opens
  and named by no digest in runs the tool opens.
- State digests keyed in runs the server opens, and of the state as the record's redaction policy leaves it in runs
  the tool opens.
- Record ids derived from the run and the unit.
- The contract digest of the installed package.

### Assertion language and compiler

- `TechnicalAssertion` documents in YAML, with a strict parser and named limits.
- A compiler that turns an assertion into an Open Policy Agent (OPA) policy program, byte for byte the same each time.

### Starter assertions

- Thirty-four starter assertions, twelve of them built in.
- Vulnerability starters: every platform image of a built image scanned, and no critical or high vulnerability in a
  build or in the build a deploy uses, or none with a fix available.
- Five built-in checks of the job that applies an infrastructure change: the plan's age within its limit, the
  apply job approved after the plan-stage record was accepted, the saved plan file it holds, the plan the job reports
  rendering from that file, and the plan the run is held to. The Iltero CLI stops on any result of them other than a
  pass or not applicable, also in advisory mode.
- A built-in check that a re-plan the pipeline reports from the apply job acts on the same resources, with the same
  actions, as the evaluated plan, and a reader's recount of it from the plan the plan stage kept.
- The apply job's approval order is checked only where an approval of the apply job is required; a production
  environment always requires one.
- A starter that the job deploying a change ran from a pipeline definition its environment lists, failing when the
  environment lists none.
- A job started by a protected tag is admitted by its branch's listed pipeline definition.

### Evaluator pin

- The pinned OPA release, its binary digest for each platform, and the allowlist of functions a program may call.

### Redaction

- A redaction policy with built-in rules and a project's own paths, written out in each record.
- Redaction markers in place of hidden values, and a reader's check of a redacted document.
- The plan stage's redaction report says, for each value hidden under a resource change's after, whether the program
  that redacted it found it changed, unchanged, or did not compare it.
- A plan or a state that already holds an object a reader could take for a redaction marker is refused before it
  is redacted.
- A comparison of a re-plan with the evaluated plan, by the resources each would act on, naming hidden addresses
  by redaction markers.
- A build tool may keep the ids of a build's secrets in its metadata file and in its attestation's statement.

### Coverage and gaps

- Per-stage and per-record coverage, a verdict and an evidence status.
- Gaps for plan resources no check can reach, counted per provider source.
- Plan resources that create nothing outside the IaC tool left out of scope, unless an assertion names their type.

### Scanners and scanner check mappings

- Evaluations from Checkov and Trivy reports, checked again from the files a stage kept.
- A scanner report counts the results a stage could not read in three counts: malformed, hidden by redaction, and
  about inputs no check reads.
- The scanner pin: the Checkov, Grype and Trivy releases the Iltero CLI runs, and how it runs them.
- Scanner check mappings, the shipped starter mapping, and mappings read from a project's files.
- A record's or run statement's scanner requirements name only the scanners of its change type.
- The pin records the values the signing certificate states for each scanner release it holds.
- The pin records when it was written, and why a release younger than 14 days was pinned.
- The contract defines how the Iltero CLI runs Trivy and Grype over a container image and their vulnerability
  databases, on Linux and macOS only.
- The scanner pin's digest covers the pinned releases, every change type's runs and the publisher locations of the
  vulnerability databases.
- Readers of Trivy and Grype reports of a container image, and the image scanner report a stage keeps.
- Package counts, read from the CycloneDX file of a Grype run.
- A strict reader of a platform image's manifest, and of a scan layout's one-manifest index.
- The Linux distributions each image scanner is known to read packages of.
- The schema version and build time of a Trivy database, read from its metadata file.
- Limits of the image scanner reports, package counts and platform manifests a stage sends.
- An image index's attestation manifests must each name a platform image the index lists.
- The findings of a kept image scanner report in the contract's words, with severity and fix state.
- Whether a kept image scanner report is about its platform image, and the platform images of an image.
- The scan outcome rules: what one scanner's scan of one platform image shows, with the reasons it cannot decide.
- The age of a vulnerability database against the stage's reference time and an age limit.
- A vulnerability scan whose report is dated after a reference time taken after the scans ran, or whose database was
  built after the report, cannot decide its vulnerability checks, allowing 300 seconds for the runner's clock.
- In a run the server opened, a report dated after the end of the run differs from the run statement, and a database
  rebuilt between the stage's token and its scan is no longer unknown.
- The evaluation input part `vulnerability_findings`, of an image build and of an image deploy at its pre-deploy stage:
  what the vulnerability scans of each platform image found, with markers for what they could not decide.
- The Iltero CLI's Grype settings, compared where they can change what a kept Grype report shows.
- Vulnerability scans are kept: by an image build at its plan stage and by an image deploy at its pre-deploy stage.
- A record that names a vulnerability scan the Iltero CLI ran on a platform other than Linux or macOS is refused.
- The vulnerability scans an image build record can name, one per scanner and platform image, with the rules a record
  that names them must hold.
- A reader's check of an image build's vulnerability scans against the files its plan stage kept.
- An image deploy's accepted build names the vulnerability scans of each platform image, citing the files the build
  kept, and the scanner pin they ran under; a deploy of an accepted build in a run the server opened names the scanner
  groups and database age limit its environment sets.
- In a tracked run, a stage that holds vulnerability scans takes its reference time from the server; an image deploy's
  pre-deploy stage may take the time the server issued it its reply.
- A reader's check of an image deploy's cited vulnerability scans against the files its pre-deploy stage kept, with
  what they found worked out at the deploy.
- A platform image's vulnerability scans meet each scanner group only when a scanner of that group read it.
- In a local run, a scanner report about none of an image's platform images, or a Trivy report kept with no manifest,
  is recorded against each platform image its scanner has no report about, whatever platform each is of.
- In a local run, a scanner report or Grype package list the reader refused is named on its scan, with the reasons
  `scanner_report_refused` and `package_list_refused`; one refused package list may be named by several Grype scans.
- A reader refuses a kept evaluation input that nests more than 64 levels deep.
- A reader checks that a pre-deploy stage's input digest is the digest of the parts its kept evaluation inputs hold.
- A pre-deploy stage's redaction report hides no value in the parts its evaluation inputs hold.
- A reader checks that each kept evaluation input's commit review is the one its stage kept.
- The Trivy database downloads pass on the job's proxy and certificate settings, only when the job sets them.
- A served vulnerability database repository names its registry by a host name.
- Image scanner runs are not started with outbound connections blocked; the scanners are told not to connect, and each
  vulnerability database is checked by its digest.

### Exceptions

- A project's own exceptions file.
- Exceptions Iltero Platform serves a run, with a reader's check of the kept copy.
- A served exception carries the tracking reference its requester gave, or none.
- An environment can accept an image by its repository and digest in place of an accepted build, asked for and
  approved by two users; a deploy of it passes the build check through the acceptance, the run statement signs it, and
  an environment can refuse an acceptance approved by the run's starter.
- An accepted build and an accepted external image name the platform of each platform image, and a platform an image
  index names is plain text of bounded length.
- A scan file the reader refused is named by its name and size only; the record keeps no digest of it.
- Exceptions about the findings of an image deploy's vulnerability scans, for the builds of one source repository or the
  external images of one image repository.
- An image deploy's pre-deploy stage applies the exceptions Iltero Platform serves it to its failed vulnerability
  checks, which are covered only when no platform image or finding is left undecided.

### Signed bundles and mappings

- Signed assertion bundles and signed scanner check mappings, checked against the trusted signing keys.
- Reading a run's pinned bundle and mapping back.
- The form of a signing key's id, published as `KEY_ID_PATTERN`.
- A served scanner check mapping is signed by the key that signed its stage's bundle.
- Each signing key names what it signs, check definitions, run statements or the list of files of an audit package,
  and the server it belongs to.
- An operator trust file adds the signing keys of a self-hosted server to Iltero's.

### Run statement

- The run statement a server signs when a run ends, its envelope, and its verification.
- One signed envelope and one set of in-toto statement parts, shared by every statement the contract signs.
- A comparison of a record with its run statement.
- Comparing a record with its run statement lists a scanner report of a tracked image build written before the
  stage's token was issued.
- A run statement that says the server issued a stage its reply before its token fails the record's reference time.
- An administrator chooses which checks stop the pipeline in advisory mode; the run statement signs the list and each
  record's stages name it.
- A run statement names the contract version each record was accepted or refused under.
- A run statement may name no unit for a run that held none, however it ended; it then lists each expected stage
  never accepted with no unit.
- A run statement names an excluded assertion's reason as the environment's policy, with the digest of its words.
- A run statement's retention names the days an environment's policy adds, and ends that many days after the run.
- A run statement lists each document a stage was to send beside its record that the server never accepted.
- A run statement may list a refused upload whose token named no unit, and, in an image build or deploy run, a
  refused record with no unit; a unit that only a refusal names is never one of the run's units.
- A run statement names the upload that exceeded the run's upload budget, with the digest of its bytes, in its own
  field, and lists at most 16384 refused records and refused uploads together.
- Comparing a record with its run statement notes a record that may have been refused for the upload budget, or whose
  upload exceeded it, and leaves out the unit difference for a record listed as refused.
- A run statement's settings name the required assertions of every stage the run expects.
- A run statement may name no accepted build for a unit of an image deployment the server accepted no build for.
- Comparing a record with its run statement finds required assertions a stage left out that the statement does not
  list as unanswered.
- A stage that takes the server's time is compared with the time the run statement signs for that stage: when the
  server issued its token, or its reply.
- A record of a run the server opened takes the server's time only at a stage its activity binds a signed time to.
- A run statement's settings name the vulnerability databases served an image build with their age limit, and an
  image deploy's age limit; each age limit names where it came from and the policy version that set it.
- A served vulnerability database names who chose where it is downloaded from and the publisher location it was seen
  at, one of a closed list of publisher locations for each scanner and database; a database downloaded from a mirror
  is one the organization declared.
- A vulnerability database's registry address holds no user information, query string or fragment.
- A vulnerability database age limit is at most 30 days.
- A run statement's settings say whether an exception approved by the run's starter, or by someone the server could not
  tell apart from them, is recorded or refused; the report shows the setting and flags a kept copy that holds one.
- A record compared with its run statement fails its scanner reports when a stage names other scanner groups,
  vulnerability databases, database age limit or scanner pin than the statement signs, or an image deploy names another
  accepted build; an image deploy's databases and scanner pin are compared with its accepted build.
- A server may re-issue a run statement whose key was revoked, signed with another of its keys.
- The verified source, now the identity of the stage's own job, and each CI job a run statement signs name the pipeline
  definitions the run and the job ran from; a run statement's settings and an input's environment name the definitions
  the environment allows, and a record whose inputs name another CI job than the statement differs from it.
- A check that a re-issued run statement keeps the subjects and predicate of the statement it replaces.
- The audit package statement: a signed list of the files of an audit package, each with its digest and size, and its
  re-issue, and a check that a re-issued package keeps what it must of the package it replaces.
- A reader's check of an audit package statement: its key, signature, server and issue time, and the key it replaces.
- A reader of an audit package's archive: it reads the archive as a stream and checks each file against the signed
  statement.
- A reader's check of the runs an audit package holds: each run folder and its records, the files a record cites, and
  the words a reader prints of what verifying checks and does not show.
- A comparison of a record with its run statement says when it could not compare the CI job of a stage's evaluation
  inputs because a kept input is missing.
- A re-issued audit package is also checked against the key that signed the package it replaces.
- A unit name may not be a name Windows reserves for a device.

### Verification report

- The verification report: twenty properties of a record, each with a state and a reason.
- The verifier assigns a record's trust level from its run statement and names the key that signed it.
- A property is verified only where a signature the verifier checked covers it.
- Properties for the served bundle's signature and for the bundle the run was held to.
- Six report properties about the job that applies an infrastructure change, with the results a verifier gives them.
- Stage completeness fails for a document the server never accepted, and the report counts those documents.
- The report names how many units the run was held to and the upload that exceeded the run's upload budget, as the
  run statement names them.
- The scanner reports property gives results for container images: a build that names no vulnerability scan
  (`no_scanner_report`), a required scanner group that read no platform image, a deploy of a run the tool opened, and
  scanner settings and vulnerability databases only the record states.
- The report names what a re-issued run statement replaces, the key that signed it, and when it was re-issued.
- The report shows the settings of a run statement that holds for the record, for a reader to take the age limit's
  source from.

### Display words

- The words every report shows, with their digest, and a function that fills their placeholders.
- The reasons a stage stops with no record, with a next step for each.
- Display notes for vulnerability scans: a gap at a deployment that comes from the build's scans, each finding an
  exception does or does not cover, the oldest vulnerability database's age and the age limit's source, a scan of
  another image, and a report whose scanner settings were not checked.
- Finding lines show each value as code (Markdown or HTML), the exception a note about an uncovered finding names is
  given with its reason, findings no exception covers have an order, and a note says when a failed check can list only
  the findings an exception covers.
- Display words for an audit package: its signer, a package that replaces another, and a record that differs from its
  run statement while its cited files are left out.

### Conformance vectors

- Conformance vectors for every document, digest, compiled program and check, shipped in the package.
- Valid record cases keep the files they change.
- The trust sets the kept-bundle and run statement cases name are defined in the vectors' `trust_sets.json` files.
- The key that signed the sample served scanner check mapping has a development trust file of its own.
- A tracked image build record vector.
- A local and a tracked record vector of a scan of an image another party built.
- Deploy record vectors that cite a scan of an accepted external image, and vectors for the choice of the scan run.
- A local image build record vector with real Grype and Trivy scans.
- A sample audit package that holds every file its record cites.
