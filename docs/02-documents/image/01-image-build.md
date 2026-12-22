# Image build

An image build record is a [record](../common/04-record.md) whose `change` describes one container image a pipeline
built and pushed (`activity: image_build`). Its one stage, `plan`, checks the pushed image before any deployment uses
it: the commit it was built from, its test reports, its vulnerability scans and the build's signed provenance.

An external image scan (`activity: external_image_scan`) has the same shape, for an image you did not build, such as a
vendor's. It names no test reports, no attestation and no build commit.

## Example

```json
{
  "change": {
    "activity": "image_build",
    "attestation": {
      "evidence_ref": "plan/attestation.sigstore.json",
      "sent_to_server": true,
      …
    },
    "build_commit": {
      "commit": "522bcd2faf422c60b9d20e64d7cd6d56600aec97",
      "evidence_ref": "plan/build-metadata.json",
      "read_from": "buildx_provenance",
      …
    },
    "image": {
      "digest": "sha256:ce6e14d85925a3af1a69a1ad71b2add0e89c28c79aacc70e7d4a966e31e0bd6e",
      "repository": "127.0.0.1:5000/acme/hello",
      …
    },
    "platform_digests": ["sha256:906da7c3e2fbdcc770aa397df52d3735d20505ae40e39f95b127845c9bbefcdc"],
    "vulnerability_scans": null,
    …
  },
  …
}
```

Trimmed from `src/iltero_schemas/vectors/records/image/tracked_run_build.json`. `…` marks a cut.

## Fields

| Field | Meaning |
| --- | --- |
| `image` | The image's repository and digest. |
| `platform_digests` | The digest of each platform's image, such as one for `linux/amd64` and one for `linux/arm64`. |
| `build_commit` | The commit the build tool's provenance names, and the file it was read from. |
| `reports` | The JUnit test reports the build was given, each with the counts the pipeline read from it. The image each report is about, and the counts, are the pipeline's word. The counts are of the report's `<testcase>` elements. The totals a `<testsuite>` states are not used, and a test case nested inside another is not counted. Each test case counts once: as an error, a failure or a skip, whichever applies first in that order. |
| `attestation` | The build's signed provenance, and whether it was sent to Iltero Platform to check. |
| `vulnerability_scans` | The Trivy or Grype scans of each platform image, or `null` when none was read. |

## Model and checks

- Models: `iltero_schemas.change_types.ImageBuild` and `iltero_schemas.change_types.ExternalImageScan`, read as part
  of the record. A kept scanner report is an `ImageScannerReport`.
- Vectors: the `records/image/` files named `*_build*` and `*_external_scan*`, `scanner_reports/image/`,
  `buildx/`, `attestations/` and `external_scans/`.

Details: [docs.iltero.com](https://docs.iltero.com).
