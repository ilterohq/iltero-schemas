# Image admission

An admission decision says whether to run an image that a tracked build checked. A program that is about to run
the image asks for it. The answer rests on documents attached to the image itself, so it needs no call to Iltero
Platform.

After a tracked build, the build's record and its run statement are attached to the image as an Open Container
Initiative (OCI) manifest: the attached build record. It has two layers, the record and the run statement's envelope.

## Example

The attached build record, trimmed from `vectors/attached_build_records/tracked_run_build.json`:

```json
{
  "artifactType": "application/vnd.iltero.build-record.v1+json",
  "layers": [
    {
      "digest": "sha256:e51373d8b02f3b779de140dc9b786056f5d3041d92e445a97c44bf7dd8b53a54",
      "mediaType": "application/vnd.iltero.change-assurance-record.v1+json",
      "size": 18518
    },
    {
      "digest": "sha256:41221b479bd9cf2257f9cfa51152107d0ac7c9109f9b3746b72c297c4932d6ea",
      "mediaType": "application/vnd.dsse.envelope.v1+json",
      "size": 4918
    }
  ],
  "mediaType": "application/vnd.oci.image.manifest.v1+json",
  "schemaVersion": 2,
  "subject": {
    "digest": "sha256:ce6e14d85925a3af1a69a1ad71b2add0e89c28c79aacc70e7d4a966e31e0bd6e",
    "mediaType": "application/vnd.oci.image.index.v1+json",
    "size": 1024
  },
  …
}
```

A decision, from the first case of `vectors/admission/image/cases.json`:

```json
{
  "admitted": true,
  "reason": "admitted",
  "image_digest": "sha256:ce6e14d85925a3af1a69a1ad71b2add0e89c28c79aacc70e7d4a966e31e0bd6e",
  "run_id": "0b9f3c52-6c1e-4d3a-9f0e-2a7d5b1c8e43",
  …
}
```

## How it decides

The image is admitted only when all of these hold:

- the attached record is the record its run statement lists as the one that counts;
- the run statement's signature holds against the keys you trust;
- the record says the checks Iltero Platform required of the build were met, with its evidence whole;
- the build meets what you expect, such as an allowed pipeline definition.

The first check that fails decides, and its `reason` names it. Any error means the image is not admitted.

## Functions and checks

- `iltero_schemas.admission.admit_image` decides; it reads no network and no clock.
  `iltero_schemas.models.image.attached_build_record.read_attached_build_record` reads the manifest.
- You supply the ES256 signature check, as for a run statement.
- Vectors: `admission/image/cases.json`, `attached_build_records/` and `attached_build_records_invalid/`.

Details: [docs.iltero.com](https://docs.iltero.com).
