# Image admission

An admission decision says whether to run an image that a tracked build checked. A program that is about to run
the image asks for it. The answer rests on documents attached to the image itself, so it needs no call to Iltero
Platform.

After a tracked build, the build's record and its run statement are attached to the image as an Open Container
Initiative (OCI) manifest: the attached build record. It has two layers, the record and the run statement's envelope.

## Example

The attached build record, trimmed from `src/iltero_schemas/vectors/attached_build_records/tracked_run_build.json`:

```json
{
  "artifactType": "application/vnd.iltero.build-record.v1+json",
  "layers": [
    {
      "digest": "sha256:285dbfafe299a50af1eb5a47f052d524f7c2c88e762c603ee3dd17016980049e",
      "mediaType": "application/vnd.iltero.change-assurance-record.v1+json",
      "size": 18582
    },
    {
      "digest": "sha256:7f8ce3183f07fc0bc537b61b821de4aff2275faa94d9af95ae2c781def6687ab",
      "mediaType": "application/vnd.dsse.envelope.v1+json",
      "size": 5658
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

A decision, from the first case of `src/iltero_schemas/vectors/admission/image/cases.json`:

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

You give admission your signing keys file, which lists the public keys the server signs with. The image is admitted
only when all of these hold:

- the run statement's signature holds against the keys in that file;
- the attached record is the record its run statement lists as the one that counts;
- the file lists the key that signed the assertion bundle Iltero Platform served the build;
- the file does not list that key as revoked, whenever the build ran (a retired key is still accepted);
- the record says the checks Iltero Platform required of the build were met, with its evidence whole;
- the build's run closed and left no required result or document missing;
- the build ran on the server, for the organization and in a repository you expect, meets anything else you expect, such
  as an allowed pipeline definition, and its record names this image.

The first check that fails decides, and its `reason` names it. Any error means the image is not admitted.

The reason `bundle_signing_key_not_held` means that your signing keys file does not list the key that signed the
build's assertion bundle. Your file may be out of date: get the current one from the server that opened the build's
run, then ask again. If the key is still not listed, do not run the image, and ask the server's operator about the key.
If your file does not list the run statement's key either, the reason is `run_statement_not_verified`, and you do the
same.

## When a signing key is revoked

Once your signing keys file lists a key as revoked, every image whose assertion bundle that key signed is refused, with
the reason `bundle_signing_key_revoked`. So is every image whose attached run statement it signed, with the reason
`run_statement_not_verified`, which is checked first. This includes an image that a running workload is started with
again, and an older image you roll back to. The refusal does not show that an image is unsafe.

Get the current signing keys file from the server. Before you give it to admission, list the images the key affects
and build each one again in a new tracked run. Do this quickly: until admission has that file, it still trusts the
revoked key.

## Functions and checks

- `iltero_schemas.admission.admit_image` decides; it reads no network and no clock.
  `iltero_schemas.models.image.attached_build_record.read_attached_build_record` reads the manifest.
- You supply the ES256 signature check, as for a run statement.
- Vectors: `admission/image/cases.json`, `attached_build_records/` and `attached_build_records_invalid/`.

Details: [docs.iltero.com](https://docs.iltero.com).
