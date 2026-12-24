# Image deploy

An image deploy record is a [record](../common/04-record.md) whose `change` describes one container image deployed to
one environment (`activity: image_deploy`). Its stages check the image before the deployment (`pre_deploy`), what the
pipeline reports it deployed (`post_deploy`), and what the workload runs afterwards (`post_verify`).

In a tracked run, at `pre_deploy`, Iltero Platform serves the build it accepted for the image, or an external image
it accepted. The deploy is checked against that build's record and scans, not against the pipeline's word.

## Example

```json
{
  "change": {
    "accepted_external_image": null,
    "activity": "image_deploy",
    "build": {
      "record_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "verified_commit": "c84e7a1000000000000000000000000000000000",
      …
    },
    "deployment": {
      "digest": "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
      "reported_by": "pipeline",
      "repository": "docker.io/library/nginx"
    },
    "digest": "sha256:10b772ac7ca400b08750f6d0d8aba5062dd1c50822a5cf745374b009d9a09c1b",
    "drift_check": {
      "containers_read": [
        {
          "compared": true,
          "digest": "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
          "name": "api",
          …
        },
        …
      ],
      "workload": {
        "kind": "deployment",
        "name": "api",
        "namespace": "payments",
        "platform": "kubernetes",
        …
      },
      …
    },
    "image": {
      "digest": "sha256:65645c7bb6a0661892a8b03b89d0743208a18dd2f3f17a54ef4b76fb8e2f2a10",
      "repository": "docker.io/library/nginx",
      …
    },
    …
  },
  …
}
```

Trimmed from `src/iltero_schemas/vectors/records/image/tracked_run_deploy_rolled_out.json`. `…` marks a cut.

## Fields

| Field | Meaning |
| --- | --- |
| `digest` | The change digest: one image, of one unit, for one environment. |
| `image` | The image to deploy, by its repository and digest. |
| `build`, `accepted_external_image` | The build or the external image Iltero Platform accepted for this environment. At most one is set. |
| `deployment` | The image the pipeline reports it deployed. |
| `drift_check` | One reading of the workload after the deployment: each container and the image it runs. |
| `vulnerability_scan_settings` | The scanners the run requires and the oldest vulnerability database it accepts. |

## Model and checks

- Model: `iltero_schemas.change_types.ImageDeploy`, read as part of the record.
- Vectors: the `records/image/` files named `*_deploy*`, `vulnerability_findings/` and `vulnerability_exceptions/`.

Details: [docs.iltero.com](https://docs.iltero.com).
