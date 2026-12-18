"""Models of container image builds and deploys: how an image is named (``naming``), the test and scan reports a build
was given (``build_reports``), a Docker Buildx metadata file (``buildx``), the list of a build's secret ids a Buildx
metadata file or an attestation may hold (``build_secrets``), a build's attestation (``attestation``), a deployment
of a built image (``deploy``), a Kubernetes workload it runs in (``kubernetes``), the reports of a container image
scanner a stage keeps (``scanner_reports``), the package counts of a scan (``package_counts``), a platform image's
manifest (``platform_manifest``), the distributions a scan can show it read (``distributions``), and the limits of
the documents a scanning stage sends (``sent_document_limits``)."""
