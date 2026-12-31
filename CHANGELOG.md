# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

- Changed: a runtime check now says a cloud resource may be managed when a unit has an unresolved Terraform `awscc`
  resource that could be it.
- Changed: the field `resource_arns` of `ProwlerReading` is renamed `resource_identifiers`.

## [0.1.0] - 2026-12-30

- The first release of `iltero-schemas`, the contract the Iltero CLI, Iltero Platform and third-party verifiers share.
