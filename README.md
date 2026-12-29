# iltero-schemas

`iltero-schemas` is the Python package that defines the documents Iltero programs exchange: the rules they check
(assertions), the record of each change, and the statements Iltero Platform (Iltero's server, or a compatible
self-hosted one) signs. The Iltero CLI, Iltero Platform and any third-party checker use the same package, so they
compute the same bytes and digests for the same document. It also holds the canonical digest functions and the
pinned Open Policy Agent (OPA) release every Iltero program runs.

| You are | You use this package to |
| --- | --- |
| A platform engineer running the Iltero CLI | Nothing directly: the CLI installs the exact version it needs. |
| An auditor or verifier | Read a record with the same rules the CLI and Iltero Platform used. |
| The author of a tool that reads or writes Iltero documents | Validate each document, compute its digest, and reproduce the conformance vectors. |

## Install

```bash
pip install "iltero-schemas==X.Y.Z"
```

Python 3.11 or later is required. Pin one exact version: two versions may give different digests for the same
document.

## Read a record

A record is a JSON file. Read it with its model before you use any value in it. The model refuses any record the
contract does not allow.

```python
from pathlib import Path

from iltero_schemas.canonical import digest_of
from iltero_schemas.models.common.car import CAR

text = Path("./record.json").read_text(encoding="utf-8")
record = CAR.model_validate_json(text)
print(record.run.opened_by)  # "server" for a tracked run, "local" for a local run
print(record.verdict.value)  # met, not_met, undecided or incomplete
# The digest a run statement names, for a record as uploaded, not one from an audit package:
print(digest_of(record.model_dump(mode="json", by_alias=True)))
```

Reading a record this way checks its shape and its own rules, not who wrote it. The Iltero CLI also checks a record
against the files it kept and against its run statement.

## How Iltero works

- You write an [assertion](docs/02-documents/common/01-assertion.md), a rule in YAML, and this package compiles it
  into a policy for Open Policy Agent (OPA).
- At each stage of a change, the policy runs over an
  [evaluation input](docs/02-documents/common/02-evaluation-input.md) and gives an
  [event](docs/02-documents/common/03-event.md).
- The events of one change go into a [record](docs/02-documents/common/04-record.md).
- In a tracked run, Iltero Platform signs a [run statement](docs/02-documents/common/05-run-statement.md) when the run
  ends.
- A verifier writes a [verification report](docs/02-documents/common/06-verification-report.md), which gives the
  record a trust level.

[How Iltero works](docs/01-how-iltero-works.md) walks through each step with an example.

## Documentation

- [Documentation index](docs/README.md)
- [Security policy](SECURITY.md)
- Full documentation: [docs.iltero.com](https://docs.iltero.com)

## License

Apache-2.0. See [LICENSE](LICENSE).
