# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Report a security vulnerability in `iltero-schemas` privately, by email.

**Do not open a public GitHub issue for a security vulnerability.**

### How to report

Email **<security@iltero.com>** with:

- A description of the vulnerability
- Steps to reproduce the issue
- What an attacker could do with it
- Any suggested fixes (optional)

### What to expect

- **Acknowledgment**: Iltero acknowledges receipt within 2 business days
- **Assessment**: Iltero assesses the vulnerability within 5 business days
- **Resolution**: Iltero aims to release a fix within 30 days for confirmed vulnerabilities
- **Disclosure**: Iltero coordinates public disclosure with you after the fix is released

### Scope

In scope:

- A record, run statement, run list, audit package or other document that the package accepts and should refuse
- A signature check that accepts a signature it should refuse
- Canonical bytes, a digest or a compiled program that differs between machines for the same input
- An archive entry the package accepts whose name is absolute, leaves the archive's root, or is not a plain file
- A suspected lost or compromised Iltero signing key, or a key in the shipped trust file that should not be trusted

Out of scope:

- Vulnerabilities in a dependency (report them to its maintainers)
- Issues in the Iltero CLI or Iltero Platform that do not come from this package

## Revoked signing keys

The trusted signing keys file this package ships lists the keys that sign what Iltero Platform serves and signs, each
for one purpose. A lost or compromised key is revoked in a new release whose trust file marks it `revoked`. A revoked
key's signatures never verify again, whenever they were made.

- Each revocation is published as a GitHub security advisory on the `iltero-schemas` Python package, naming the key id
  and the affected versions.
- Move your exact pin to the release that revokes the key. Users of the Iltero CLI move to a CLI release built on it.
- Iltero Platform re-issues, under another key, the run statements, run lists and audit packages it still keeps, each
  naming the reason `signing_key_revoked`. One it no longer keeps is not re-issued.
- A key of the `check_definitions` purpose signs assertion bundles and scanner check mappings. Once it is revoked,
  the verification report of a record whose bundle it signed never again gives `bundle_signature` the state
  `verified`, and no scanner check mapping it signed passes its signature check. Neither is ever re-issued.
