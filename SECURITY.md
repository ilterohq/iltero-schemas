# Security policy

## Supported versions

Only the most recent release receives security fixes. Each fix ships in a new, higher version. Release candidates
(`X.Y.ZrcN`) are for trials only.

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
- A suspected lost or compromised Iltero signing key

Out of scope:

- Vulnerabilities in a dependency (report them to its maintainers)
- Issues in the Iltero CLI or Iltero Platform that do not come from this package

## Revoked signing keys

Each server signs every document with one key. Its signing keys file lists the public key in use, and the older ones
marked `retired` or `revoked`, so earlier signatures can still be judged. This package ships no key: you give a
verifier the file of the server whose signatures you check. A lost or compromised key is revoked in a new issue of that
file. A revoked key's signatures never verify again, whenever they were made, for a reader who has the new file.

- Replace your copy of the file with the server's current file. A verifier that still holds an earlier issue
  cannot show that the key was revoked; the verification report names the issue it used, by its dates and digest.
- Copy the file unchanged, because its digest covers its exact bytes. A copy with a lost final newline or changed line
  endings lists the same keys but has another digest.
- Keep the earlier issues with the records and reports that name them.
- A server can re-issue, under another key, the run statements, run lists and audit packages it still keeps, each
  naming the reason `signing_key_revoked`. Ask its operator which ones are re-issued. The others no longer verify.
- Assertion bundles and scanner check mappings are never re-issued. A record whose bundle the revoked key signed fails
  its integrity check, with the reason `integrity_failed` in the verification report, even when its run statement is
  re-issued under another key. This does not show that the record was changed. In the same way, no scanner check
  mapping the key signed passes its signature check. Image admission refuses every image whose build used such a
  bundle, or whose attached run statement the key signed, so build those images again.
