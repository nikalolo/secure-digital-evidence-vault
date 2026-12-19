# Security policy

## Supported versions

Only the latest commit on `main` is supported. There are no released versions.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately through
GitHub's [private report form](https://github.com/nikalolo/secure-digital-evidence-vault/security/advisories/new).

Please include:

- the affected commit and component
- steps to reproduce, or a small proof of concept
- the impact you expect

Use synthetic data only. Never attach real evidence, personal data, passwords or
encryption keys. Test only against your own local instance; see the
[local setup guide](docs/local-setup.md).

## Before you report

The [security model](docs/security-model.md) and the README's
[known limitations](README.md#security-assumptions-and-known-limitations) describe
what the project does not protect against. A way around a documented control is
always worth reporting.
