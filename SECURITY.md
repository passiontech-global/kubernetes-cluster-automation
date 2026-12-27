# Security Policy

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities.

Instead, report suspected vulnerabilities privately via GitHub Security
Advisories on this repository:
<https://github.com/passiontech-global/kubernetes-cluster-automation/security/advisories/new>

Include:

- Affected module or app (for example `apps/node-host-agent` or `libs/hostkit`).
- Version or commit SHA and minimal reproduction steps.
- Impact assessment (privilege level, network exposure, or affected cluster contract).

## Supported Versions

Security fixes are applied to the latest release of each app on `main`
(`<app>/vX.Y.Z`). Older release tags are not backported.

## Supply Chain

- Release container images and binary archives are built with `govulncheck`
  and repository contract guards enforced prior to publish.
- Releases attach SPDX SBOMs and SLSA build provenance attestations via
  GitHub artifact attestations (`actions/attest-build-provenance`).
