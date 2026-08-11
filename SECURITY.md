# Security Policy

BountyStrike is an offensive-security research runtime. We take the security of
the platform itself as seriously as the findings it produces.

## Reporting a vulnerability

Please report suspected vulnerabilities in BountyStrike **privately** via GitHub
Security Advisories on this repository. Do not open public issues for security
reports.

Include:

* affected commit / release and deployment mode (Community, self-hosted)
* reproduction steps or a proof of concept
* impact assessment (scope escape, sandbox escape, evidence tampering, credential
  disclosure, cross-tenant access, etc.)

We aim to acknowledge within 72 hours and to provide a remediation or mitigation
plan within 14 days for confirmed issues.

## Scope of concern

The following are treated as **critical** defects:

* any path by which a worker, skill, or model can influence a scope/authorization
  decision (the Engagement Authority must be the sole authority)
* any sandbox or tool-gateway escape
* any way to mark a finding `validated` without the independent validation plane
* any evidence-bundle tampering that verification does not detect
* any credential or secret reaching model context, logs, or another tenant

## Out of scope

* vulnerabilities in third-party benchmark targets (e.g. the intentionally
  vulnerable apps under `bench/targets/`) — those exist to be exploited
* findings requiring the operator to disable safety controls
