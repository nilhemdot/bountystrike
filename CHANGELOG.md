# Changelog

All notable changes to BountyStrike are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project adheres to
semantic versioning for public schemas and SDKs.

## [7.0.0-alpha.1] - 2026-08-11

First v7 vertical slice: scope authorization → mapping → bounded hypothesis →
isolated experiment → independent replay → evidence bundle → human-approved
draft report.

### Added

* **Engagement Authority** (`internal/authority`): signed scope manifests
  (Ed25519), default-deny egress proxy with connection-time DNS re-resolution,
  redirect mediation, per-host token-bucket rate limiting, method/path rules,
  and immutable decision log.
* **Durable typed state machine** (`internal/graph`): event-sourced finding
  lifecycle `Observed → … → HumanAdjudicated → ReportReady` with guard
  conditions; no transition without its required evidence.
* **Evidence bundles** (`internal/evidence`): content-addressed artifacts
  (SHA-256), hash-chained manifest, Ed25519-signed chain head, portable tarball
  with `replay.sh` for third-party reproduction.
* **Signed tool gateway** (`internal/gateway`): versioned tool descriptors with
  pinned OCI digests, typed parameters (no shell concatenation), declared
  network/filesystem needs, resource ceilings.
* **Validators** (`workers/validators`): Playwright XSS execution oracle,
  OAST-callback SSRF oracle, redirect-chain oracle, and a calibrated Welch
  t-test timing oracle for blind SQLi (internal heuristic — empirically
  calibrated, not academically sourced).
* **Workers** (`workers/`): recon asset mapper, bounded hypothesis planner,
  evidence-bound report drafter (rejects uncited claims).
* **Skills** (`skills/`): ten agent skill packs with procedures and tool
  contracts. Skills propose; the Authority disposes.
* **Benchmark harness** (`bench/`): intentionally vulnerable target app,
  run manifests (commit, tool digests, model versions, seeds, cost), and the
  public claim registry.
* OPA/Rego reference policy (`policies/scope.rego`) and JSON Schemas for scope
  manifests, evidence bundles, and findings (`specs/`).

### Removed (vs v6 plans)

* Autonomous external submission — report drafts only, human approval required.
* Nine-permanent-agent fleet — consolidated into typed tasks on one state machine.
* Unsupported quantitative claims (refusal rates, EV decay constants, fixed SQLi
  thresholds) — quarantined until reproducible.
