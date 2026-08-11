# BountyStrike v7

**A policy-controlled, evidence-first security research runtime.**

BountyStrike v7 combines probabilistic AI workers with deterministic authorization,
validation, evidence, and human accountability. It is deliberately **not** a "fully
autonomous bug bounty hunter": scope, validation, and disclosure decisions are made
by code and named humans — never by a language model.

> scope authorization → authenticated mapping → bounded hypothesis → isolated
> experiment → independent replay → evidence bundle → human-approved report

## Why v7

v1–v6 accumulated strong architecture but no reproducible proof. v7 is a
**consolidation and proof release**: one canonical stack, one durable typed state
machine, and a public benchmark + claim registry so every capability claim links to
a run manifest, raw results, and cost.

Design principles:

| Principle | Operational meaning |
|---|---|
| Authorization is deterministic | Scope, rate, identity, impact, egress decided by code + policy, never an LLM |
| Evidence precedes conclusions | No report statement exists without a typed reference to an artifact |
| Generation ≠ validation | The worker proposing a flaw cannot declare it confirmed |
| Human accountability is explicit | High-impact tests, ambiguous findings, disclosure require named approval |
| Agents are replaceable workers | Models/runtimes never own authoritative state or policy |
| Target content is hostile input | Pages, responses, tool output can carry prompt injection |
| Breadth follows measured depth | New classes ship only after precision + safety data exists |

## Repository layout

```
cmd/bountyctl/        CLI entrypoint (engage / run / validate / replay / report / bench)
internal/authority/   Engagement Authority: signed scope manifests, default-deny egress proxy, approvals
internal/graph/       Durable typed state machine (event-sourced attack graph)
internal/evidence/    Content-addressed, hash-chained, signed evidence bundles
internal/gateway/     Signed tool gateway: typed schemas, pinned images, no shell
workers/              Python AI + security workers (recon, hypothesis, validators, report)
skills/               Agent skill packs (procedures + tool contracts, no policy authority)
policies/             OPA/Rego scope + action policy
specs/                JSON Schemas: scope manifest, evidence bundle, finding
bench/                Benchmark harness, vulnerable targets, claim registry
```

## Quickstart

```sh
# build the control plane
go build ./cmd/bountyctl

# run the conformance + unit tests
go test ./... && cd workers && pytest

# start the local stack (authority proxy, postgres, minio, bench target)
docker compose up -d

# create + sign an engagement scope manifest
./bountyctl engage init --target https://localhost:8080 --operator you@example.com

# run the vertical slice against the bundled vulnerable app
./bountyctl run --engagement eng.json --skills recon-asset-mapping,xss-validation

# reproduce a finding from its evidence bundle (no trust in BountyStrike required)
./bountyctl replay --bundle bundles/<finding-id>.tar.gz
```

## What v7 is / is not

**Is:** self-hosted web+API testing runtime with hard scope enforcement, durable
state, two-role authenticated testing, four well-tested validators (XSS, SSRF,
open redirect, time-based SQLi), disposable execution, versioned evidence bundles,
human approvals, report *drafts*, and public benchmark results.

**Is not:** autonomous external submission, unrestricted exploit chaining,
mobile/desktop/smart-contract/AD coverage, sovereign/FedRAMP packaging, or any
claim of human-level or zero-false-positive performance.

## Claims

Every quantitative claim about BountyStrike lives in
[`bench/claims/registry.json`](bench/claims/registry.json) and links to the run
manifest, raw verdicts, tool digests, model versions, and cost that produced it.
If a claim has no linked run, it is not a claim — it is a plan.

## License

Apache-2.0 (see [LICENSE](LICENSE)). Trust-critical components — the scope engine,
evidence schema, validator SDK, benchmark harness — are open by design: they are
the reason to trust BountyStrike over a closed scanner.
