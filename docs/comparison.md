---
layout: default
title: Comparison and limits
description: What other subdomain tools do better than subenum, where subenum fits, and what it does not do.
---

# Comparison and limits

subenum is one tool among several good ones, and most of them do something better than it does. This page says what, so you can pick the right one, or chain them.

## What the others do better

| Tool | What it does better | Where subenum differs |
| :--- | :--- | :--- |
| [massdns](https://github.com/blechschmidt/massdns) | Raw resolution speed. It sends from a C event loop to large public resolver lists, and resolves millions of names far faster than subenum | subenum is slower by design: it caps traffic with `-rate`, re-checks pool answers on a trusted resolver, and accounts for every lookup |
| [puredns](https://github.com/d3mondev/puredns) | Mass brute force on top of massdns, with wildcard filtering and validation against trusted resolvers, at massdns speed | Same idea of not trusting the pool; subenum adds a per-run verdict, a wire-level rate limit that includes retries and probes, and needs no massdns install |
| [shuffledns](https://github.com/projectdiscovery/shuffledns) | massdns-backed brute force and resolution that fits the ProjectDiscovery toolchain | subenum's output also pipes into dnsx, httpx and nuclei; see [Pipelines](pipelines.html) |
| [dnsx](https://github.com/projectdiscovery/dnsx) | A general DNS toolkit: resolving existing lists, many record types, response filtering, CDN and ASN data | subenum focuses on enumeration and the trust in it, rather than querying a list you already have |
| [subfinder](https://github.com/projectdiscovery/subfinder) | Passive coverage. About fifty sources (51 in v2.17.0), many needing API keys, without sending a query to the target's DNS | subenum has four keyless passive sources (crt.sh, Cert Spotter, the Wayback Machine, AlienVault OTX); test subfinder's output alongside subenum's wordlist with `-names` (or alone with `-hosts`) |
| [OWASP Amass](https://github.com/owasp-amass/amass) | Attack-surface mapping: many passive sources, active techniques including brute forcing, and an asset database that graphs how names, addresses and networks relate | subenum is one static binary with no database, aimed at a single question: which names exist, and how sure is that |

Checked against massdns v1.1.0, puredns v2.1.1, shuffledns v1.2.1, dnsx v1.3.1, subfinder v2.17.0 and Amass v5.1.3 on 2026-12-09. A tool's own documentation wins where this table is out of date.

As of 2026-12-09, puredns has had no release since v2.1.1 in April 2023.

## Where subenum fits

Use subenum when the result has to be defended: a scope document that quotes a query rate, a monitoring job that must not report a name as removed because a resolver timed out, a CI gate, or a class. It:

- grades every run `complete`, `degraded` or `unreliable`, and stops itself when the resolver fails;
- counts every packet against `-rate`, retries and wildcard probes included;
- reports nothing the trusted resolver did not confirm, and lists no out-of-scope name;
- runs the same code against lab zones with known answers, offline. The [benchmark](benchmark.html) is those runs.

## Limits

- **Not the fastest.** subenum resolves through Go's networking, not raw sockets. For tens of millions of names against public resolver lists, massdns-based tools are faster.
- **Few passive sources.** Four keyless ones. No integrations that need API keys (beyond an optional `CERTSPOTTER_API_KEY` or `OTX_API_KEY`).
- **DNS only.** No HTTP probing, port scanning or screenshots. Takeover markers are DNS hints, never verified over HTTP: check each by hand.
- **Bounded by its candidates.** An active scan finds only names a wordlist or source proposes. A `complete` verdict means every tested name got an answer, not that no other name exists.
- **Wildcard filtering is a fingerprint.** It learns rotating pools and re-checks partial matches, but a wildcard that answers each name with a unique address can still slip a filtered name through. Verify surprising results.
- **NSEC3 zones cannot be listed.** `-nsec3-collect` gathers a zone's NSEC3 chain and tests first the candidates whose hashes it holds, but it does not crack the hashes, so a name no wordlist or source proposes stays hidden.
- **Library API before v1.** `pkg/subenum` may change between minor releases until v1.0.0; the CLI stays stable.
