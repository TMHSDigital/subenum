---
layout: default
title: Reading the results
description: The run-quality verdict, subdomain takeover hints, internal addresses and partial answers.
---

# Reading the results

Every result is a name that answered. What follows is how far to trust the list as a whole, and the markers subenum puts on single names. Every field is listed in [Output fields](output.html).

## Run-quality report

Every lookup is accounted for, and subenum says how far the results can be trusted. `-stats run.json` writes a report in any format, and `-format jsonl` ends with the same object as its last line (`"type": "summary"`).

| Verdict | Meaning |
|---------|---------|
| `complete` | Under 1% of lookups failed and nothing was skipped |
| `degraded` | Usable, but some names are unknown: 1-20% of lookups failed, `-max-queries` or `-max-duration` skipped candidates, or the run was interrupted |
| `unreliable` | Over 20% of lookups failed (the reliability guard's threshold), the guard aborted the scan, or the target could not be scanned |

A verdict covers the names the scan tested. `complete` means every one of them got an answer, so a name the wordlist held and the scan did not report does not exist; it says nothing about names no source proposed. [Finding more names](discovery.html) covers those.

```json
{
  "type": "summary",
  "schema": 1,
  "tool": "subenum",
  "version": "vX.Y.Z",
  "started": "2026-10-04T21:00:00Z",
  "duration_ms": 41230,
  "simulated": false,
  "resolver": "1.1.1.1:53",
  "rate_limit": 200,
  "queries_sent": 8214,
  "achieved_qps": 199.2,
  "verdict": "degraded",
  "reason": "61 of 4096 lookups failed (timeout 58, refused 3, other 0)",
  "targets": [
    {
      "domain": "example.com",
      "status": "ok",
      "processed": 4096, "total": 4096, "found": 37,
      "outcomes": { "resolved": 37, "nxdomain": 3998, "timeout": 58, "refused": 3, "other": 0, "wildcard_filtered": 0, "excluded": 0 },
      "queries_sent": 8214,
      "skipped_by_cap": 0,
      "wildcard": false,
      "verdict": "degraded",
      "reason": "61 of 4096 lookups failed (timeout 58, refused 3, other 0)"
    }
  ]
}
```

The overall `verdict` is the worst target verdict. `queries_sent` counts DNS messages actually dialed, including retries; it is 0 in simulation mode. SERVFAIL and other errors Go's resolver does not distinguish are counted under `other`. With `-r`, each target also reports `pool_hits`, `confirmed` and `unconfirmed` (hits the trusted resolver denied, so they were dropped), and the top level gains `resolvers`: per-resolver `lookups`, `found`, `nxdomain`, `failed`, `benched` and `throttled` counts; `resolver` is then the trusted resolver. `excluded` counts candidates `-exclude` kept out of scope; they are never queried. `status` is one of `ok`, `failed`, `interrupted`, `skipped` or `not_run`. The `schema` number changes only when a field is renamed, removed or changes meaning; new fields can appear at any time.

Gate a CI job on the verdict with `jq`, or see [Pipelines](pipelines.html#gate-the-pipeline-on-the-verdict):

```bash
subenum -w wordlist.txt -stats run.json example.com > found.txt
jq -e '.verdict == "complete"' run.json > /dev/null || { jq -r .reason run.json; exit 1; }
```

`subenum report -stats run.json` prints the same report as Markdown.

## Wildcards

Wildcard DNS is detected automatically before scanning begins. If the target resolves wildcard records, or the wildcard probes fail so the check is inconclusive, the tool exits with a warning, since all subdomains would match, making results meaningless. Pass `-force` to override. With `-force`, results whose records are a subset of the wildcard fingerprint are still dropped and counted as `wildcard-filtered`. The fingerprint comes from several random probes, and when the wildcard answers from a rotating CDN or load-balancer pool, subenum keeps probing until it has learned the pool; a result that shares only some records with the fingerprint is re-checked against fresh probes. The fingerprint keeps at most 4,096 records and a scan sends at most 1,024 such probes, or the `-max-queries` number when lower; past either bound a notice says the probing stopped, and later near misses are reported as found, unfiltered. Recursive scans probe each new parent and skip expanding wildcard branches.

## Subdomain takeover hints

When a result has a CNAME record, subenum resolves the CNAME target with the trusted resolver and marks the result as a takeover candidate. With `HTTPS` in `-type`, an AliasMode HTTPS record (priority 0, which points the name at another host the way a CNAME does) gets the same check when the name has no CNAME:

| Marker | Meaning |
|--------|---------|
| `dangling` | The CNAME target does not exist (NXDOMAIN) |
| `provider:<name>` | The target is at a service where dangling records have allowed takeovers (S3, GitHub Pages, Heroku, Azure, Fastly, Shopify, ...) |
| `dangling:<name>` | Both: a takeover-prone service and a target that does not exist |
| `dangling-ns` | With `-type` including `NS`: the name is a delegated subzone, and one of its name servers does not exist (NXDOMAIN). Whoever registers that name server answers for the whole subzone |
| `dangling-srv` | With `-type` including `SRV`: the name is a service whose target host does not exist (NXDOMAIN). Whoever registers that host receives the service's clients |

Takeover markers are DNS-only hints. subenum sends no HTTP requests to the candidates; a `provider:` match is often a perfectly healthy service. Verify every candidate by hand, and only against targets you are authorized to test.

A dangling CNAME makes A/AAAA lookups fail, so scan with CNAME records included to find them: `-type A,AAAA,CNAME`. The marker is a `takeover_candidate` field in JSON and JSONL, a `takeover_candidate` column in CSV, `TAKEOVER?=<marker>` in text with `-show-records`, and a count in the breakdown and the run-quality report.

### How dangling is decided

A recursive resolver asked about a subzone whose every name server is gone usually answers SERVFAIL instead of the delegation. So with `NS` in `-type`, a name whose lookup ends SERVFAIL is asked of the target zone's own name servers (found as `-axfr` finds them, once per target), with one NS query that does not ask for recursion. When the referral they give names name servers that do not exist (NXDOMAIN through `-dns-server`), the name is reported with those NS records and marked `dangling-ns`; otherwise it stays inconclusive. These queries go straight to the zone's name servers, take a `-rate` slot each, stop at `-max-queries` and `-max-duration`, are never sent for a name `-exclude` rules out, and are counted in the report's `queries_sent` and as `parent_checks` and `parent_queries`.

A target or name server that exists but has no A or AAAA record (NODATA, such as a name with only MX or TXT records) is not dangling: when the address lookup comes back empty, subenum sends one more A query and marks the name only on an NXDOMAIN answer. A probe that fails (timeout, SERVFAIL) marks nothing.

Each target is looked up once per scan. For one result, at most 16 name servers and 16 SRV targets are checked, the first in sorted order. With `-max-queries`, the target lookups of a scan stop at that number too, counted apart from the candidate names, as the delegation checks are; a note says when they stop, and a later result is then not checked for a target that does not exist.

A CNAME target, HTTPS alias target, name server or SRV target that `-exclude` puts out of scope is never looked up: it can still get `provider:<name>`, which needs no query, but never `dangling`, `dangling-ns` or `dangling-srv`.

### Custom providers and SARIF

The provider list is built in, and `-takeover-providers <file>` extends it without waiting for a release, for example with an in-house or regional hosting service, or drops one that is noisy for you:

```text
# suffix               name
.pages.example-cdn.net  example-cdn
.cloudfront.net         -
```

`-takeover-providers-only` uses the file alone.

`-sarif takeovers.sarif` also writes the candidates as a SARIF 2.1.0 log, one rule per kind of finding and a stable fingerprint per name, so GitHub code scanning can track, triage and dismiss them in the Security tab. Upload it from a scheduled workflow (see [Monitoring](monitoring.html#takeover-candidates-in-code-scanning)) with `github/codeql-action/upload-sarif` and `security-events: write`.

## Internal addresses

A public name that answers with an internal address leaks how the network behind it is laid out (and a loopback answer is a DNS rebinding building block). Every real result is checked: when one of its A or AAAA addresses is not public, the result carries the most notable scope:

| Scope | Addresses |
|-------|-----------|
| `loopback` | `127.0.0.0/8`, `::1` |
| `unspecified` | `0.0.0.0`, `::` |
| `link-local` | `169.254.0.0/16`, `fe80::/10` |
| `private` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` |
| `cgnat` | `100.64.0.0/10` |

The scope is an `internal_address` field in JSON and JSONL, `INTERNAL=<scope>` in text with `-show-records`, and a count in the breakdown and the run-quality report (`internal_addresses`). CSV is unchanged: each row already holds one address in its `value` column. Simulated results are never marked, since their addresses are invented.

## Partial answers

A name that answered for one `-type` while another type's lookup still timed out, was refused or failed after `-attempts` is reported with the records that came back and marked partial: a `"partial": true` field in JSON and JSONL, `PARTIAL` in text with `-show-records`, and a `partial answers` count in the breakdown. Partial answers lower the run's verdict as failed lookups do, and `-diff-records` never reports a partial name as changed.

## Simulated output

`-simulate` generates synthetic results and performs zero network I/O. Do not confuse simulated output with real DNS data. Simulated output marks itself: JSON and JSONL results carry `"simulated": true`, CSV gets a `simulated` column, and `-o` text files start with a `# SIMULATED` comment line. Bare names piped to stdout stay unmarked so they still pipe cleanly.
