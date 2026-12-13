---
layout: default
title: Privacy
description: What leaves the machine in each subenum mode, who sees it, and what is kept on disk.
---

# Privacy: what leaves the machine

subenum has no telemetry, no update check and no account. Everything it sends is a query you asked for, and every destination is one you can name in advance. The table lists them by mode, quietest first.

| Mode | What is sent | Who sees it |
| :--- | :--- | :--- |
| `-simulate` | Nothing | Nobody |
| `-simulate-zone` (labs) | DNS queries to a server subenum runs on `127.0.0.1` for the length of the scan | Nobody: no traffic leaves the machine |
| `-dry-run` | One preflight query, to `-dns-server` and once to each `-r` resolver | Those resolvers |
| A scan (default) | One DNS query per candidate name and record type, plus wildcard probes for random names under the target | `-dns-server` (`8.8.8.8:53` unless you set it; with a list, each server a share in turn), and whoever can watch that path when it is plain UDP/TCP |
| `-dns-server system` | The same queries, to the resolver the operating system uses: up to three `nameserver` lines of `/etc/resolv.conf`, or on Windows the DNS servers of the network adapters that are up, the preferred adapter's first, used as a `-dns-server` list so one that is down is failed over, read once when the run starts and printed in its header | That resolver (often your router, your organization's resolver or a local stub such as `127.0.0.53`) and whoever it forwards to |
| `-dns-server tls://...` or `https://...` | The same queries, encrypted | The resolver only. With `HTTPS_PROXY` set, `https://` requests go through that proxy (unless `NO_PROXY` names the resolver), as the passive sources' do: the proxy sees the resolver's host, not the queries, and the run says which proxy it used |
| `-r resolvers.txt` | Queries spread over the pool; every hit re-checked on `-dns-server` | Every resolver in the pool sees a share of the names |
| Takeover checks (`-type` with `CNAME`, `NS`, `SRV` or `HTTPS`) | Lookups of the CNAME, alias, name server and SRV targets, which can be names outside the target | `-dns-server` |
| `-ptr` | A PTR query (`in-addr.arpa`, `ip6.arpa`) for each public address the scan found, which tells the resolver the target's hosting addresses, often a CDN's or a cloud provider's | `-dns-server`, and the `-r` pool when set |
| `-axfr`, `-nsec-walk`, `-nsec3-collect`, `NS` parent checks | Transfer requests, NSEC and NSEC3 queries (for random names, not candidates) and NS referrals | The target's own name servers, directly, not through `-dns-server` |
| `-ct`, `-sources ct` | One HTTPS request naming the target | crt.sh |
| `-sources wayback` | One HTTPS request naming the target | The Internet Archive (`web.archive.org`) |
| `-sources certspotter` | Up to 10 HTTPS requests naming the target, with `CERTSPOTTER_API_KEY` as a Bearer token when set | SSLMate Cert Spotter |
| `-sources otx` | One HTTPS request naming the target, with `OTX_API_KEY` as the `X-OTX-API-KEY` header when set | AlienVault OTX |
| The GitHub Action | The same as the scan it runs, plus GitHub API requests for the release, the baseline artifact and whether the repository is private | As above for the scan. The job summary and the `baseline-artifact` artifact are readable by anyone who can read the repository, which on a public one is anyone (see below) |
| `subenum mcp` | The same as the scans the agent runs, within `-allow`; `lab_scan` stays on loopback | As above. The model sees the results it asks for, as with any tool output |

`-exclude` names are never queried, probed or expanded, so an out-of-scope name never reaches any resolver or source. `-rate` caps everything sent through the resolvers, retries and probes included.

`-dns-server system` changes only where the queries go, not what is sent: the wildcard probes for random names still go to it, and `-rate` still applies. A local stub resolver may cache answers or rate-limit on its own, which can make a scan slower or its verdict worse than against the resolver behind it. The default stays `8.8.8.8:53`, so the same command gives comparable results on different machines.

## What is kept on disk

| File | When | Holds |
| :--- | :--- | :--- |
| `-o`, `-stats`, `-sarif`, `-inconclusive` files | When you name them | Results and the run-quality report |
| `subenum-resume.json` (or `-state`) | When a run is interrupted, runs out of `-max-duration` or is aborted | The full command line, input checksums, positions and the results so far. A credential in a `-dns-server` URL is in it; reports, results and logs show such a server only as its scheme and host. A new file is written readable by you only (`0600`), as `last.json` is; an existing one keeps its mode. Deleted when the resumed run finishes |
| `config.json` in your user config directory | When you create it | Your defaults |
| `last.json` in the same directory | After a TUI session | The form's last values, the DNS Server field as typed (a credential in its URL included). Written readable by you only (`0600`) |

The `CERTSPOTTER_API_KEY` and `OTX_API_KEY` values are never printed or saved.

## The GitHub Action

The [Action](monitoring.html) sends what the scan it runs sends. What it publishes stays with the repository:

- The job summary shows the verdict, the targets, the problems and the counts, and with `summary: full` lists the takeover candidates and the names added, removed and changed. Anyone who can read the repository's Actions runs can read it, which on a public repository is anyone. On a public repository, or one whose visibility cannot be read, the lists are left out unless `summary: full` is set, and the step warns.
- With `baseline-artifact`, it uploads an artifact kept for 90 days: `results.jsonl`, the results of the last complete run, and after a run that `max-duration` stopped, `state.json`, the resume state, which holds the full command line and every setting's value, and `state.key`, a SHA-256 of the inputs the state belongs to (`domain`, `domains-file`, `wordlist`, `args`, `sarif`, `previous` and the output directory). The state is not saved when a `tls://` or `https://` resolver in it (from `args`, `SUBENUM_DNS_SERVER` or a config file) has a user name, a query or a path other than `/dns-query`, which can hold a credential; the next run then starts a new scan. The artifact can be downloaded by the same readers as the runs.

Run monitors in a private repository: on a public one the artifact still publishes every name and record found, and a takeover candidate is a name someone else could claim.

## The other side of the query

A DNS query is not private from the resolver that answers it, and an enumeration of a zone is visible to its operators. Scan only domains you own or have written permission to test, use an encrypted resolver you trust when the names are sensitive, and use labs (`-simulate-zone`) for teaching and demos.
