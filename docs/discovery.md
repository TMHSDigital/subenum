---
layout: default
title: Finding more names
description: Certificate Transparency, the Wayback Machine, zone transfers, NSEC walking, permutations, service names, record targets and PTR lookups.
---

# Finding more names

A wordlist only finds names someone thought to put in it. These passes add candidates from elsewhere; every one of them is still resolved like any other name, so a stale source costs a query, never a false result. The [benchmark](benchmark.html) shows what each pass adds on the lab zones.

| Pass | Flag | Where the names come from | Traffic |
| :--- | :--- | :--- | :--- |
| Certificate Transparency | `-ct`, `-sources ct,certspotter` | Certificates issued for the target | One HTTPS request per source and target |
| Archived URLs | `-sources wayback` | Hostnames in the Wayback Machine's index | One HTTPS request per target |
| Passive DNS | `-sources otx` | Host names AlienVault OTX's sensors saw resolve | One HTTPS request per target |
| Zone transfer | `-axfr` | The target's name servers, when one allows a transfer | Straight to the name servers |
| NSEC walk | `-nsec-walk` | The DNSSEC NSEC chain of a zone signed with plain NSEC | One query per name, to a name server |
| NSEC3 chain | `-nsec3-collect` | The hashed names of a zone signed with NSEC3, matched against the candidates | A few queries per hashed name, to a name server |
| Permutations | `-permute`, `-seeds`, `-permute-only` | Variants of the names already found | Paced by `-rate` |
| Service names | `-srv` | About 50 built-in names such as `_sip._tcp` | Paced by `-rate` |
| Record targets | `-follow-records` | Names under the target that found names' CNAME, MX, NS and HTTPS records point at | Paced by `-rate` |
| Reverse DNS | `-ptr` | PTR records of the public addresses found | Paced by `-rate` |

## Certificate Transparency: names no wordlist has

Certificates name the hosts they cover, so Certificate Transparency logs show real names, including forgotten ones like `legacy-billing`, that no generic wordlist contains. `-ct` asks [crt.sh](https://crt.sh/) once per target (HTTPS, no API key) and adds the names under the target as candidates after the wordlist, and as seeds for `-permute`.

```bash
subenum -ct -permute example.com
```

The run-quality report counts them per target (`ct_names`). If crt.sh is down or slow, the scan warns, records `ct_error` and carries on with the wordlist. The CT request goes to crt.sh, not to the target and not through `-rate`; lab mode (`-simulate-zone`) refuses `-ct`, and a resumed scan reuses the names the interrupted run fetched.

`-ct` is one of several keyless passive sources, chosen with `-sources`: `ct` (as `-ct`) and `wayback`, the hostnames in the Wayback Machine's index of archived URLs, which often remembers hosts long gone from DNS and certificates. `certspotter` is a second Certificate Transparency index, SSLMate Cert Spotter's issuances API, for when crt.sh is down or overloaded; `-ct` does not fall back to it, so name both to ask both.

```bash
subenum -sources ct,wayback example.com
subenum -sources ct,certspotter example.com
```

Cert Spotter needs no API key, but its unauthenticated tier is a small hourly quota meant for personal and evaluation use, and every page of results is one request against it. subenum reads at most 10 pages per target; past that, or when the quota runs out (429) after the first page, the names read so far are used and the source is marked `truncated`, and a 429 on the first page is that source's `error`. A 429 is not retried, since the quota resets by the hour. For more, create a Cert Spotter account and set `CERTSPOTTER_API_KEY`: it is sent as a Bearer token and never printed or saved.

`otx` reads AlienVault OTX's passive DNS: host names OTX's sensors saw resolve, which can include hosts no certificate names, such as internal names that leaked into public lookups. It is one request per target. OTX may refuse lookups without an API key; a refusal (401, 403 or 429) is that source's `error`, saying to set `OTX_API_KEY` to a free OTX key, and the scan goes on with the other candidates. With `OTX_API_KEY` set, the key is sent as the `X-OTX-API-KEY` header and never printed or saved. An answer that lists fewer records than its count marks the source `truncated`.

```bash
OTX_API_KEY=... subenum -sources ct,otx example.com
```

### Retries, limits, and which source proposed each result

The sources of a target are asked at the same time, and a busy answer (429, 502, 503, 504) or a dropped connection is retried twice with a short backoff, honouring `Retry-After`, within the source's 60-second limit. The report has one `sources` entry per source, with the names it added or the `error` it hit; a failed source is a warning, and the scan goes on with the others. The Wayback Machine is asked for at most 200,000 URLs and 64 MiB, crt.sh's answer is read up to 64 MiB, and each Cert Spotter page up to 16 MiB; when a source reaches a limit its names are still used, a note says some hosts may be missing, and its entry is marked `truncated`. Simulation ignores `-sources`, lab mode refuses it, and a resumed scan reuses what each source returned.

Each result says what proposed it: a `sources` list in JSON and JSONL, and a `sources` column in CSV (joined with `;`). The values are `wordlist`, `names`, `ct`, `wayback`, `certspotter`, `otx`, `axfr`, `nsec`, `srv` and `nsec3`, every one that had the name, in that order, or `permute` alone for a `-permute` hit, `records` alone for a `-follow-records` hit and `ptr` alone for a `-ptr` hit; text output is unchanged. The report counts the results each source had proposed as `found` in its `sources` entry, and `axfr_found` for a zone transfer, so you can see whether a source earns its request:

```bash
subenum -sources ct,wayback -format jsonl example.com | jq -r 'select(.sources == ["wayback"]) | .subdomain'
```

## Names another tool found

`-names <file>` adds a list of full host names you already have, such as subfinder's or Amass's output, to the scan instead of replacing the wordlist as `-hosts` does. Each name under the target is tested in the same run as the wordlist, under the same verdict and `-diff` baseline, and seeds `-permute` like a passive source's names; names under none of the targets, and invalid ones, are skipped with a note. Results it proposed say `names` in their `sources`, and the report has a `names` entry in `sources` with how many names were under the target and how many were `found`.

```bash
subfinder -silent -d example.com -o sf.txt
subenum -names sf.txt -permute -format jsonl example.com
```

The file is read with `-hosts`'s rules (one name per line, `-` for standard input, Unicode names in their punycode form), and `-dry-run` counts its names. It needs no network: nothing is fetched. A resumed run reads the file again and refuses to go on if it changed. With `-no-wordlist`, only the `-names` names (and those the other candidate flags add) are tested.

The same list goes to the other front ends: the Action's `names-file` input, the MCP server's `names` argument on `scan` and `lab_scan` (at most as many entries as `words`), and the library's `subenum.NamesSource(names)` in `Config.Sources`.

## Zone transfers: the whole zone in one query

A name server that allows anyone a zone transfer (AXFR) lists every name in the zone, and finding one is a misconfiguration worth reporting in itself. `-axfr` looks up the target's name servers through `-dns-server` and asks each of them for a transfer over TCP before the scan. Most refuse, which is correct and stays quiet (`-v` shows each refusal). When one allows it, subenum says so on stderr, names the server in the report (`axfr_allowed`, with `axfr_names`; `subenum report`, the Action's `axfr` output and `-sarif` show it too), and adds the names as candidates after the wordlist and as `-permute` seeds. [Lab 7](labs.html#lab-7-a-zone-transfer) practises it.

```bash
subenum -axfr -type A,AAAA,CNAME example.com
```

## NSEC zone walking

The `-axfr` step also asks one name server about a name that does not exist, with DNSSEC records requested. A zone signed with plain NSEC proves the absence by naming its neighbours, so anyone can walk the chain to list every name, transfer or not: subenum reports that as `Zone walkable` and records `zone_denial` (`nsec`, `nsec3` or `none`) in the report.

`-nsec-walk` walks such a zone: it runs the same name server lookups and probe (without the transfers, unless `-axfr` is also given), and when the zone is signed with plain NSEC it asks the name server that answered for the name just after each name it has listed, following the chain until it leads back to the apex. One query per name, paced by `-rate`, at most `-max-queries` queries (10,000 without it) and stopped by `-max-duration`; a chain that loops or leaves the zone ends the walk, which keeps what it listed. Names `-exclude` rules out are neither listed nor asked about. The names become candidates with source `nsec`, each still looked up, and the report counts them as `nsec_names` and `nsec_found`, with `nsec_stop` saying why a walk stopped early or did not run (an NSEC3 or unsigned zone). [Lab 8](labs.html#lab-8-an-nsec-walk) practises it.

`-nsec3-collect` handles a zone signed with NSEC3, whose chain holds hashes instead of names. It gathers the chain without asking for a single real name: it asks the name server that answered the probe about random names whose hashes fall in spans not yet proved empty, so each answer proves a new span, until the ring of hashes closes. The queries are paced by `-rate`, capped at the `-max-queries` number (10,000 without it) on their own rather than out of the names' budget, and stopped by `-max-duration`; a zone that asks for more than 100 extra hash iterations or has a salt longer than 32 bytes is not collected. The hashing of random names is bounded too: a collection ends when less than 0.01% of the ring is left unproved, or when it has hashed as many names as one collection may. Every candidate is then hashed with the zone's parameters, and the ones whose hash the chain holds are tested first, with `nsec3` among their sources; nothing is skipped or added. With a complete chain and no opt-out, the chain is every name the zone has, so `-permute` tests only the variants it holds. A zone hashed with no extra iterations and no salt is reported, since anyone can match its hashes offline. The report's `nsec3` gives the `hashes` gathered, whether the chain is `complete` (then `hashes` is the zone's name count, empty non-terminals included), the candidates `matched`, the results `found`, the parameters and the `queries`, or the `stop` reason. A resumed run gathers the chain again. The TUI's **NSEC3 Collect** toggle, the MCP server's `nsec3_collect` argument (behind `subenum mcp -axfr` for `scan`) and the library's `NSEC3Collect` source do the same.

### Query budget

The transfers and the probe go straight to the target's name servers, not through `-dns-server`: at most 8 servers and 2 addresses each, one query per address, at most 100,000 names kept (a larger zone is cut there and the cut is reported), plus the NS and address lookups and one denial probe, all counted in the report's `queries_sent` but not paced by `-rate`. Simulation ignores `-axfr`, lab mode sends it to the lab server, and a resumed scan reuses the names the interrupted run got.

## Permutations: a second pass

Once `api.example.com` and `dev.example.com` exist, the next names most likely to exist are `api-dev`, `dev-api`, `dev.api` and `api2`. `-permute` runs a second scan per target over permutations of the names the first pass found: built-in environment and role words (`dev`, `staging`, `prod`, `qa`, `internal`, `v1`, ...) joined with `-` on either side or as a new level, plus number increments (`api2` -> `api1`, `api3`, `api4`). `-seeds results.jsonl` adds names from an earlier run (any format) and implies `-permute`. `-permute-w words.txt` replaces the built-in words with your own, such as an organisation's region, cluster or product names (`eu1`, `k8s`, `payments`).

```bash
subenum -permute -format jsonl -o results.jsonl example.com
```

`-no-wordlist` drops the wordlist from the main pass: it looks up only the names `-ct`, `-sources`, `-names`, `-axfr`, `-nsec-walk` and `-srv` add, so asking which of the names Certificate Transparency lists still resolve costs one lookup per name instead of 5,000 more. It needs one of those flags, cannot be used with `-w`, `-hosts` or `-permute-only`, and `-recursive` needs `-recursive-w` with it. `-dry-run` counts only the names it knows before the scan (the `-srv` names) and notes the rest. The TUI's **No Wordlist** toggle does the same, the MCP server's `scan` tool takes an empty `words` with `sources`, `zone_transfer` or `nsec_walk`, and the library takes an empty, non-nil `Words` with `Sources` or `ServiceNames`.

```sh
subenum -no-wordlist -sources ct,certspotter example.com
```

`-permute-only` skips the wordlist scan and runs only the pass, over the `-seeds` names: earlier results in, their variants out, without scanning the target's wordlist again. Its candidates are known before any query, so `-dry-run` counts them.

```bash
subenum -permute-only -seeds results.jsonl -permute-w words.txt -o variants.jsonl example.com
```

### How the pass is scoped and reported

The pass is a normal scan with the same preflight, wildcard filtering, `-rate` and `-exclude`, and it tests what the main pass left of `-max-queries` (when nothing is left, its candidates are reported as skipped by the cap); candidates already in the wordlist, and any whose full name would pass 253 characters, are skipped. Each seed name gives up to 93 candidates with the built-in words (three per `-permute-w` word, plus three numbered variants, with your own), and a target's pass builds at most 1,000,000 (taking the seeds in sorted order, with a note when it stops there), so tens of thousands of `-ct` names cannot build millions before `-max-queries` applies. It is one level deep even under `-recursive`, so a permutation hit is reported but not expanded further. Its hits carry `"permutation": true` in JSON/JSONL, and the run-quality report shows the seeds, candidates, hits, `processed` and `queries_sent` of the pass per target. The target's `queries_sent` includes the pass, and its `verdict` is the worse of the two passes'; when it is the permutation pass's, the `reason` starts with `permutation pass:`.

## Service names, record targets and reverse DNS

- `-srv` looks up about 50 built-in service names (`_sip._tcp`, `_autodiscover._tcp`, `_ldap._tcp`, ...) under each target, which host-name wordlists never hold; it needs `SRV` in `-type`. A service whose target host does not exist is a `dangling-srv` [takeover candidate](results.html#subdomain-takeover-hints). [Lab 11](labs.html) practises it.
- `-follow-records` also tests the names under the target that found names' `CNAME`, `MX`, `NS` and `HTTPS` records point at (`lb-7.int` behind `app CNAME lb-7.int`), once each. A scan follows at most 10,000 such names; past that, a notice says how many more it did not look up, so a zone whose every name points at a new one cannot keep a scan running.
- `-ptr` looks up the PTR records of the public addresses found, after the scan and any `-permute` pass, and tests the names under the target they give, within what the scan left of `-max-queries`.

All three are paced by `-rate` and count against `-max-queries` and `-max-duration`; the [CLI reference](cli.html#flags) has the details.
