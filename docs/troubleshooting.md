---
layout: default
title: Troubleshooting
description: What subenum's warnings and refusals mean, and what to change.
---

# Troubleshooting

Start with `subenum -print-config`: it prints every setting's effective value and where it came from (flag, `SUBENUM_*` variable, config file or default), and it still works when a value is bad. `-dry-run` shows the plan, the query count and the resolver preflight without scanning.

## "Wildcard DNS detected"

```text
WARNING: Wildcard DNS detected - all subdomains resolve for example.com
Error: Results would be meaningless. Use -force to scan anyway.
```

Every name under the target resolves, so a plain scan would report the whole wordlist. Add `-force`: results that match the wildcard's fingerprint are then dropped and counted as `wildcard-filtered`, and only names with their own records are reported. The same refusal appears when the wildcard probes themselves fail, since the check was inconclusive; fix the resolver first (below). [Lab 2](labs.html#lab-2-spot-the-wildcard) shows it.

## "resolver 8.8.8.8:53 failed preflight"

The first lookup, of the target itself, got no answer from the resolver. Many corporate and campus networks block DNS to outside resolvers such as the default `8.8.8.8`, and the run then says so and suggests `-dns-server system`, which sends the queries to the resolver the operating system uses (see [Privacy](privacy.html)). `subenum -print-config -dns-server system` shows which address that is. Give an address with `-dns-server <ip>` instead if the system's choice is not the one you want.

## "aborting scan: N% of M queries failed"

```text
aborting scan: 34% of 1200 queries failed (timeout/refused/other); likely resolver rate-limiting at -t 100 and -rate 0
```

The reliability guard stops a scan once more than 20% of lookups fail, because the result would be mostly unknowns. It also judges the last 200 lookups on their own (`N% of the last 200 queries failed`), so a resolver that starts failing late in a long scan is caught at once. The resolver is usually rate-limiting you. In order of preference:

1. Slow down: `-rate 100` (or lower), or `-auto-rate` to halve the rate on trouble and recover when lookups succeed.
2. Spread the load: `-r resolvers.txt` with several resolvers, each capped with `-rate-per-resolver`.
3. Change the path: a resolver that drops UDP may answer over TLS or HTTPS (`-dns-server tls://1.1.1.1`).
4. Then retry what failed: `-retry-inconclusive`, or `-inconclusive failed.txt` and a later `-w failed.txt` run.

The run saves a resume state, so `subenum -resume subenum-resume.json -rate 50` continues where it stopped. `-no-abort` keeps going anyway, but the verdict will say `unreliable`. [Lab 3](labs.html#lab-3-rate-limits) shows the difference pacing makes.

## The verdict is `degraded`

Some lookups failed (1-20%), a budget (`-max-queries`, `-max-duration`) skipped names, or the run was interrupted. The `reason` field says which. The names that failed may exist: retry them before you rule them out. See [Reading the results](results.html#run-quality-report).

## "refusing to start: -recursive -depth 3 ... can generate up to ... queries"

Recursion multiplies the wordlist at every level. Set a budget with `-max-queries`, use a short list for the deeper levels with `-recursive-w`, or pass `-force` if you really mean it.

## Few or no results

- The wordlist decides what can be found. Try a larger list ([Choosing a wordlist](scanning.html#choosing-a-wordlist)) and the passive sources (`-sources ct,wayback`).
- A name whose CNAME points at a host that is gone has no address, so the default `A,AAAA` lookups miss it. Add `CNAME` to `-type` to find dangling aliases.
- A service name (`_sip._tcp`) has only SRV records: use `-srv` with `SRV` in `-type`.
- Check the verdict. A `complete` run's missing names do not exist; an `unreliable` run's might.

## A usage error, exit code 2

The scan refuses to start and names every bad value. Common ones: `-srv` without `SRV` in `-type`, `-ptr` without `A` or `AAAA`, `-hosts` combined with `-w`, `-permute-only` without `-seeds`, and `-tui` with a scenario file in `-simulate-zone` (also from `SUBENUM_SIMULATE_ZONE` or the config file; the built-in labs run in the TUI). `subenum -h` lists every flag; the [CLI reference](cli.html) explains them.

## crt.sh is slow or down

`-ct` warns, records `ct_error` in the report and carries on with the wordlist. Add Cert Spotter as a second index: `-sources ct,certspotter`. Cert Spotter's keyless quota is small and hourly; when it runs out, the source is marked `truncated` or gets an `error`. Set `CERTSPOTTER_API_KEY` for more.

## "-resume" refuses to start

A resumed run checks that the wordlist, every input file and every effective setting are unchanged, the bundled wordlist included (it changes with the binary). Resume with the same binary and inputs, or start a new scan. Only the pacing flags can change on a resume. Runs that read stdin cannot be resumed.

## `go install` asks for a newer Go

subenum needs Go 1.26 or newer. An older 1.26 release fetches the toolchain named in `go.mod` automatically with the default `GOTOOLCHAIN=auto`; if you set `GOTOOLCHAIN=local`, upgrade Go or use a [release binary](https://github.com/TMHSDigital/subenum/releases).

## Still stuck

Run with `-v` for per-query detail on stderr, or `-log-format json` for machine-readable diagnostics, and [open an issue](https://github.com/TMHSDigital/subenum/issues/new/choose) with the command, the output and `subenum -version`. Remove any domain you are not allowed to share.
