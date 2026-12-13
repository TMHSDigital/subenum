---
layout: default
title: Go library
description: Embed subenum's enumeration engine in your own Go program with pkg/subenum.
---

# Go library

`pkg/subenum` embeds the same engine the command line runs, so a recon pipeline or a custom tool can use it without shelling out. Wildcard filtering, rate limiting, retries, takeover hints, the reliability guard and the per-outcome accounting are all the same code.

```bash
go get github.com/TMHSDigital/subenum/pkg/subenum
```

**Licence.** `pkg/subenum` is part of subenum and under the same licence, the GNU General Public License version 3 ([LICENSE](https://github.com/TMHSDigital/subenum/blob/main/LICENSE)), not a permissive one. A program that links it is a combined work, and distributing that program brings it under the GPL's terms; check them before you build it into closed-source or permissively licensed software.

The package follows semantic versioning from v1.0.0. Until then it may change between minor releases, while the CLI stays stable. The full API reference, with runnable examples, is on [pkg.go.dev](https://pkg.go.dev/github.com/TMHSDigital/subenum/pkg/subenum).

## Scan: a finished run

`Scan` runs to completion and returns every result in the order the names resolved, plus the final `Stats`:

```go
results, stats, err := subenum.Scan(ctx, subenum.Config{
    Domain: "example.com",            // URLs, ports and IDNs are normalized
    Rate:   100,                      // queries per second on the wire
    Types:  []string{"A", "AAAA", "CNAME"},
})
if err != nil {
    // Partial: cancelled, a wildcard zone without Force, a failed resolver
    // preflight, or the reliability guard stopped the scan. results and
    // stats still hold what was gathered.
}
for _, r := range results {
    fmt.Println(r.Name, r.Records, r.Takeover)
}
```

`Result` and `Record` have no JSON tags: to write results files the other tools read, map the fields as [One result, three shapes](output.html#one-result-three-shapes) shows.

`Takeover` is a lead to check by hand: `dangling`, `provider:<name>` or `dangling:<name>` for a CNAME (or an AliasMode HTTPS target), `dangling-ns` for a delegation to a name server that does not resolve, or `dangling-srv` for a service whose SRV target host does not exist. With `NS` in `Types`, a name whose lookup ends SERVFAIL (a subzone whose every name server is gone) is asked of the zone's own name servers without recursion, and reported with `dangling-ns` when the name servers they delegate it to do not exist; `Stats.ParentChecks`{% include unreleased.html library="ParentChecks" %} and `Stats.ParentQueries` count those checks and their queries, which `Rate` paces and `MaxQueries` caps. `Internal`{% include unreleased.html library="Internal" %} names the non-public scope (`private`, `loopback`, `link-local`, `cgnat`, `unspecified`) of an address a public name answers with, and is empty when every address is public. `Sources`{% include unreleased.html library="Sources" %} names what proposed the result: `wordlist` for `Words`, and each source in `Config.Sources` that returned it, by its `Name()` method when it has one (`ct`, `wayback`, `certspotter`, `otx`, `axfr`, `nsec` for the built-in ones) or else as `Sources[i]`, its index in `Config.Sources`.

Every zero value in `Config` takes the same default as the CLI, so `Config{Domain: "example.com"}` is a complete configuration that uses the bundled 5,000-word list.

## Run: a stream of events

`Run` returns a channel that streams results, notices and progress as they happen. It always ends with exactly one `KindDone` event carrying the final `Stats`, and then closes:

```go
events, err := subenum.Run(ctx, subenum.Config{Domain: "example.com"})
if err != nil {
    return err // the Config itself was invalid; no scan started
}
for ev := range events {
    switch ev.Kind {
    case subenum.KindResult:
        fmt.Println(ev.Result.Name)
    case subenum.KindNotice, subenum.KindError:
        log.Println(ev.Message)
    case subenum.KindDone:
        fmt.Printf("found %d, %d timeouts\n", ev.Stats.Found, ev.Stats.Timeout)
    }
}
```

Read the channel until it closes, or cancel `ctx`. Breaking out of the loop with a deferred `cancel()` is safe: once `ctx` is cancelled the scan stops without waiting for a reader, and its goroutines exit within about a second whether or not the channel is read. A consumer that keeps reading after cancelling still gets `KindDone` with the counts so far. A `KindError` event has `Fatal` set when it ends the scan (the `NoAbort` warning is the one that does not), and `KindDone` has `Failed` set when the scan failed, so a consumer does not have to work either out. While `ctx` is live, a consumer that stops reading pauses the scan once the buffer fills.

## Permutations: second-pass candidates

`Permutations`{% include unreleased.html library="Permutations" %} makes the candidates the CLI's `-permute` tries: from names a scan already found, the variants most likely to sit next to them (`api` suggests `api-dev`, `dev-api`, `dev.api`, `api2` and so on). Seeds and results are relative to the apex, like `Words`, so the output feeds a second scan directly. Pass `nil` words for the CLI's built-in list of environment, version and role names. It sends no DNS queries:

```go
seeds := []string{"api", "mail"} // api.example.com and mail.example.com were found
more, _, err := subenum.Scan(ctx, subenum.Config{
    Domain: "example.com",
    Words:  subenum.Permutations(seeds, nil),
})
```

The result is sorted and duplicate-free, and names that are not valid in DNS are left out.

## Diff: what changed since last time

`Diff`{% include unreleased.html library="Diff" %} compares two sets of results the way the CLI's `-diff` and `-diff-records` do: names added, names missing, and names whose records changed. Pass the record types both scans looked up. When a CNAME is involved only its target counts, so a re-pointed alias is a change and the rotating addresses behind a CDN are not. It sends no DNS queries:

```go
changes := subenum.Diff(lastWeek, today, []string{"A", "AAAA", "CNAME"})
for _, c := range changes.Changed {
    fmt.Println(c.Name, c.Previous, "->", c.Current)
}
```

`Removed` lists previous names the new results lack, which is not proof they are gone: they may not have been candidates this time, or their lookup failed. The CLI reports a name removed only after a fresh NXDOMAIN on a complete run, so look them up again before acting on them.

## ProbeZone: zone transfers

`ProbeZone`{% include unreleased.html library="ProbeZone" %} does what the CLI's `-axfr` does before a scan, with the same code and limits. It looks up the domain's name servers through `ZoneOptions.Resolver` (default `8.8.8.8:53`), asks at most 8 of them, on at most 2 addresses each, for a full zone transfer (AXFR), and asks one how the zone proves a name does not exist:

```go
info, err := subenum.ProbeZone(ctx, "example.com", subenum.ZoneOptions{})
if err != nil {
    return err // a bad domain or option, or the name server lookup failed
}
fmt.Println(info.TransferAllowed) // name servers that allowed a transfer
fmt.Println(info.Names)           // the names they gave, relative to the domain
if info.Denial == "nsec" {
    fmt.Println("plain NSEC: anyone can list the zone by walking it")
}
```

Most name servers refuse transfers, which is the correct configuration and not an error. `Denial` is `nsec`, `nsec3`, `none` (no DNSSEC), or empty when no name server answered the probe. To scan the transferred names, pass `ZoneTransfer(opts)`{% include unreleased.html library="ZoneTransfer" %} in `Config.Sources`: its names are looked up like any other, so only names that still resolve are reported.

With `ZoneOptions.WalkNSEC`, `ProbeZone` also walks a zone signed with plain NSEC, as the CLI's `-nsec-walk` does, and lists its names in `info.Walked`; `info.WalkStop` says why a walk stopped early or did not run. The walk asks the name server that answered the probe, one query per name, paced by `ZoneOptions.Rate` and capped by `ZoneOptions.MaxQueries` (10,000 by default). `ZoneOptions.Attempts` is how many times a step is sent when the network fails (once by default), so one lost packet need not end the walk. `NSECWalk(opts)`{% include unreleased.html library="NSECWalk" %} is the matching `Config.Sources` entry: it walks without asking for a transfer, labels its results `nsec`, and leaves out the names `Config.Exclude` rules out. To test names you already hold, such as another tool's output, alongside `Words`, pass `NamesSource(names)`{% include unreleased.html library="NamesSource" %}, the CLI's `-names`: it takes full host names, keeps those under `Domain` (an IDN in punycode), labels its results `names`, and sends nothing anywhere. For a zone signed with NSEC3, `NSEC3Collect(opts)`{% include unreleased.html library="NSEC3Collect" %} is the CLI's `-nsec3-collect`: it gathers the chain of hashed names without a transfer, adds no names, and has the candidates whose hash the chain holds tested first, labelled `nsec3`; a zone signed with plain NSEC or unsigned is not collected, which is no error.

These queries go to the domain's own name servers, not to `Resolver`, and they are **not paced by `Rate`**, just as the CLI's `-axfr` is not: at most 34 queries in all (the name server lookup, two address lookups and up to two transfers per name server, and one DNSSEC probe). `ZoneOptions.Timeout` (default `1s`) bounds each lookup; a transfer gets at least 10 seconds.

## Resuming a stopped scan

A scan that `MaxDuration`, the reliability guard or a cancelled context stopped before its candidates ran out sets `Stats.Checkpoint`{% include unreleased.html library="Checkpoint" %}: opaque bytes that hold its results, how far it got and what each of `Sources` returned. Store them as they are, and pass them back as `Config.ResumeFrom`{% include unreleased.html library="ResumeFrom" %} with the same settings to test the rest:

```go
_, stats, err := subenum.Scan(ctx, cfg) // cfg.MaxDuration: 10 * time.Minute
if stats.Checkpoint != nil {
    cfg.ResumeFrom = stats.Checkpoint
    results, stats, err = subenum.Scan(ctx, cfg)
}
```

The resumed scan sends the stopped one's results again, then the ones it finds, and its `Stats` count both parts as one scan, each name once. Sources are not asked again: the names they gave are reused, so the candidates keep their order, and a simulated scan reuses its seed. A different `Domain`, `Words`, `Types`, `Sources`, `Exclude` or other setting that decides what is tested is refused with `ErrCheckpointMismatch`{% include unreleased.html library="ErrCheckpointMismatch" %}; the pacing settings (`Rate`, `Timeout`, `Attempts`, `Concurrency`, `MaxDuration`, `AutoRate`, `NoAbort`) may change. A scan whose main pass finished sets no checkpoint, and `ResumeFrom` cannot be used with `NSEC3Collect`, whose chain is not saved. The checkpoint is the command line's resume state for one target, so the two count and repeat lookups the same way.

## Configuration

| Field | Default | What it does |
|---|---|---|
| `Domain` | required | Apex to enumerate under. |
| `Words` | `DefaultWords()` | Labels to try, or dotted paths such as `api.eu`. An empty, non-nil list tries none: only the names `Sources` and `ServiceNames` add, and `ErrNoWords` without either. |
| `Resolver` | `8.8.8.8:53` | Trusted server: `ip:port`, `tls://host`, or `https://host/path`, or a comma-separated list of up to three of one transport, asked in turn as the CLI's `-dns-server` list is. A `NoticeResolver`{% include unreleased.html library="NoticeResolver" %} event names a server of the list that keeps failing. |
| `ResolverPool` | none | Extra resolvers in any `Resolver` form (`ip:port`, `tls://host`, `https://host/path`). Every hit is re-checked against `Resolver`. |
| `RatePerResolver`{% include unreleased.html library="RatePerResolver" %} | unlimited | Queries per second to each `ResolverPool` member. `Rate` still caps the total, so the stricter limit wins. |
| `Concurrency` | `100` | Workers looking up names at once. |
| `Timeout` | `1s` | Bound on one lookup of one record type. |
| `Attempts` | `1` | Tries per name. Only failures are retried, never NXDOMAIN. |
| `Rate` | unlimited | Queries per second on the wire, counting every type, retry and probe. |
| `Types` | `A`, `AAAA` | Record types: `A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`, `SRV` and `HTTPS`. `CNAME`, `NS`, `SRV` and `HTTPS` (an AliasMode target) populate `Result.Takeover`. |
| `Recursive`, `Depth` | off, `1` | Enumerate again under each name found. |
| `RecursiveWords` | `Words` | Labels a recursive scan tries under each name it finds, at depth 2 and below; a short list keeps deep recursion affordable. |
| `FollowRecords` | off | Also look up the names under `Domain` that a found name's `CNAME`, `MX`, `NS` or `HTTPS` records point at, once each, within `MaxQueries`. Their results' `Sources` are `records`. |
| `ServiceNames`{% include unreleased.html library="ServiceNames" %} | off | Also look up a built-in list of about 50 service names (`_sip._tcp`, `_ldap._tcp`, ...) under `Domain`, as the CLI's `-srv` does. Needs `SRV` in `Types`. Their results' `Sources` are `srv`. |
| `PTR`{% include unreleased.html library="PTR" %} | off | After the scan, look up the PTR records of the public addresses found and test the names under `Domain` they give, unless they were candidates or found already, as the CLI's `-ptr` does. Needs `A` or `AAAA` in `Types`; ignored with `Simulate`. The names tested count toward `MaxQueries` with the scan's. Their results' `Sources` are `ptr`; `Stats.PTRAddresses` and `Stats.PTRCandidates` count the pass, and a `NoticePTR` event says what `MaxQueries` or `MaxDuration` left out. A PTR lookup that fails is tried `Attempts` times; `Stats.PTRFailed` counts the addresses whose lookup still failed, a `NoticePTR` event names them, and from 1% of the addresses `Verdict` is at least degraded. `Stats.PTRExpired`{% include unreleased.html library="PTRExpired" %} says `MaxDuration` ran out before every address was looked up, and names the spent `MaxQueries` left untested count in `Stats.Skipped`; either makes `Verdict` at least degraded, as on the command line. |
| `MaxQueries` | unlimited | Cap on candidate names tested. |
| `MaxDuration`{% include unreleased.html library="MaxDuration" %} | unlimited | Time budget from the start of `Run`, not counting the preflight and wildcard probes sent before the first candidate lookup, so `Run` can take longer. Then no new names are tested and the rest are counted in `Stats.Skipped`, with `Stats.Expired` set. |
| `AutoRate`{% include unreleased.html library="AutoRate" %} | false | When over a fifth of the last 200 lookups fail, halve the rate and keep going (a `NoticeRate` event says so), and raise it again once lookups succeed. It halves up to six times and not below 5 per second; only when it can slow down no further does the reliability guard apply. `Stats.RateBackoffs` and `Stats.FinalRate` report it. |
| `TakeoverProviders`{% include unreleased.html library="TakeoverProviders" %} | built-in list | Extra takeover-prone services (`{Suffix: ".example-cdn.net", Name: "example-cdn"}`) for `provider:` hints, added to the built-in list; a `Name` of `-` removes a suffix. `TakeoverProvidersOnly` uses them alone. |
| `RetryInconclusive`{% include unreleased.html library="RetryInconclusive" %} | false | Once every candidate is tried, look up each name that timed out, was refused or failed once more against `Resolver`. Names it resolves are reported but not expanded by `Recursive`. `Stats.Retried` and `Stats.Recovered` count the pass; `Stats.Inconclusive` lists the names still without an answer. |
| `Sources`{% include unreleased.html library="Sources" %} | none | Passive sources whose names are added after `Words` and looked up like them: `CertificateTransparency()`, `WaybackMachine()`, `CertSpotter()`{% include unreleased.html library="CertSpotter" %} (a second CT index; set `CERTSPOTTER_API_KEY` for more than its small keyless hourly quota), `OTX()`{% include unreleased.html library="OTX" %} (AlienVault OTX passive DNS; sends `OTX_API_KEY` when set), `ZoneTransfer(opts)` (see [Zone transfers](#probezone-zone-transfers)), `NSECWalk(opts)` (lists a zone signed with plain NSEC by walking its chain), `NSEC3Collect(opts)` (tests first the candidates an NSEC3 zone's chain holds), or your own `Source` (one `Names(ctx, domain)` method). A source that fails sends a `NoticeSource` event and the scan goes on; `Stats.SourcesFailed`{% include unreleased.html library="SourcesFailed" %} names it, and `Verdict` is then at least degraded, or unreliable when no candidate was left to test, in which case `Scan` returns an error. Ignored with `Simulate`. |
| `Exclude` | none | Out-of-scope names and `*.parent` branches, never queried. A `Domain` it rules out gets no `Sources` lookup, and `ZoneTransfer()` skips the name servers it rules out. |
| `Force` | off | Scan a wildcard zone, dropping answers that match its fingerprint. |
| `NoAbort` | off | Keep going when more than a fifth of lookups fail. `Run` still sends the warning as a `KindError` event; `Scan` returns no error for a scan that finished. |
| `Simulate`, `HitRate`, `Seed` | off, `15`, random | Synthetic results with no DNS traffic, for tests and demos. |
| `Verbose`, `Logf` | off, stderr | Log every lookup. Lines go to `Logf`, or to standard error when it is nil. |

`cfg.Validate()`{% include unreleased.html library="Config.Validate" %} returns the configuration error `Run` would return without starting a scan or sending queries. Call it before `Run` or `Scan` when a form or pipeline needs to check a `Config` first. If the word list has no usable entries, the error matches `ErrNoWords`{% include unreleased.html library="ErrNoWords" %}; use `errors.Is(err, subenum.ErrNoWords)` to identify that case.

## Accounting

`Stats` puts each candidate name into exactly one outcome: `Found`, `NXDomain`, `Timeout`, `Refused`, `Other` or `WildcardFiltered`. Alongside are `QueriesSent`, `Skipped` (left untested by `MaxQueries` or `MaxDuration`, with `Expired` set for the latter), `Excluded`, the result counters `Takeover`, `Internal` and `Partial` (names a requested type's lookup failed for while another answered; each such `Result` has `Partial` set and may lack that type's records), and the resolver-pool counters `PoolHits`, `Confirmed` and `Unconfirmed`. `Aborted` means the reliability guard stopped the scan, so the negatives mean nothing. `BranchesSkipped`{% include unreleased.html library="BranchesSkipped" %} (found names of a `Recursive` scan not expanded because their wildcard check was inconclusive), `FollowDropped`{% include unreleased.html library="FollowDropped" %} (`FollowRecords` targets past the scan's limit, not looked up) and `Unfiltered`{% include unreleased.html library="Unfiltered" %} (the wildcard check failed and `Force` scanned without filtering) count work left untested, and each makes `Verdict` at least degraded. `Wildcard` and `WildcardFingerprint` describe a wildcard zone. `RetryInconclusive` fills `Retried`, `Recovered` and `Inconclusive` (the names still without an answer), and `AutoRate` fills `RateBackoffs` and `FinalRate`. `Total()` sums the outcomes. `Verdict(interrupted)`{% include unreleased.html library="Verdict" %} applies the CLI run-quality report's rules: `VerdictComplete`, `VerdictDegraded` or `VerdictUnreliable`, with the reason in plain words (naming `Config` fields such as `MaxQueries`).

## Testing your integration

Set `Simulate` in tests and examples. It exercises the full pipeline with no DNS queries, and a fixed `Seed` makes the results reproducible:

```go
results, _, err := subenum.Scan(ctx, subenum.Config{
    Domain:   "example.com",
    Words:    []string{"www", "api", "mail", "dev"},
    Simulate: true,
    HitRate:  50,
    Seed:     42,
})
```

> **Authorized use only.** Only enumerate domains you own or have permission to test.
