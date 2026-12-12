# Advanced Usage Examples for `subenum`

## Using Custom DNS Servers

Using alternative DNS servers can help in several scenarios:
- When your default DNS provider is slow or unreliable
- To avoid rate limiting from your ISP
- To potentially get different results based on how different DNS providers cache records

### Example: Using Cloudflare's DNS

```bash
./subenum -w wordlist.txt -dns-server 1.1.1.1:53 example.com
```

### Example: Using Google's DNS (explicit)

```bash
./subenum -w wordlist.txt -dns-server 8.8.8.8:53 example.com
```

## Verbose Mode

Verbose mode is useful for:
- Debugging connection issues
- Understanding which domains failed to resolve and why
- Getting more detailed information about successful resolutions, including IP addresses

### Example: Basic Verbose Mode

```bash
./subenum -w wordlist.txt -v example.com
```

### Example: Verbose Mode with Custom Settings

```bash
./subenum -w wordlist.txt -v -t 50 -timeout 2000 -dns-server 1.1.1.1:53 example.com
```

## Progress Reporting

Progress reporting is enabled by default but can be controlled:

### Example: Disable Progress Reporting

This is useful in scripted environments or when piping output to another tool:

```bash
./subenum -w wordlist.txt -progress=false example.com
```

## Combining Multiple Features

You can combine multiple options for your specific needs:

### Example: High Performance Scan

```bash
./subenum -w large_wordlist.txt -t 200 -timeout 500 example.com
```

### Example: Thorough Scan with Verbose Output

```bash
./subenum -w comprehensive_wordlist.txt -v -t 50 -timeout 3000 -dns-server 1.1.1.1:53 example.com
```

## Output Redirection

You can save the results to a file using standard shell redirection:

### Example: Save All Output (Including Verbose)

```bash
./subenum -w wordlist.txt -v example.com > all_output.txt 2>&1
```

### Example: Save Only Found Subdomains

Results go to stdout and progress to stderr, so you can pipe stdout directly:

```bash
./subenum -w wordlist.txt example.com > subdomains.txt
```

## Integration with Other Tools

`subenum` can be easily integrated with other security tools:

### Example: Piping to Subdomain Takeover Scanner

```bash
./subenum -w wordlist.txt example.com | your-takeover-tool
```

### Example: Use with Multiple Domains

Pass a file of apex domains (one per line, `#` comments allowed) with `-dL`. Each domain is scanned in turn as an independent scan, with its own preflight, wildcard check, `-max-queries` budget and reliability guard. Results go to a single output, so `-format json` produces one array:

```bash
./subenum -w wordlist.txt -dL examples/sample_domains.txt -format jsonl -o results.jsonl
```

Either input can come from standard input with `-`, but only one flag can read it (this holds for `-r`, `-exclude-file` and `-takeover-providers` too):

```bash
cat targets.txt | ./subenum -w wordlist.txt -dL -
generate-words | ./subenum -w - example.com
```

The exit code is non-zero if any domain fails, for example a wildcard domain without `-force`. The remaining domains are still scanned, except after a reliability abort, which skips the remaining targets unless `-no-abort` is set.

## Saving Results to a File

Use `-o` to write discovered subdomains to a file while still printing them to stdout:

```bash
./subenum -w wordlist.txt -o results.txt example.com
```

Combine with other flags for a full scan that saves output:

```bash
./subenum -w wordlist.txt -v -t 150 -o scan_results.txt example.com
```

## Multiple Attempts for Unreliable Networks

Use `-attempts` to set the total number of DNS resolution attempts per subdomain. Useful on flaky connections or rate-limited resolvers:

```bash
./subenum -w wordlist.txt -attempts 3 example.com
```

Combine with a longer timeout for maximum resilience:

```bash
./subenum -w wordlist.txt -attempts 3 -timeout 2000 -dns-server 1.1.1.1:53 example.com
```

## Simulation Mode

Use `-simulate` to run without making any real DNS queries. Ideal for demonstrations, CI testing, or exploring the tool's output format:

```bash
./subenum -simulate -w examples/sample_wordlist.txt example.com
```

Adjust the simulated hit rate (percentage of subdomains that appear to resolve):

```bash
./subenum -simulate -hit-rate 30 -w examples/sample_wordlist.txt example.com
```

Simulation mode with verbose output shows fake IPs and timings:

```bash
./subenum -simulate -hit-rate 25 -v -w examples/sample_wordlist.txt example.com
```

## Recursive Enumeration

Use `-recursive` with a `-depth` cap to enumerate subdomains of discovered subdomains. Each resolved subdomain is re-scanned with the same wordlist, up to the depth limit. A visited set provides loop and duplicate protection, and the progress total grows as new work is discovered:

```bash
./subenum -w wordlist.txt -recursive -depth 2 example.com
```

Combine with simulation mode to see how the work tree expands without any network I/O:

```bash
./subenum -simulate -hit-rate 100 -recursive -depth 3 -w examples/sample_wordlist.txt example.com
```

## Record Types

By default `subenum` looks up `A` and `AAAA` records. Use `-type` to choose which record types to query and treat as a hit. A subdomain counts as found if any requested type resolves:

```bash
./subenum -w wordlist.txt -type A,AAAA,CNAME example.com
```

Find only subdomains that are CNAMEs (useful for spotting potential takeovers):

```bash
./subenum -w wordlist.txt -type CNAME -format json example.com
```

`NS`, `MX` and `TXT` work the same way. An `MX` value reads `<preference> <host>`. With `NS`, a delegated subzone whose name server does not exist is marked `dangling-ns`, a takeover that CNAME-only scans miss:

```bash
./subenum -w wordlist.txt -type A,CNAME,NS -show-records example.com
```

The record type is captured per result, so JSON and CSV output carry it in the `records` field / `type` column.

## Rate Limiting

Use `-rate` to cap the total number of DNS queries per second across the whole worker pool. This is useful against rate-limited resolvers or to stay under a target query budget. `0` (the default) means unlimited:

```bash
./subenum -w wordlist.txt -rate 50 example.com
```

The limiter is context-aware, so `Ctrl+C` stays responsive while workers are waiting on it.

## Reliability Guard and `-no-abort`

Every query is classified as resolved, nxdomain, timeout, refused, or other. The
breakdown is printed after every scan. Once 200 queries have completed, if more
than 20% failed as timeout, refused, or other, the scan emits an error naming
the failure rate and likely resolver rate-limiting at the configured `-t` and
`-rate`, then aborts. NXDOMAIN is a definitive negative and is not counted as
a failure.

Pass `-no-abort` to keep the warning but finish the wordlist:

```bash
./subenum -w wordlist.txt -no-abort example.com
```

Or pass `-auto-rate` to slow down instead: when more than 20% of the last 200
lookups failed, the query rate is halved (with a `rate` notice) and raised
again once lookups succeed. The guard aborts only after six back-offs, or at 5
queries per second:

```bash
./subenum -w wordlist.txt -rate 200 -auto-rate example.com
```

## Query Cap and Recursion Ceiling

`-max-queries` stops admitting new work once the cap is reached (0 = unlimited).
Recursive scans also compute the theoretical ceiling (`sum n^d` over depth).
A ceiling above 1e7 refuses to start unless `-max-queries` or `-force` is set.

```bash
./subenum -w wordlist.txt -recursive -depth 2 -max-queries 50000 example.com
```

## Wildcard Fingerprint Filter

Wildcard detection probes random names under the domain: five at first, and
when their answers differ (a wildcard served from a rotating CDN or
load-balancer pool) it keeps probing, up to 128 probes, until the set of
answers stops growing. Those answers are the fingerprint. Without `-force` the
scan still exits. With `-force`, later results whose records all appear in the
fingerprint are dropped and counted as `wildcard-filtered`; a result that
shares only some records with it triggers two more probes before it is
judged. Recursive mode probes each newly resolved parent and skips expanding a
wildcard branch.

```bash
./subenum -w wordlist.txt -force example.com
```

## Output Formats

By default `subenum` prints human-readable `Found:` lines on a terminal and bare subdomain names when stdout is piped or redirected; add `-show-records` to include record values. Use `-format` to emit structured output instead. The `-o` file honors the same format.

### JSON

Emits a single JSON array of objects, each with the subdomain and its resolved records:

```bash
./subenum -w wordlist.txt -format json example.com
```

```json
[
  {
    "subdomain": "www.example.com",
    "records": [{ "type": "A", "value": "93.184.216.34" }],
    "sources": ["wordlist"]
  }
]
```

`sources` names what proposed the name: `wordlist`, `ct`, `wayback`, `certspotter`, `otx`, `axfr`, `nsec`, `srv` and `nsec3`, every one that had it, or `permute` alone for a `-permute` hit, `records` for a `-follow-records` hit and `ptr` for a `-ptr` hit. Real runs also add `first_seen` and `last_seen`, and `-dL` runs `target`; [docs/output.md](../docs/output.md) lists every field.

JSON is streamed: each element is written as it is found, and the array is closed when the scan ends, so a run interrupted with Ctrl+C still leaves a valid document.

### CSV

Streams a header followed by one row per record. The first three columns are always `subdomain,type,value`; more are appended when they apply, in this order:

| Column | When |
|--------|------|
| `simulated` | `-simulate` (every row is `true`) |
| `takeover_candidate` | `-type` includes `CNAME`, `NS`, `SRV` or `HTTPS` (see takeover hints in the README) |
| `change` | `-diff` (`added`, `removed` or, with `-diff-records`, `changed`) |
| `sources` | scan results: what proposed the name, joined with `;` (empty for a `removed` row) |
| `target` | `-dL`: the scanned domain that found the name |
| `first_seen`, `last_seen` | real runs (not `-simulate`): when the name was first and last seen |

```bash
./subenum -w wordlist.txt -format csv -o results.csv example.com
```

```csv
subdomain,type,value,sources,first_seen,last_seen
www.example.com,A,93.184.216.34,wordlist,2026-12-01T09:00:00Z,2026-12-01T09:00:00Z
```

With `-type A,CNAME` the header is `subdomain,type,value,takeover_candidate,sources,first_seen,last_seen`. Read columns by header name rather than position; [docs/output.md](../docs/output.md) lists every column.

## Continuous Integration / Automated Testing

For CI/CD environments, you can use the version flag to ensure the correct version is installed:

```bash
./subenum -version
# Output: subenum vX.Y.Z (the installed release)
```

Use simulation mode in CI pipelines to test the tool's behaviour without network access:

```bash
./subenum -simulate -hit-rate 20 -w examples/sample_wordlist.txt -o /tmp/results.txt example.com
``` 