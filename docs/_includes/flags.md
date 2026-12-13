<!-- Generated from subenum's flags by `make docs-flags`; do not edit. -->

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-attempts <int>` | 1 | Total DNS resolution attempts per subdomain, 1 = no retry (default 1) |
| `-auto-rate` | - | When over 20% of the last 200 lookups fail, halve the query rate and keep going (up to 6 times, down to 5 queries/s) instead of aborting; speed back up once lookups succeed |
| `-axfr` | - | Try a zone transfer (AXFR) from each of the target's name servers first, and add the names it gives as candidates and -permute seeds; also report a zone that DNSSEC NSEC lets anyone walk |
| `-config <file>` | - | Read flag defaults from this JSON file instead of $SUBENUM\_CONFIG or the per-user config file; the command line still overrides it |
| `-ct` | - | Add names from Certificate Transparency logs (crt.sh, one HTTPS request per target, no API key) as candidates and -permute seeds |
| `-dL <string>` | - | File of apex domains to scan, one per line (- for stdin); replaces the &lt;domain&gt; argument |
| `-depth <int>` | 1 | Max recursion depth when -recursive is set (1 = no recursion) |
| `-diff <string>` | - | Previous results file (any -format); report only names added or removed since then, and exit 4 when there are changes |
| `-diff-records` | - | With -diff, also report names whose records changed (a re-pointed CNAME, moved addresses), compared over the -type record types; needs a json, jsonl or csv -diff file |
| `-dns-server <string>` | 8.8.8.8:53 | DNS server: ip[:port] (UDP, TCP fallback), tls://host[:853] (DNS over TLS), https://host/path (DNS over HTTPS), or system for the resolvers the operating system uses (up to 3 nameservers of /etc/resolv.conf, or on Windows of the network adapters, as a list); a comma-separated list of up to 3 servers of one transport takes the trusted lookups in turn, a failing one benched for a while |
| `-dry-run` | - | Print the plan without scanning: candidates after dedupe and -exclude, query and duration estimates, and the resolver preflight (its only DNS query, also sent to each -r pool resolver); then exit |
| `-exclude <patterns>` | - | Comma-separated out-of-scope names and \*.parent patterns; never queried or expanded; adds to the list from SUBENUM\_EXCLUDE and the config |
| `-exclude-file <string>` | - | File of out-of-scope names and \*.parent patterns, one per line (# comments allowed) |
| `-fail-on <string>` {% include unreleased.html flag="fail-on" %} | - | Comma-separated conditions that end a finished run with exit 5: degraded (the verdict is degraded or unreliable), unreliable (the verdict is unreliable), takeover (a takeover candidate), internal (a name with an internal address), axfr (a name server allowed a zone transfer); a failed run keeps its own exit code |
| `-follow-records` | - | Also test the names under the target that found names' CNAME, MX, NS and HTTPS records point at, once each, unless they are already candidates; they count against -max-queries |
| `-force` | - | Scan a wildcard zone, filtering its answers; also scans unfiltered when the wildcard check fails, and lifts the -recursive query ceiling |
| `-format <string>` | text | Output format: text, json, jsonl, or csv |
| `-hit-rate <int>` | 15 | In simulation mode, percentage of names that resolve (1-100) |
| `-hosts <file>` | - | A file of full host names to resolve instead of a wordlist, one per line (- for stdin); each target looks up only the names under it, names under no target are skipped |
| `-inconclusive <string>` | - | Write the names still without an answer (timeout, refused, other) to this file, one per line, to rescan with -w |
| `-lab-score` | true | With -simulate-zone, end each target with a score against the names the scenario defines: found of total, the names missed and the record types that find them, the names it makes fail, and results it does not define; also in -stats. -lab-score=false hides it |
| `-log-format <string>` | text | Diagnostics format on stderr: text, or json for one JSON object per line (level, kind, target, message); results on stdout are unchanged |
| `-max-duration <duration>` | 0s | Time budget for the whole run, e.g. 20m (0 = unlimited); then no new names are tested, lookups in flight finish, and the run ends with its report, a degraded verdict and saved state for -resume to continue from |
| `-max-queries <int>` | - | Max candidate names to test per target, shared by the scan and its -permute and -ptr passes (0 = unlimited); each name sends one query per record type, per attempt |
| `-names <file>` {% include unreleased.html flag="names" %} | - | A file of full host names, such as another tool's output, tested alongside the wordlist (- for stdin): each target tests the names under it, with source names, and they seed -permute; names under no target are skipped |
| `-no-abort` | - | Do not abort when the resolver failure rate exceeds 20% (warning is still emitted) |
| `-no-wordlist` | - | Test no wordlist: look up only the names -ct, -sources, -names, -axfr, -nsec-walk and -srv add (one of them is needed); cannot be used with -w, -hosts or -permute-only, and -recursive needs -recursive-w |
| `-nsec-walk` | - | When the target's zone is signed with plain DNSSEC NSEC, list it by walking the NSEC chain at its name server first, and add the names as candidates and -permute seeds; one query per name, paced by -rate and bounded by -max-queries, -max-duration and -exclude |
| `-nsec3-collect` | - | When the target's zone is signed with NSEC3, gather its chain of hashed names at its name server first (paced by -rate, at most the -max-queries number of queries, bounded by -max-duration), and test the candidates whose hash it holds before the rest; with a complete chain, -permute tests only the variants it holds |
| `-o <file>` | - | Write results to file (in addition to stdout); repeat for several files, each in the format named as a prefix, format:path (jsonl:results.jsonl), else in the one its .json, .jsonl, .ndjson, .csv or .txt extension names unless -format is set, else in -format |
| `-permute` | - | After each scan, scan permutations of the names found (api -&gt; api-dev, dev-api, dev.api, api2, ...) |
| `-permute-only` | - | Skip the wordlist scan and run only the -permute pass over the -seeds names; needs -seeds, and cannot be used with -w, -hosts, -recursive, -recursive-w or the flags that add candidates (-ct, -sources, -axfr, -nsec-walk, -srv, -follow-records) |
| `-permute-w <file>` | - | Path to a file (- for stdin) of the words -permute combines with each seed name, one per line, instead of the built-in list; repeat to combine several |
| `-print-config` | - | Print every setting's effective value and its source (flag, env, config or default), then exit |
| `-progress` | true | Show progress during scanning |
| `-ptr` | - | After each scan, look up the PTR records of the public addresses found, and test the names under the target they give, unless already found, within what the scan left of -max-queries; the PTR queries are paced by -rate and bounded by -max-queries, -max-duration and -exclude, which also takes reverse zones such as \*.2.0.192.in-addr.arpa |
| `-r <string>` | - | File of resolvers (ip[:port], tls://host[:port] or https://host/path, one per line), or a comma-separated list of them, to spread queries over; every hit is re-validated against -dns-server |
| `-rate <int>` | - | Max DNS queries per second on the wire, all workers combined; counts every record type, retry and wildcard probe (0 = unlimited) |
| `-rate-per-resolver <int>` | - | With -r, max DNS queries per second sent to each pool resolver; -rate still caps the total (0 = unlimited) |
| `-recursive` | - | Recursively enumerate subdomains of discovered subdomains |
| `-recursive-w <file>` | - | Path to a wordlist file (- for stdin) of the labels -recursive tries under each name it finds, at depth 2 and below; repeat to combine several; omitted: the -w list |
| `-resume <string>` | - | Resume a run that was interrupted, ran out of -max-duration or was aborted, from its state file (no other arguments but the pacing flags -rate, -rate-per-resolver, -t, -timeout, -attempts, -auto-rate, -no-abort and -max-duration) |
| `-retries <int>` | - | Deprecated: use -attempts instead |
| `-retry-inconclusive` | - | After each scan, look up once more (against -dns-server) every name that timed out, was refused or failed; names it resolves are reported, but not expanded by -recursive |
| `-sarif <string>` | - | Write takeover candidates (needs CNAME, NS, SRV or HTTPS in -type), and zone transfers allowed or NSEC-walkable zones found by -axfr or -nsec-walk, to this file as SARIF 2.1.0, for GitHub code scanning |
| `-seed <uint>` | - | In simulation mode, seed for reproducible results (0 = random; the seed used is printed) |
| `-seeds <string>` | - | Results file (any -format) whose names also seed -permute; implies -permute |
| `-show-records` | - | In text format, append each result's records (TYPE=value) |
| `-silent` | - | Pipeline mode: bare result names on stdout, and only errors (and a simulation warning) on stderr |
| `-simulate` | - | Run in simulation mode without actual DNS queries (for testing) |
| `-simulate-zone <string>` | - | Lab mode: answer every query from this scenario file, or a built-in scenario such as lab1 (lab1 to lab11), via a local DNS server, so no traffic leaves the machine (see the Labs page) |
| `-sources <string>` | - | Comma-separated keyless passive sources whose names become candidates and -permute seeds: ct (Certificate Transparency, crt.sh), wayback (Wayback Machine), certspotter (Certificate Transparency, SSLMate Cert Spotter; up to 10 pages, set CERTSPOTTER\_API\_KEY for a higher quota), otx (AlienVault OTX passive DNS; set OTX\_API\_KEY if OTX refuses keyless lookups); one HTTPS request per source and target |
| `-srv` | - | Also look up a built-in list of about 50 service names (\_sip.\_tcp, \_autodiscover.\_tcp, \_ldap.\_tcp, ...) under each target; needs SRV in -type |
| `-state <string>` | subenum-resume.json | Where a run that was interrupted, ran out of -max-duration or was aborted saves its state for -resume |
| `-stats <string>` | - | Write a JSON run-quality report (outcomes, queries sent, verdict) to this file |
| `-t <int>` | 100 | Number of concurrent workers |
| `-takeover-providers <string>` | - | File of takeover-prone services, one "&lt;suffix&gt; &lt;name&gt;" per line (.example-cdn.net example-cdn; # comments allowed; name - removes a suffix), added to the built-in list for takeover hints |
| `-takeover-providers-only` | - | Use only the -takeover-providers file, not the built-in provider list |
| `-timeout <int>` | 1000 | DNS lookup timeout in milliseconds |
| `-tui` | - | Launch the interactive terminal UI, its form pre-filled from the other flags and the domain argument |
| `-type <string>` | A,AAAA | Comma-separated DNS record types to look up: A, AAAA, CNAME, NS, MX, TXT, SRV, HTTPS (CNAME, NS, SRV and HTTPS aliases also check for takeovers; with NS, a name that fails with SERVFAIL is asked of the zone's own name servers for its delegation) |
| `-v` | - | Enable verbose output |
| `-version` | - | Show version information |
| `-w <file>` | - | Path to a wordlist file (- for stdin); repeat to combine several, deduplicated; omitted: the bundled top-5000 list |
