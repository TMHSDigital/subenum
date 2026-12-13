---
layout: default
title: Scanning in practice
description: Choosing a wordlist, encrypted DNS, many targets at once, and interrupting and resuming a scan.
---

# Scanning in practice

How to size a scan, keep its traffic private, run it over many targets, and pick it up again after it stops.

## Choosing a wordlist

Results can only be as good as the wordlist. Without `-w`, subenum uses its bundled top-5000 list (`data/subdomains-5k.txt`, from SecLists' `subdomains-top1million-5000.txt`), a good first pass that takes seconds. For deeper coverage:

| List | Size | Notes |
|------|------|-------|
| [SecLists `Discovery/DNS`](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS) | 5k to 1M+ | `subdomains-top1million-20000.txt` and `-110000.txt` are the usual next steps |
| [Assetnote wordlists](https://wordlists.assetnote.io/) (`best-dns-wordlist.txt`) | ~9M | Built from real DNS data; for long, thorough scans |
| [n0kovo subdomains](https://github.com/n0kovo/n0kovo_subdomains) | 50k to 3M | Tiered lists from scraped certificates |
| [trickest wordlists](https://github.com/trickest/wordlists) | varies | Also maintains a public resolver list for `-r` |

List size sets the query volume: each entry costs one query per record type (two with the default `A,AAAA`), per attempt, per recursion level. A 1M-entry list at `-rate 500` is about 70 minutes of wire time per target, so pair big lists with `-rate` (and `-r` for a resolver pool), and use `-max-queries` as a budget. `-dry-run` prints the candidate count and the time it will take before anything is sent. `tools/wordlist-gen` builds a small target-specific list from a domain's own terms.

`-w` is repeatable (`-w general.txt -w target.txt`); an entry in more than one list is scanned once. Entries are prefixes. An entry that already ends in the target, such as `www.example.com` pasted from another tool's output, is scanned as `www` under `example.com`, and the scan notes how many entries it shortened. To look up full host names from another tool instead, use `-hosts`.

## Encrypted DNS: DoT and DoH

Where outbound UDP/53 is blocked or intercepted, point `-dns-server` at an encrypted resolver:

```bash
subenum -dns-server tls://1.1.1.1 example.com                          # DNS over TLS (port 853)
subenum -dns-server https://cloudflare-dns.com/dns-query example.com   # DNS over HTTPS
```

DoT connections are pooled and reused, and DoH uses one keep-alive HTTP client (HTTP/2 where the server offers it), so most queries skip the TLS handshake. Outcome classification and `-rate` accounting are identical to UDP, and the run-quality report names the `transport`. `-r` pool members take any `-dns-server` form, `tls://` and `https://` included, so pool traffic can be encrypted too; with `-r`, the `-dns-server` resolver stays the trusted one that re-validates every hit. `-dns-server` also takes a comma-separated list of up to three trusted resolvers of one transport, such as `-dns-server 8.8.8.8,1.1.1.1` or `-dns-server tls://dns.google,tls://one.one.one.one`. Every trusted lookup (the scan's own, a pool hit's re-validation, wildcard probes and the retry pass) goes to the next server in turn, so one that throttles a long run carries only its share. A name whose server answers REFUSED or SERVFAIL is asked once more, of another server in the list, and a server that times out or answers REFUSED or SERVFAIL three times in a row is skipped for 30 seconds while another is not. One server's answer confirms a name: two public resolvers can disagree on geo-balanced names, so agreement is not asked for. Reports name the list; a failed lookup's error names the server it went to, and a notice names a server when it is first skipped. DoH honours `HTTPS_PROXY` and `NO_PROXY`, so on a network whose traffic must go through an HTTP proxy, `https://` is the DNS transport that gets out; the run names the proxy it used.

## Many targets

```bash
subenum -dL domains.txt -format jsonl -o results.jsonl
```

With `-dL`, each domain is scanned in turn as an independent scan: `-max-queries`, `-rate` and the reliability guard apply per target. A failed target does not stop the others, but a reliability abort (the resolver looks overloaded) skips the remaining targets unless `-no-abort` is set. A per-target status list is printed at the end. Each JSON and JSONL result names the domain that found it in a `target` field, and under `-dL` CSV gains a last `target` column, so nested targets (`example.com` and `dev.example.com`) can be told apart; text output is unchanged.

## Interrupting and resuming

Press `Ctrl+C` at any time to abort. In-flight queries drain, partial results are flushed, and the process exits with code 130 (143 for SIGTERM, as sent by `docker stop` or systemd; 129 for SIGHUP, as sent on Unix when the terminal closes or an SSH session drops). Interrupted lookups are not counted as resolver failures.

subenum also saves where it stopped to `subenum-resume.json` (or the path given with `-state`): the original command line, a checksum of each input file, the position in the wordlist per target, and the results found so far. Continue with:

```bash
subenum -resume subenum-resume.json
```

A TUI scan that was stopped can be saved in the same format with `p`, and `subenum -tui -resume <file>` continues a saved scan of one domain in the TUI ([Terminal UI](tui.html#saving-progress-and-resuming)). The library's `Stats.Checkpoint` and `Config.ResumeFrom` do the same for a Go program ([Library](library.html#resuming-a-stopped-scan)).

The only flags `-resume` accepts next to the state file are the pacing flags `-attempts`, `-auto-rate`, `-max-duration`, `-no-abort`, `-rate`, `-rate-per-resolver`, `-t` and `-timeout`: for example `subenum -resume subenum-resume.json -rate 20 -auto-rate` continues a scan that timeouts slowed down at a gentler rate. They apply over the saved command line and are recorded in the next state file. Flags that change which names are queried or how wildcards are detected (`-w`, `-type`, `-dns-server`, `-depth` and the rest) cannot change on a resume.

### What a resume checks and repeats

The resumed run refuses to start if an input file, the wordlist (including the bundled one, which changes with the binary) or an effective setting (for example a `SUBENUM_*` variable or the config file) changed. It re-emits the earlier results (so `-o` and JSON output end up complete), skips targets that had finished, and continues the interrupted one from the first wordlist entry not yet fully looked up; a `-permute` pass resumes from its own position. At most about one worker pool's worth (`-t`) of lookups is repeated, and `-max-queries` covers the whole scan, so a resumed run only gets what is left of it.

In recursive mode, names found before the interrupt have their children re-scanned; a run stopped in its `-permute` pass resumes in that pass and does not scan the finished main pass again. An `-nsec-walk` that a network failure (a timeout, a refused connection) or `-max-duration` ended is taken up again where it stopped while the target's main pass is still unfinished, so a zone whose chain takes longer to walk than the time budget is listed over several runs; the names it lists then are tested after every other candidate. A resumed run that finishes deletes its state file, and one that stops again saves its state under the original `-state` name and deletes the file it was resumed from when that is another one.

A run that `-max-duration` stopped with names untested, or that the reliability guard aborted, saves the same state (its exit code does not change), so `-resume` continues it too: a scheduled job with a time budget can work through a large wordlist over several runs (the [GitHub Action](monitoring.html#the-subenum-github-action) does this itself when `max-duration` and `baseline-artifact` are set, keeping the state in the baseline artifact). When `-diff` and `-o` name the same file, a run that saves a resume state leaves that file unchanged, so the resumed run compares against the same baseline and then writes the full results. Runs that read an input from stdin (`-` for `-w`, `-hosts`, `-dL`, `-r`, `-exclude-file` or another file flag) cannot be resumed.

The state file holds the full command line, so a credential in a `-dns-server` URL is in it; see [Privacy](privacy.html).
