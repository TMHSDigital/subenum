---
layout: default
title: Pipelines
description: Chain subenum with dnsx, httpx and nuclei, and gate each step on the run-quality verdict.
---

# Pipelines

subenum is built to sit at the start of a recon pipeline. With `-silent`,
stdout carries one resolved name per line and nothing else, and stderr carries
only errors, so its output pipes straight into the next tool. Even without
`-silent`, results go to stdout and everything else to stderr, and piped text
output is already bare names.

Only scan domains you own or are authorized to test. Every recipe below works
offline against a [lab zone](labs.html) first:

```bash
subenum -silent -simulate-zone examples/labs/lab1-first-scan.zone lab.example
```

## Resolve, probe, scan

```bash
# Names with their A records (dnsx re-resolves them; subenum already did,
# so this is for formatting or a second resolver's opinion).
subenum -silent example.com | dnsx -silent -a -resp

# Live web services: status, title and technologies.
subenum -silent example.com | httpx -silent -status-code -title -tech-detect

# Subdomain takeover checks on every name found.
subenum -silent -type A,AAAA,CNAME example.com | nuclei -silent -tags takeover
```

## Gate the pipeline on the verdict

A scan that hit a rate-limiting resolver can return a fraction of the real
names and still exit 0. The [run-quality report](cli.html) says whether the
result set can be trusted, and `-fail-on degraded`{% include unreleased.html flag="fail-on" %}
checks it for you: a run whose verdict is not `complete` exits 5, with an
error line on stderr naming the verdict, so no jq is needed:

```bash
subenum -silent -fail-on degraded -stats run.json -o names.txt example.com || exit 1
httpx -silent -l names.txt
```

`-fail-on unreliable` lets a `degraded` run through and stops only an
`unreliable` one. The [exit codes](cli.html#exit-codes) list every condition;
exit 5 stays apart from the `-diff` code 4.

With `-format jsonl`, the same report is the last line of the output, so one
file holds both. `-o` can be given more than once, and a format prefix
(`jsonl:results.jsonl`)
gives a file its own format, so one run saves bare names for the next tool and
JSONL with the report (and a future `-diff` baseline):

```bash
subenum -silent -fail-on degraded -o names.txt -o jsonl:results.jsonl example.com > /dev/null || exit 1
httpx -silent -l names.txt
```

Each `-o`, `-stats`, `-sarif` and `-inconclusive` file must be its own: one
file named twice, however it is spelled, is a usage error rather than one
output silently replacing the other.

## Takeover candidates first

With CNAME lookups, subenum marks names whose alias target does not resolve or
points at a takeover-prone service; with NS lookups
(`-type NS`), names delegated to a name
server that does not exist (`dangling-ns`). Send those to a closer look before the
rest:

```bash
subenum -silent -format jsonl -type A,AAAA,CNAME example.com \
  | jq -r 'select(.takeover_candidate) | "\(.subdomain)\t\(.takeover_candidate)"'
```

To fail the job when there is any, add `-fail-on takeover`; it combines with
the other conditions, as in `-fail-on degraded,takeover`. `internal` (a public
name with an internal address) and `axfr` (a name server that allowed an
`-axfr` zone transfer) gate the same way:

```bash
subenum -silent -fail-on degraded,takeover -type A,AAAA,CNAME -o names.txt example.com || exit 1
```

## Many targets

`-dL` scans a list of apex domains with one combined output; each target gets
its own preflight, wildcard check and verdict in the report:

```bash
subenum -silent -dL scope.txt -exclude-file out-of-scope.txt -stats run.json \
  | httpx -silent
```

## Machine-readable diagnostics

`-log-format json`{% include unreleased.html flag="log-format" %} turns stderr into JSON Lines, so CI can act on a warning
without matching `Note:` or `Warning:` text. Each line has `time`, `level`
(`error`, `warn`, `notice`, `info`, `debug`), `kind`, `target` (the domain
being scanned, when there is one) and `message`; engine notices also list the
settings they name as codes in `settings`. Results on stdout are unchanged:

```bash
subenum -log-format json -stats run.json example.com 2> log.jsonl > names.txt
jq -r 'select(.level == "warn" or .level == "error") | "\(.kind): \(.message)"' log.jsonl
```

```json
{"time":"2026-11-09T12:00:00.000Z","level":"warn","kind":"cap","target":"example.com","message":"query cap reached (-max-queries 3); skipped 3 additional jobs","settings":["max_queries"]}
```

Progress is an event (`"kind":"progress"` with a `progress` object of
`percent`, `processed`, `total`, `found` and `eta_seconds`) and, as on a piped
stderr, appears only when `-progress` is given explicitly. Errors in the
command line itself are JSON lines too, once `-log-format json` has been read
(from the command line before the error, `SUBENUM_LOG_FORMAT` or the config
file); `-h` help stays text.

## Tips

- Pace the scan with `-rate` when the next tool shares the same resolver or
  network budget; subenum counts every wire query against it.
- `-silent` still prints a one-line warning when results are simulated
  (`-simulate`), so a test run cannot be mistaken for a real one.
- For change detection over time, see [Monitoring](monitoring.html).
