---
layout: default
title: CLI reference
description: Every subenum flag, its default, the exit codes, and where settings can come from.
---

# CLI reference

```bash
subenum [flags] <domain>
subenum [flags] -dL domains.txt
subenum completion bash|zsh|fish|powershell
subenum man
subenum diff [-records] [-type A,AAAA,CNAME] [-format text|json|jsonl|csv] <previous> <current>
subenum mcp [-allow domains] [flags]
subenum report -stats <run.json> [-results <results.jsonl>] [-changes <changes.jsonl>] [-limit 50]
```

Flags may appear before or after the domain. The domain is normalized to its host name before scanning: a URL's scheme and path, a `:port` and a leading `*.` are removed and an internationalized name becomes punycode, so `https://app.example.com/login` scans `app.example.com`, not `example.com`.

`completion` prints a shell completion script and `man` prints the man page, both generated from the same flags; release archives ship them under `completions/` and `man/`. `mcp`{% include unreleased.html command="mcp" %} serves subenum to AI agents over the Model Context Protocol, within the domains, resolver and budgets you give it; see [AI agents (MCP)](mcp.html) for its flags.

`diff`{% include unreleased.html command="diff" %} compares two saved results files, in any format subenum writes, without sending a DNS query. It prints `+ name` for names only in `<current>` and `- name` for names only in `<previous>` (`change` is `added` or `missing` in JSON, JSONL and CSV). A missing name is not proven gone, since nothing is looked up; `-diff` during a scan checks each one with a fresh lookup first. `-records` also prints `~ name` (`changed`) for names in both files whose records differ, compared as `-diff-records` does over the `-type` record types (every type by default); it needs JSON, JSONL or CSV files, and compares names only otherwise. The exit code is `4` when the files differ.

`report`{% include unreleased.html command="report" %} prints a run's summary as Markdown, the one the [GitHub Action](monitoring.html#the-subenum-github-action) writes to the job page, so other CI systems and a terminal get it too. It reads the `-stats` file, and optionally the run's JSONL results (`-results`, for the takeover candidates) and its `-diff` output (`-changes`, standard output of a `-format jsonl -diff` run, for the names added, removed and changed). It prints the verdict and its reason, a table of the targets (verdict, names found with `-permute` hits, queries, takeover candidates, internal addresses), the takeover candidates, and with `-diff` the change counts and lists. Each list shows at most `-limit` entries (default 50) and ends with `...and N more`. Record values, which the scanned zone controls, are shown with backticks and control characters replaced. It sends no DNS query.

## Flags

{% include unreleased-note.html %}

{% include flags.md %}

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Failure |
| `2` | Invalid arguments or configuration |
| `3` | Some `-dL` targets failed |
| `4` | `-diff` found added or removed names (or, with `-diff-records`, changed records); `subenum diff` found differences |
| `5`{% include unreleased.html flag="fail-on" %} | A `-fail-on` condition held for the finished run (see below); it replaces `0` and `4`, and a run that failed keeps `1` or `3` |
| `129` | Hung up (SIGHUP: a closed terminal or dropped SSH session; Unix only) |
| `130` | Interrupted (Ctrl+C) |
| `143` | Terminated (SIGTERM) |

`-fail-on <list>`{% include unreleased.html flag="fail-on" %} gates a scan on its own report, without jq. It takes a comma-separated list of conditions, checked once the run has written its report; when any holds, the run exits `5` and an error line on stderr names what held:

| Condition | Holds when |
|---|---|
| `degraded` | The run's verdict is `degraded` or `unreliable` (anything but `complete`) |
| `unreliable` | The run's verdict is `unreliable` |
| `takeover` | A target has a takeover candidate (`takeover_candidates` in the report) |
| `internal` | A target has a name with an internal address (`internal_addresses`) |
| `axfr` | A name server allowed an `-axfr` zone transfer (`axfr_allowed`) |

`5` replaces `0` and the `-diff` code `4`. A run that failed keeps `1` or `3`, and a signal keeps its own code: a job that stops on any non-zero exit stops on all of them. `-fail-on degraded` does what the `jq -e '.verdict == "complete"'` gate in [Pipelines](pipelines.html) did. An unknown condition is a usage error (`2`).

## Defaults from the environment or a file

Settings you repeat on every run can live in the environment or a config file. They apply to scans (and `-tui`), not to the `mcp` subcommand, which takes its settings from its own flags only. Precedence, highest first: **command-line flag, then `SUBENUM_*` environment variable, then config file, then built-in default.**

- Each flag reads `SUBENUM_<FLAG>`, upper-cased with dashes as underscores: `SUBENUM_DNS_SERVER`, `SUBENUM_RATE`, `SUBENUM_T`.
- The config file is `config.json` in your user config directory (`~/.config/subenum/` on Linux, `~/Library/Application Support/subenum/` on macOS, `%AppData%\subenum\` on Windows), or the path in `SUBENUM_CONFIG`, which must exist. `-config <file>` reads another file for one run instead, which must exist too; the command line still overrides it, and `-print-config` names the file it read. Keys are flag names; values are strings, numbers or booleans, and `dns-server`, `exclude`, `type` and `sources` also take a list of strings (`"dns-server": ["8.8.8.8", "1.1.1.1"]`). The repeatable `w`, `o`, `recursive-w` and `permute-w` take a list too, one file per entry (`"o": ["names.txt", "jsonl:results.jsonl"]`); a string for them, in the config file or in `SUBENUM_W`, `SUBENUM_O`, `SUBENUM_RECURSIVE_W` or `SUBENUM_PERMUTE_W`, is a comma-separated list, so name a file whose path has a comma in a list entry or on the command line. Mode flags (`tui`, `version`, `print-config`, `dry-run`, `resume`, `config`, `h`, `help`) are command-line only: in the config file they are an error, and so is `SUBENUM_TUI`, `SUBENUM_PRINT_CONFIG`, `SUBENUM_DRY_RUN` or `SUBENUM_RESUME` in the environment (`SUBENUM_VERSION` is ignored; `SUBENUM_CONFIG` names the config file, as above). The file holds one JSON object; anything after it is an error. A relative path in the config file or a `SUBENUM_*` variable (`"w": "words.txt"`) is read from the directory subenum runs in, as on the command line, not from the config file's directory.
- The TUI (`-tui`) starts its form from these values too, and from flags and the domain given with `-tui` on the command line, over the values it remembers from its last session.
- `subenum -print-config` prints every effective setting and where it came from: `flag`, `env`, `config` or `default`. A `tls://` or `https://` resolver shows as its scheme and host, as elsewhere, since its path, query or user name can hold a credential. With a bad value, `-version`, `-print-config` and `-tui` still run and warn, and `-h` still prints help; a scan refuses to start and names every bad value.
- A setting from the environment or the config file gives way to a flag on the command line that it conflicts with, with a note: a standing `dL` to a `<domain>` argument, `hosts` to `-w`, `-recursive` or `-no-wordlist`, `recursive` to `-hosts`, and `no-wordlist` to `-w` or `-hosts`. Two such settings from the same level are still an error.
- The config file may give each setting once; a key given twice is an error. A `SUBENUM_` variable that names no setting (`SUBENUM_DNSSERVER`) is ignored, and `-print-config` and `-v` name it, with the setting it was probably meant to be.
- `exclude` is the exception to precedence: its sources add up. A command-line `-exclude`, `SUBENUM_EXCLUDE` and the config file's `exclude` all apply, so an exclusion for one run cannot bring a standing out-of-scope name back into scope. To drop the file's list for a run, name another file with `-config`.
- When `-attempts` and the deprecated `-retries` both have a value, the one from the higher-precedence source wins; both on the command line (or both from the same file) is an error.

```json
{
  "dns-server": "tls://1.1.1.1",
  "rate": 200,
  "type": "A,AAAA,CNAME"
}
```

## Output streams

Resolved names go to stdout and nothing else does, so `subenum example.com | httpx` works as expected. Progress, warnings and the per-outcome breakdown go to stderr. `-o` writes the same results to a file in the chosen `-format`; results files are replaced atomically. Repeat `-o` to write several files. Without `-format`, a file's `.json`, `.jsonl` or `.ndjson`, `.csv` or `.txt` extension picks its format (`-o results.json` writes JSON); with `-format` set, a file without a prefix uses it, and a note says when its extension names another. A prefix always names the file's own format: `-o text:names.txt -o jsonl:results.jsonl` writes bare names and JSONL in one run, whatever `-format` stdout uses. [Output fields](output.html) lists every JSON, JSONL and CSV field and the `-stats` report's, with JSON Schema files.
