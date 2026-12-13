---
layout: default
title: Terminal UI
description: The form-driven terminal interface, its fields and keys.
---

# Terminal UI

```bash
subenum -tui
```

No flags required. Fill in the form and press `ctrl+r` to start scanning. Last-used values are saved to `last.json` in your user config directory (`~/.config/subenum/` on Linux, `~/Library/Application Support/subenum/` on macOS, `%AppData%\subenum\` on Windows) and restored on next launch. Leaving a numeric field blank uses its built-in default.

<img src="{{ '/assets/tui-demo.gif' | relative_url }}" alt="The subenum terminal UI: a scan form prefilled from the command line, then a simulated scan filling in results with a progress bar, ending in the verdict line and each result's records" width="860" height="556" loading="lazy">

Recorded with `subenum -tui -simulate -hit-rate 25 -rate 12 -w examples/sample_wordlist.txt example.com`, then `ctrl+r` and `v`.

## Form fields and their flags

Flags and a domain given with `-tui` fill the form, so a prepared command line opens ready to run: `subenum -tui example.com -w big.txt -r resolvers.txt`. The form takes one wordlist (the first `-w`), `-exclude-file` patterns are added to the **Exclude** field, and `-tui` warns about flags it has no field for (such as `-sarif`, `-inconclusive` or `-show-records`) on the form itself as well as on stderr. A built-in `-simulate-zone` scenario fills the **Lab Scenario** field; a scenario file is rejected with exit 2 before the TUI opens.

- **Lab Scenario** is `-simulate-zone` for the [built-in labs](labs.html): choose one with `space` or `←` `→`. It fixes **Domain** to `lab.example`, turns off Simulate, DNS Server, Resolver Pool and Sources, and shows LAB MODE on the form and the scan screen; the scan, its zone queries and its passes go to the scenario's local server, which stops when you leave the scan. An empty Wordlist field then uses the lab wordlist. The finished scan screen ends with the [lab score](labs.html), and the Stats File names the scenario and carries the score, as `-stats` does.
- **Hide Lab Score** is `-lab-score=false`, offered once a Lab Scenario is chosen: the score is left off the screen and out of the Stats File.
- **Domain** takes one domain, a comma-separated list (`example.com,example.org`), or `@file` naming a file of domains, one per line, as `-dL` does (`-tui -dL scope.txt` fills it in). The targets are scanned in turn with the same settings: the header names the one scanning (`example.org (2 of 3)`), the results stay on screen, the results file carries each name's target, and the Stats File reports every target. A target that cannot start is a failed target and the scan goes on to the next; `ctrl+c` stops the run where it is.
- **Hosts File** is `-hosts`: full host names to look up instead of a wordlist, each under the target it belongs to. It rules out a Wordlist file, No Wordlist and Recursive.
- **DNS Server** takes what `-dns-server` does, `system` included: the operating system's resolver, read when the scan starts. A comma-separated list of up to three servers is used in turn.
- **Wordlist is optional:** leave the field empty to scan with the bundled top-5000 list, as a missing `-w` does on the command line.
- **Resolver Pool** and **Rate/Resolver** are `-r` and `-rate-per-resolver`: the pool is a file of resolvers or, as with `-r`, a comma-separated list such as `1.1.1.1,8.8.8.8`. It is not used with Simulate on.
- **Auto Rate**, **Max Duration** (blank for none, or a duration such as `20m`) and **Retry Inconclusive** are `-auto-rate`, `-max-duration` and `-retry-inconclusive`.
- **Sources** takes what `-sources` does (any of `ct`, `wayback`, `certspotter` and `otx`; `-ct` fills in `ct`): the sources are asked while the wordlist loads, their names are scanned with the wordlist's, and a source that fails is a warning on the scan screen, not a failed scan; they are not asked with Simulate on.
- **Permute** is `-permute`: when the scan finishes, a second pass scans permutations of the names found, and its results are marked on the scan screen.
- **Zone Transfer** and **NSEC Walk** are `-axfr` and `-nsec-walk`: before the scan, the domain's name servers are asked for a zone transfer, and a zone signed with plain NSEC is walked, while the wordlist loads; their names are scanned with the wordlist's, the scan screen says what each gave (and warns about a server that allows transfers or a walkable zone), and neither runs with Simulate on.
- **NSEC3 Collect** is `-nsec3-collect`: before the scan, the chain of a zone signed with NSEC3 is gathered, and the candidates whose hash it holds are tested first, with `nsec3` among their sources; with a complete chain, Permute tests only the variants it holds. It adds no names and does not run with Simulate on.
- **Follow Records** is `-follow-records`: the names under the domain that a found name's CNAME, MX, NS or HTTPS records point at are looked up too.
- **No Wordlist** is `-no-wordlist`: the scan looks up only the names Sources, Zone Transfer, NSEC Walk and Service Names add, so one of them must be on; it rules out a Wordlist file and Recursive.
- **Service Names** is `-srv`: the built-in service names are looked up after the wordlist's, and it needs `SRV` in **Record Types**.
- **PTR Lookups** is `-ptr`: after the scan and any permutation pass, the PTR records of the public addresses found are looked up and the names under the domain they give are tested, within what the scan left of **Max Names**; it needs `A` or `AAAA` in **Record Types**, its results are marked on the scan screen, and it sends nothing with Simulate on.
- **Stats File** is `-stats`: when the scan ends, the run-quality report the CLI writes is saved there, zone transfer, NSEC walk and NSEC3 fields included.

With any of the discovery fields set, the results file says what proposed each name, as the CLI's does.

## Keys

| Key | Action |
| :--- | :--- |
| `tab` / `shift+tab` / `↑` `↓` | Navigate fields |
| `space` / `←` `→` | Choose the Lab Scenario |
| `space` | Toggle No Wordlist, Simulate, Recursive, Permute, Zone Transfer, NSEC Walk, NSEC3 Collect, Follow Records, Service Names, PTR Lookups, Auto Rate, Force, No Abort or Retry Inconclusive |
| `ctrl+r` | Start scan |
| `esc` | While the form is loading (reading the wordlist, asking the passive sources, a zone transfer or an NSEC walk): stop and return to the form |
| `ctrl+c` | Abort a running scan; quit the form or a finished scan |
| `r` | New scan - restores the values just scanned |
| `q` | Quit after scan completes |
| `p` | After a scan that `ctrl+c`, Max Duration or the reliability guard stopped, save its progress for a resume (see below) |
| `/` | Filter the results by name (during or after a scan); an internationalized name, shown with its Unicode form next to the `xn--` one, matches either spelling. `enter` keeps the filter, `esc` clears it. While typing, every key but `ctrl+c` goes to the filter |
| `t` | Show takeover candidates only (toggle) |
| `v` | Show each result's records under it (toggle) |
| `s` | Save the results after the scan: type a path and press `enter` (`esc` cancels). An existing file requires a second `enter` to confirm overwriting. The extension picks the format (`.txt`, `.json`, `.jsonl`, `.csv`; otherwise the form's Format), and with a filter on only the results it shows are saved |
| `esc` | Clear the filter |

## Saving progress and resuming

A scan of one domain that `ctrl+c`, Max Duration or the reliability guard stopped before its candidates ran out shows `p save progress`. `p` writes the scan's state to `subenum-resume.json` in the current directory, or the file `-tui -state <file>` names, in the same format the command line saves an interrupted run in: the form as a command line, a checksum of each input file, the position in the candidates, the results so far and what each passive source gave. Either front end continues it:

```bash
subenum -resume subenum-resume.json        # on the command line
subenum -tui -resume subenum-resume.json   # in the TUI
```

`-tui -resume` opens the TUI with the stopped scan's fields, not the remembered ones, and goes on at once: the results found so far are shown again (and written to the output file), the rest of the candidates are tested, and the counts join both parts, so a name found again past the resume point counts once. The passive sources are not asked again. The checks are the command line's: a changed input file or setting is refused, and the pacing flags may change, as with `-resume`. The TUI continues one domain's main pass, so a state of several domains, or one whose main pass had finished and a Permute or PTR pass was left, is continued with `subenum -resume`. A scan that asked the zone's name servers (Zone Transfer, NSEC Walk or NSEC3 Collect) offers no progress to save. `-tui -seed <n>` sets a simulated scan's seed, which a resumed simulation reuses.
