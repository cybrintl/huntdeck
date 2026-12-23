# HuntDeck

You have an alert with a command line. Is it an attack, or just Windows being Windows?

Paste it into HuntDeck. It knows both sides: what attackers ran in more than 330 published break-ins, and what clean Windows machines run all day. You see what each part does, how common it is, which public rules match and what to check next. Copy the note into your ticket. It runs in your browser, needs no account and sends nothing anywhere.

[Site](https://cybrintl.github.io/huntdeck/) | [Blog](https://cybrintl.github.io/huntdeck/briefs/) | [Check an alert](https://cybrintl.github.io/huntdeck/triage/) | [Browser extension](https://cybrintl.github.io/huntdeck/connect/) | [Guide](https://cybrintl.github.io/huntdeck/guide/) | [How it works](https://cybrintl.github.io/huntdeck/method/)

![HuntDeck explains a certutil download: what each part does, what to check next and which real attacks used it](docs/screenshot.png)

## How often is it right?

| Tested on | Result |
| --- | --- |
| 2,388 commands from seven clean Windows machines, each judged without its own data | 77% recognized as normal, 0.08% called serious by mistake |
| 1,151 attacker commands from published reports, each judged without its own reports | 81% flagged, 0.3% called normal by mistake |
| 113 recorded attack simulations, whole logs | 67% flagged. In many of the others the attack leaves no process event |

These numbers are from December 23, 2026. The current ones, with their limits, are on the [accuracy page](https://cybrintl.github.io/huntdeck/accuracy/). CI measures them on every change.

## For people who answer alerts

- **Open the hour around the alert.** Drop a CSV or JSON export on the page. You get a process tree with the ordinary parts folded away, and one note for the ticket.
- **Check an alert.** Paste a command, an event or alert JSON. The answer comes from clean machines, 1,600+ attacker commands, 2,300+ public Sigma rules and Microsoft's own KQL, added up by fixed rules. No AI model is involved.
- **Right-click in your SIEM.** A [browser extension](extension/background.js) with one permission opens the selected command. Splunk and Elastic can link to it directly.
- **Remember decisions.** Mark an alert as normal and say why. The reason appears the next time the same program runs the same command. Share the file with your team.

## For hunters and rule writers

- **Test a command or a whole report against public rules.** Paste it on the site. The rules run in your browser and nothing is sent.
- **Check your logs.** Open a CSV or JSON export from Defender, Sysmon, Security 4688, Splunk or Elastic. You see which commands match a public rule or a real attack, and which are rare. The file stays on your computer.
- **Check your rules.** Test your own KQL queries or Sigma files against 1,600+ attacker commands and see which public rules would add the most.
- **Check your logging.** Tick the logs you collect and see what stays invisible.
- **Run a ready-made hunt.** Eleven questions with steps and the real commands to search for.
- **Browse 1,600+ attacker commands,** each with its result, the closest rule and the reports that mention it.
- **Look up a program** such as certutil or rundll32: normal use, suspicious use and what attackers ran.
- **Get KQL.** 2,300+ public rules, of which 2,100+ come as KQL for Microsoft Defender XDR, each run in Microsoft's Kusto engine before it is published. Download one, a whole search, or a file for each hunt.
- **See rules per ATT&CK technique,** with a layer for ATT&CK Navigator.
- **Keep a hunt list** with notes, and export it as Markdown or CSV.
- **Decode** commands, extract and defang indicators, convert timestamps.

## Run it yourself

The [release](https://github.com/cybrintl/huntdeck/releases/latest) needs Node 22, no installation and no internet connection:

```sh
node huntdeck.mjs serve                          # the site and POST /api/triage on 127.0.0.1:8080
node huntdeck.mjs triage --json export.csv       # for scripts. Exit code 3 means serious
```

There is also a container image, `ghcr.io/cybrintl/huntdeck`. The [connect page](https://cybrintl.github.io/huntdeck/connect/) describes the API, and [SECURITY.md](SECURITY.md) says what is protected and what is not.

## From the command line

```text
$ npx tsx src/cli/main.ts check commands.txt

SILENT       reg add "HKLM\System\CurrentControlSet\Services\WdFilter" /v "Start" /t REG_DWORD /d "4" /f
             nearest  Security Service Disabled Via Reg.EXE, wants CommandLine contains v Start and d 4
```

That command turns off a Microsoft Defender driver. It comes from a [2021 ransomware intrusion](https://thedfirreport.com/2021/10/18/icedid-to-xinglocker-ransomware-in-24-hours/). Sigma has a rule for it, but the rule looks for `v Start` and `d 4`, and the operators put quotes around both values. Reading the report next to an ATT&CK matrix would not show that.

## The problem

A hunting team reads a report and has to decide what to look for. Mapping it to ATT&CK does not settle that, because a technique can have fifty rules and still miss the one command in the report. The useful question is narrower: would any rule fire on this exact text, and if not, which rule came closest and what did it want?

HuntDeck answers that by evaluation. It rebuilds the event each reported command would have produced and runs the Sigma rule logic against it.

## What it has found

The first run, on December 22, 2026, read 337 reports by 12 publishers, going back to 2017. The current numbers are on the [site](https://cybrintl.github.io/huntdeck/).

| | |
| --- | --- |
| Distinct behaviors extracted | 1,671 |
| Trigger an alerting rule | 919 |
| Trigger only a hunting or low-level rule | 230 |
| Trigger nothing | 273 |
| Median wait for a rule, where it came after the report | 262 days, for 149 behaviors |

The rest are everyday commands, depend on detail the report leaves out, or are cut short in the report. Rule dates come from the rules themselves.

## What it does each day

1. Reads 13 vendor and research feeds.
2. Extracts commands, PowerShell, registry paths and named pipes. Sections with defender advice are skipped.
3. Evaluates each one against the current SigmaHQ rules and gives a verdict: fires, weak, depends, silent, routine or inconclusive.
4. Looks up Elastic, Splunk, Microsoft Sentinel and [HEARTH](https://github.com/THORCollective/HEARTH) content that names the same program and argument.
5. Translates the Sigma rules to KQL for Microsoft Defender XDR with [pySigma](https://github.com/SigmaHQ/pySigma), a rule-based converter. Each evidence page shows the KQL of the rules that fire, or of the nearest one with a note that it has the same gap.
6. Updates a ledger in Git, so the day a gap closes is on record.
7. Writes one article for the [blog](https://cybrintl.github.io/huntdeck/briefs/), if there is something to say, and publishes the site.

It runs on GitHub Actions and GitHub Pages. There is no server, database or paid service.

## What it will not do

It never generates a query, a rule or a verdict with a language model. If a report ships queries, HuntDeck names them and links to the publisher.

A model may draft one paragraph per brief, the summary of the source report. The draft is thrown away if it contains a name, number or file name that the source does not. The brief says when a model was used. Without a model key, the brief quotes the publisher instead.

## How the engine is tested

SigmaHQ publishes recorded attack events with the rule each must trigger. CI replays all of them that fall in a supported category, 431 at the time of writing, and fails if one is missed.

The KQL gets the same treatment. Every translated query runs in Microsoft's Kusto emulator against the same events, rewritten to the Defender table layout, and has to agree with the evaluator. Queries that fail are not published.

The evaluator uses three-valued logic. Reports quote fragments, so a test on something the report does not mention is undecided. It is never counted as a miss.

## Run it

Node 22 or later and Git are required.

```sh
npm ci
npm run corpus                                   # download the rule repositories
npm run kql                                      # optional: translate the Sigma rules to KQL (needs Python 3.10+)
npm run kql:test                                 # optional: run every query in a local Kusto engine (needs Docker)
npm run huntdeck -- check report.html            # a file, a URL or - for standard input
npm run huntdeck -- check --json - < commands.txt
npm test && npm run lint:prose && npm run build
```

| Command | Purpose |
| --- | --- |
| `check` | Test one report or a list of commands |
| `triage` | Answer an alert or a whole export. `--json` for scripts |
| `serve` | Run the site and the API locally |
| `measure` | Measure the accuracy, and fail if it got worse |
| `article schtasks` | Write a comparison of one program for the blog |
| `corpus` | Download and compile the rule repositories |
| `ingest --pages 10` | Read the feeds, going back through archives where the feed allows it |
| `daily` | Update the ledger and write the brief |
| `publish` | Send the newest brief to configured platforms |
| `site` | Build `dist/` |
| `lint` | Check all prose against the house style |

## Layout

```text
src/engine/      Sigma compiler, evaluator, extraction. Runs in Node and the browser
src/pipeline/    Feeds, rule repositories, ledger, syndication
src/editorial/   Topic choice, brief composition, house style, grounding checks
src/site/        Static site generator
web/             Browser scripts and styles
knowledge/       Hunts, notes on programs and telemetry, ATT&CK names. The pipeline never edits them
content/briefs/  Published briefs
data/            Reports, seen URLs and the verdict ledger
```

Setup for your own copy, including syndication, is in [docs/OPERATIONS.md](docs/OPERATIONS.md). To add a source, a note or a fix, see [CONTRIBUTING.md](CONTRIBUTING.md).

## Related work

[How HuntDeck compares](https://cybrintl.github.io/huntdeck/compare/) lists other tools and when to choose them.

- [HEARTH](https://github.com/THORCollective/HEARTH) collects hunt hypotheses. HuntDeck links to them where they match.
- [TI Mindmap HUB](https://ti-mindmap-hub.com) summarizes and structures threat reports.
- [RSigma](https://github.com/timescale/rsigma) evaluates Sigma rules against your logs. HuntDeck evaluates them against published reporting.

## Limits

- Commands shown only in screenshots are missed.
- Cloud, identity and network rules are not evaluated yet.
- Silent means that no public Sigma rule fires on the text. Matching queries that Microsoft publishes are listed separately. Commercial and private rules are outside the test.

## License

Code is under [Apache-2.0](LICENSE). Sigma rules belong to their authors under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Reports belong to their publishers. HuntDeck stores short quotations and links, never articles. See [docs/ATTRIBUTION.md](docs/ATTRIBUTION.md).
