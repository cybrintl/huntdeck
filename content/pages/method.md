# How it works

HuntDeck answers one question about each published threat report: if the commands and registry changes in it happened on a monitored host, which public Sigma rules would fire? If you are new here, start with the [guide](https://cybrintl.github.io/huntdeck/guide/).

## How an alert is answered

[Check an alert](https://cybrintl.github.io/huntdeck/triage/) adds up evidence with fixed rules. No AI model is involved.

- **Real attacks.** The command is compared with every command in the library. Names, addresses and random strings are ignored. Shared words count more when they are rare, so `-urlcache` weighs more than `/c`. Commands with encoded text are never called the same, only similar.
- **Rules.** All public Sigma rules are evaluated. If you name the parent program, rules that look at it are decided as well.
- **Notes.** [One file](https://github.com/cybrintl/huntdeck/blob/main/knowledge/parts.yml) explains command options and marks the ones that are rare in normal use. A mark is dropped when at least two clean machines use the option too. Next to each note you see both counts.
- **Clean machines.** Process logs of seven Windows machines show which commands, folders, options and parent programs are ordinary. The logs come from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), a collection made to find false alarms in detection rules.

The answer is "serious" in any of these cases:

- A program that belongs to Windows runs from a folder where it never is.
- A high-severity rule matches.
- The same command is known from an attack, and a rule or a rare option supports that.
- A program such as Word or a web server started it, and a rule or a rare option supports that.
- Three or more rare options come together, or two in a command that resembles a real attack.

A command that clean machines run too is called normal, unless attackers ran the same one or there are strong signs against it. A single weak sign gives "check this". Attackers use ordinary tools too, so a match with a real attack does not prove one.

The [accuracy page](https://cybrintl.github.io/huntdeck/accuracy/) shows how often these answers are right.

## How a whole log is answered

If you open an export with several events, each one is answered as above. Process IDs connect a program to the one that started it. The page then shows the parts that stand out, how they came to run and what they started, and folds away the rest. Without process IDs the steps are listed by time.

A log that shows nothing is not proof of a clean computer. Code that runs inside a program that is already open leaves no process event.

## From report to artifact

The pipeline reads a fixed list of vendor and research feeds once a day. It parses each article and keeps command lines, PowerShell statements, registry paths and named pipes that appear as code, in tables or in running text. File paths are kept for reference only.

Some text is excluded on purpose:

- Sections on mitigation, detection and recommendations, because a command there is advice to defenders.
- Detection queries and YARA rules. They are counted, titled and linked to the publisher. They are never copied or rewritten.
- Hashes, domains and addresses. Other projects do that well.

Commands that exist only in screenshots are missed.

## From artifact to event

Each artifact is turned into the event it would have produced. `certutil -addstore ca x.cer` becomes a process creation event with an image name and a command line. `cmd /c` and `sh -c` are unpacked, so the child process is tested as well. A `reg add`, or a registry value set from PowerShell, also yields a registry event. A program started from a PowerShell command line gets its own process event.

A report quotes fragments, so a field can be incomplete. The program folder is often missing. The engine records that, and treats a test on the missing part as undecided. It does not guess.

## From event to verdict

Sigma rules for process creation, registry, file, pipe and PowerShell script block events are compiled and evaluated with three outcomes: true, false and undecided.

The site uses plain names. The data files and the command line use the short codes.

| Result | Code | Meaning |
| --- | --- | --- |
| Caught | `fires` | A detection rule of medium level or higher is true for the reported text |
| Low signal | `weak` | Only a hunting rule, or one of low or informational level, is true |
| Maybe | `depends` | A rule is undecided, and part of it matches the behavior |
| Missed | `silent` | No rule is true or usefully undecided |
| Everyday | `routine` | As missed, for an everyday command such as `ping`. An alert on it would be noise |
| Unclear | `inconclusive` | Nothing matched, and the report shortened the text |

Two assumptions matter. An exclusion in a rule is taken not to apply when the report says nothing about it. A rule that needs a specific parent process is listed separately when the report does not name the parent, and does not change the verdict.

## How the engine is checked

SigmaHQ publishes recorded attack events together with the rule each one has to trigger. The test suite replays every event in a supported category on each change, and the build fails if one is missed.

## What "Missed" does not say

It does not say that nobody detects the behavior. Commercial products, private rules and content in other languages are outside the evaluation. Elastic, Splunk, Microsoft and HEARTH content is searched by text and offered as a pointer, because HuntDeck does not evaluate those query languages.

Some Sigma rules are outside it too. Rules for Defender's own event log, network traffic and deleted registry keys are not evaluated, so a change to Defender settings can be missed here and still be covered there.

It does not say the behavior is malicious either. Plenty of commands are missed because a rule on them would be noisy. That is often the reason to hunt instead of alert.

## Checking your own logs, rules and logging

[Check my logs](https://cybrintl.github.io/huntdeck/logs/) uses the recorded values: the program, its parent, the user and the full command line. Commands that differ only in hosts, hashes, random names or numbers are shown as one entry, with a count of times and computers. A rule must be true for the event to appear. A rule that needs a field your export does not have stays silent, so include the parent program if you can. "Seen in real attacks" means the command has the same shape as one from a report.

[Check my rules](https://cybrintl.github.io/huntdeck/my-rules/) reads your KQL queries or Sigma files and tests them against every command in the library. The list of rules to add is built one at a time. Each step takes the public rule that catches the most commands still uncovered. It reflects the reports collected here and says nothing about how noisy a rule will be on your network.

[Check my logging](https://cybrintl.github.io/huntdeck/logging/) counts which kinds of log would hold each command. It assumes full command lines and a complete Sysmon configuration.

## The hunts, the map and the decoder

The [ready-made hunts](https://cybrintl.github.io/huntdeck/hunts/) are kept in `knowledge/hunts.yml`. The daily run never changes their steps. A search pattern in the same file picks the commands on each page, so new reports add to them.

The [ATT&CK map](https://cybrintl.github.io/huntdeck/coverage/) counts Sigma rules by the technique their authors assigned. An attacker command appears under a technique when a rule with that technique matches it. A command that no rule matches has no technique, because HuntDeck does not guess one.

The checker, the hunt list and the decoder run in your browser. The hunt list is kept in the browser's own storage.

## Where the KQL comes from

The KQL is the published Sigma rule, translated for Microsoft Defender XDR by pySigma. That is a converter with fixed field mappings, not a language model. Rules it cannot express are left out. The full set is available as [JSON](https://cybrintl.github.io/huntdeck/api/kql.json).

A translation inherits the logic of its rule. If the rule misses a command, its KQL misses it too, and the site says so next to the query. Every translated query is run in Microsoft's Kusto engine before it is published. The attack events recorded by SigmaHQ are rewritten to the layout of the Defender tables, and each query is run against all of them. A query that fails, or does not return the event recorded for its rule, is left off the site. The results also have to agree with HuntDeck's own evaluator, which reads the original events.

That test caught real faults. The converter's Defender profile looks for registry value names in the key column and writes numbers the way Sysmon does, so 45 of 57 registry queries missed their own event. HuntDeck corrects this with fixed mappings, which are in `tools/kql.py`.

Some Sigma rules have a wildcard in the middle of a text. The converter splits the text there and no longer checks the order of the parts, so the KQL can return more than the rule. Those queries say so in their header.

Two limits remain. The events were recorded with Sysmon and rewritten, not captured by Defender. And the test says nothing about volume, so check how much a query returns on your own data.

## Microsoft's own KQL

Microsoft publishes detection rules and hunting queries in the [Azure-Sentinel repository](https://github.com/Azure/Azure-Sentinel). HuntDeck reads the ones that filter single process, registry or file events and tests each command against them. Matches are listed below the result with a link to the original, marked as an alert rule or a hunting query.

They do not change the result, which is about Sigma. Most of them are hunting queries, and a person has to run those. A query that finds more than 4% of all commands here is left out, because it says little about any one of them. Queries that join tables or count events cannot be tested this way, so a missing match proves nothing.

## How your own KQL is tested

[Check my rules](https://cybrintl.github.io/huntdeck/my-rules/) reads the `where` filters of a query and applies them to the event that each reported command would have produced. It knows four tables: `DeviceProcessEvents`, `DeviceRegistryEvents`, `DeviceFileEvents` and `SecurityEvent`. A query with a join, a union or a threshold is listed as not tested, with the reason. A column that no report shows, such as a device name, stays undecided and is named next to the result.

The reader is checked against the converted Sigma rules. For every rule, the KQL and the Sigma version have to match the same commands in the library. They differ only for the rules with a wildcard, described above.

## Who writes the blog

Software does. A program picks the subject, counts what the sources say, computes the verdicts and assembles the text from sentences and notes kept in the repository. A language model may draft one section, the summary of the source report. That draft is rejected if it contains a name, number or file that the source does not, or if it copies ten words in a row. When it is used, the brief says so.

No query, rule or verdict comes from a model.

## Corrections

If a verdict is wrong, open an issue with the command and the rule. The engine, the notes and every past verdict are in the repository.
