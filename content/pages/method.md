# Method

HuntDeck answers one question about each published threat report: if the commands and registry changes in it happened on a monitored host, which public Sigma rules would fire?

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

| Verdict | Meaning |
| --- | --- |
| Fires | A detection rule of medium level or higher is true for the reported text |
| Weak | Only a hunting rule, or one of low or informational level, is true |
| Depends | A rule is undecided, and part of it matches the behavior |
| Silent | No rule is true or usefully undecided |
| Routine | As silent, for an everyday command such as `ping`. An alert on it would be noise |
| Inconclusive | Nothing matched, and the report shortened the text |

Two assumptions matter. An exclusion in a rule is taken not to apply when the report says nothing about it. A rule that needs a specific parent process is listed separately when the report does not name the parent, and does not change the verdict.

## How the engine is checked

SigmaHQ publishes recorded attack events together with the rule each one has to trigger. The test suite replays every event in a supported category on each change, and the build fails if one is missed.

## What a silent verdict does not say

It does not say that nobody detects the behavior. Commercial products, private rules and content in other languages are outside the evaluation. Elastic, Splunk, Microsoft and HEARTH content is searched by text and offered as a pointer, because HuntDeck does not evaluate those query languages.

Some Sigma rules are outside it too. Rules for Defender's own event log, network traffic and deleted registry keys are not evaluated, so a change to Defender settings can be silent here and still be covered there.

It does not say the behavior is malicious either. Plenty of silent commands are silent because a rule on them would be noisy. That is often the reason to hunt instead of alert.

## Where the KQL comes from

The KQL on evidence pages is the published Sigma rule, translated for Microsoft Defender XDR by pySigma. That is a converter with fixed field mappings, not a language model. Rules it cannot express are left out. The full set is available as [JSON](https://cybrintl.github.io/huntdeck/api/kql.json).

A translation inherits the logic of its rule. If the rule misses a command, its KQL misses it too, and the page says so. Every translated query is run in Microsoft's Kusto engine before it is published. The attack events recorded by SigmaHQ are rewritten to the layout of the Defender tables, and each query is run against all of them. A query that fails, or does not return the event recorded for its rule, is left off the site. The results also have to agree with HuntDeck's own evaluator, which reads the original events.

That test caught real faults. The converter's Defender profile looks for registry value names in the key column and writes numbers the way Sysmon does, so 45 of 57 registry queries missed their own event. HuntDeck corrects this with fixed mappings, which are in `tools/kql.py`.

Two limits remain. The events were recorded with Sysmon and rewritten, not captured by Defender. And the test says nothing about volume, so check how much a query returns on your own data.

## Who writes the briefs

Software does. A program picks the subject, computes the verdicts and assembles the text from sentences and analyst notes kept in the repository. A language model may draft one section, the summary of the source report. That draft is rejected if it contains a name, number or file that the source does not, or if it copies ten words in a row. When it is used, the brief says so.

No query, rule or verdict comes from a model.

## Corrections

If a verdict is wrong, open an issue with the command and the rule. The engine, the notes and every past verdict are in the repository.
