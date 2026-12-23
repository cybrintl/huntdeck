# About

Analysts see the same kind of alert all day: a command line and a severity. HuntDeck explains the command, compares it with real attacks and says what to check next. It began with a different question, and that work feeds the answers.

Hunting teams read threat reports to decide what to look for next. The slow part comes after the reading. Someone has to work out which of the described commands the deployed rules already cover, and which ones need a person to go and look.

HuntDeck does that comparison in public, every day, for public rules. It takes the commands from the report, evaluates the real rule logic against them and keeps a record of what triggers nothing.

## Ways to use it

- Paste an alert into [Check an alert](https://cybrintl.github.io/huntdeck/triage/) and copy the note into your ticket.
- Read the daily brief and pick one gap to check in your own logs.
- Check that the rules listed as firing are deployed. That is cheaper than a hunt and often finds more.
- Paste commands from an internal incident into the [checker](https://cybrintl.github.io/huntdeck/check/). It runs in your browser and sends nothing.
- Open an exported log in [Check my logs](https://cybrintl.github.io/huntdeck/logs/), or your KQL and Sigma rules in [Check my rules](https://cybrintl.github.io/huntdeck/my-rules/).
- Start from a [ready-made hunt](https://cybrintl.github.io/huntdeck/hunts/) and add its commands to your hunt list.
- Pull the [JSON](https://cybrintl.github.io/huntdeck/api/behaviors.json) into your own backlog.
- Run `huntdeck check` on a report the feeds do not cover.

## What it does not do

It does not write detection rules or queries. Generated queries look right more often than they are right, and a wrong one costs an analyst a day. When a report ships queries, HuntDeck links to them at the source. The KQL it shows is a published Sigma rule, translated by a converter and tested in a Kusto engine.

It does not rank vendors. A "Missed" result says that a public rule set has no rule for one piece of text.

## Credits

The project depends on the work of [SigmaHQ](https://github.com/SigmaHQ/sigma) and its contributors, [Elastic](https://github.com/elastic/detection-rules), [Splunk](https://github.com/splunk/security_content), the [THOR Collective](https://github.com/THORCollective/HEARTH) and the researchers who publish the reports.
