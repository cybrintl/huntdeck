# Guide

HuntDeck answers the question behind most security alerts: is this command an attack, and what do I check next?

## Start here

1. Paste the command from an alert on [Check an alert](https://cybrintl.github.io/huntdeck/triage/). The whole alert works too, as text or JSON.
2. If you know which program started it, add that. It often decides the matter: `whoami` from a web server is a different story than `whoami` from a colleague.
3. Read the answer. It explains the parts of the command, shows real attacks with the same or a similar command and lists what to check.
4. Copy the note into your ticket.
5. If the alert is normal at your company, choose "Normal here" and say why. HuntDeck shows your reason the next time the same program runs the same command.

To skip the copying, [add HuntDeck to your SIEM](https://cybrintl.github.io/huntdeck/connect/).

| Answer | What it means |
|---|---|
| Treat this as serious | Strong evidence, for example a high-severity rule, or an attack that used this command together with other signs. |
| Check this | Some evidence. Software and administrators can cause it too. |
| Normal on most networks | An everyday command. The account, the time or the parent can still make it odd. |
| No evidence either way | Nothing matches. That does not make it safe. |

The other pages are for people who hunt or write rules. They ask a second question: would a public detection rule have noticed?

## Three ideas to know first

**Detection rules** are the alarms of a security team. A rule might say "alert me when someone deletes the Windows backups". Thousands of them are published for free in a format called Sigma, and many teams use them. HuntDeck shows most of them as KQL too, the query language of Microsoft Defender and Sentinel.

**Threat reports** are write-ups of real break-ins. Security companies publish them, often with the exact commands the attacker typed.

**Threat hunting** is looking for attackers that no alarm reported. It works best when you know what the alarms miss, and that is what HuntDeck shows.

## What the rule results mean

| Result | Meaning | What to do |
|---|---|---|
| Missed | No public Sigma rule matches. | Hunt for it. |
| Maybe | A rule matches part of it. The rest depends on details the text does not show. | Hunt for it, or check the rule in your own system. |
| Low signal | Only a hunting rule or a low-severity rule matches, so it would probably not raise an alert. | See whether anyone looks at those results. |
| Caught | A rule meant for alerting matches. | Make sure you have that rule switched on. |
| Everyday | No rule matches, and none should. Administrators run it all the time. | Nothing. |
| Unclear | The report cut the text short. | Read the original report. |

## Six things to try

1. **Check a command.** Paste one on the [check page](https://cybrintl.github.io/huntdeck/check/). The text of a whole report works too. Nothing you paste leaves your browser.
2. **Check your logs.** Export a day of process events as CSV or JSON and open it on [Check my logs](https://cybrintl.github.io/huntdeck/logs/). It shows what to look at first. There is a sample if you have no log at hand.
3. **Check your rules.** [Check my rules](https://cybrintl.github.io/huntdeck/my-rules/) tests your KQL queries or Sigma files against real attacks and lists what to add next. [Check my logging](https://cybrintl.github.io/huntdeck/logging/) shows what you could not see at all.
4. **Run a hunt.** Pick one of the [ready-made hunts](https://cybrintl.github.io/huntdeck/hunts/), follow the steps and search your logs for the commands on the page.
5. **Collect what matters.** Use "Add to hunt list" on any command. Your [hunt list](https://cybrintl.github.io/huntdeck/list/) keeps notes and exports a plan you can put in a ticket.
6. **Look something up.** [KQL and Sigma rules](https://cybrintl.github.io/huntdeck/rules/) searches every public rule. Copy one, or download a whole search as KQL. The [decoder](https://cybrintl.github.io/huntdeck/toolbox/) unwraps encoded commands and pulls out addresses and hashes.

Press Ctrl K, or Command K on a Mac, to search from any page.

## Keep in mind

"Missed" describes public Sigma rules only. If one of Microsoft's own queries finds the command, the page lists it below the result. A commercial product, or a rule your team wrote, may still catch it. "Caught" means that a rule exists. It helps only if you have it switched on and collect the right logs.
