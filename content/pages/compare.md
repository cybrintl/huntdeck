# How HuntDeck compares

HuntDeck is free, needs no account and runs in your browser. It says whether a command looks like an attack, and what public rules make of it. For other jobs, another tool is the better choice, and this page says which.

| You want to | Use | Where HuntDeck differs |
|---|---|---|
| Get alerts around the clock | A SIEM or an EDR product | HuntDeck does not watch anything. It tells you what to add or look for. |
| Look up a file, address or domain | [VirusTotal](https://www.virustotal.com/) | HuntDeck reads commands, not files. It lists the addresses in a command so you can look them up. |
| Let software investigate each alert | A SOAR platform or an AI analyst product | They connect to your systems and act. HuntDeck needs no access, shows its sources and leaves the decision to you. |
| Scan raw Windows event files | [Hayabusa](https://github.com/Yamato-Security/hayabusa), [Chainsaw](https://github.com/WithSecureLabs/chainsaw) or [Zircolite](https://github.com/wagga40/Zircolite) | They read raw event files from the command line. [Check my logs](https://cybrintl.github.io/huntdeck/logs/) reads CSV and JSON exports with nothing to install, and also compares your commands with real attacks. |
| Have coverage audited inside your SIEM | [SOC Prime Attack Detective](https://socprime.com/attack-detective/) or [CardinalOps](https://cardinalops.com/) | They are commercial products that connect to your systems. [Check my rules](https://cybrintl.github.io/huntdeck/my-rules/) works on KQL or Sigma files you open yourself. |
| Browse a large catalog of rules | [detection.fyi](https://detection.fyi/) or [detections.ai](https://detections.ai/) | [Our list](https://cybrintl.github.io/huntdeck/rules/) is smaller. It shows how many real attacker commands each rule catches. |
| Test a script against Sigma in a build | [opseclint](https://github.com/ezekiellabs/opseclint) | It is made for scripts and pipelines. HuntDeck starts from published break-ins and keeps a record of what they showed. |
| Collect and share hunt ideas | [HEARTH](https://github.com/THORCollective/HEARTH) | HuntDeck links to matching HEARTH hunts and adds the commands to search for. |

## What is different here

- **Real attacks are the test.** Many coverage tools count rules per ATT&CK technique. A technique can have fifty rules and still miss the command an attacker typed. HuntDeck runs the rule against the command.
- **It explains a miss.** You see the closest rule and the exact text it wanted.
- **Your data stays with you.** Logs, rules and commands are read by your own browser. There is no server to send them to.
- **No model decides a result.** Every answer comes from rule logic you can read, tested against attack events recorded by SigmaHQ.

## Where it is weaker

- It covers commands, scripts, registry changes and pipes on Windows, Linux and macOS. Cloud, identity and network logs are not covered.
- It knows public Sigma rules and part of Microsoft's published KQL. It cannot see what a commercial product detects.
- Its attack collection comes from public reports, which favor Windows and ransomware.

This page describes other tools as of December 2026. If something is out of date, [open an issue](https://github.com/cybrintl/huntdeck/issues).
