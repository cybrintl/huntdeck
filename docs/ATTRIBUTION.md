# Attribution

| Source | License | Use here |
| --- | --- | --- |
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | Detection Rule License 1.1 | Compiled and evaluated. Title, author, level, date and link are shown with every result, and the compiled logic is published in `api/rules.json` with the same credit |
| [Elastic detection-rules](https://github.com/elastic/detection-rules) | Elastic License 2.0 | Searched during the build. Only titles and links are published |
| [Splunk Security Content](https://github.com/splunk/security_content) | Apache-2.0 | Searched during the build. Only titles and links are published |
| [HEARTH](https://github.com/THORCollective/HEARTH) | MIT | Searched during the build. Only titles and links are published |
| [Microsoft Sentinel content](https://github.com/Azure/Azure-Sentinel) | MIT, (c) Microsoft Corporation | Searched and evaluated. Titles and links are shown, and the compiled filters are published in `api/microsoft.json` |
| [pySigma](https://github.com/SigmaHQ/pySigma) and its [Kusto backend](https://github.com/AttackIQ/pySigma-backend-kusto) | LGPL | Run during the build to translate Sigma rules to KQL. The translations stay under the Detection Rule License and carry the rule's title and author |
| [Kusto emulator](https://learn.microsoft.com/azure/data-explorer/kusto-emulator-overview) | Microsoft software license terms | Run in CI to test the queries. Not redistributed |
| [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) | Apache-2.0, Nextron Systems and the people who donated logs | `data/baseline.json` counts which programs, options and folders were seen. `data/normal-sample.jsonl.gz` holds 2,388 command lines from it for measuring accuracy, with user names replaced |
| [Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT, (c) Open Threat Research Forge | `data/recordings.json.gz` holds process events of recorded attack simulations, for measuring accuracy. `content/proxylogon.jsonl` is the example on the triage page |
| [Schibsted Grotesk](https://github.com/schibsted/schibsted-grotesk), [Spline Sans Mono](https://github.com/SorkinType/SplineSansMono) | SIL Open Font License 1.1 | Site typefaces |
| [MITRE ATT&CK](https://github.com/mitre-attack/attack-stix-data) | ATT&CK terms of use | Technique and tactic names, in `knowledge/attack.json`. (c) The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation |

Threat reports belong to their publishers. HuntDeck keeps the title, link, date, the publisher's own feed description and short quotations of commands. It does not store or republish articles.

If you own a source and want it removed, open an issue.
