---
title: "Public rule coverage, week ending December 25, 2026: 274 reported behaviors still trigger nothing"
date: 2026-12-25
type: review
description: 55 percent of 1,673 reported behaviors trigger a public Sigma rule. 274 trigger nothing.
tags:
  - cybersecurity
  - threathunting
  - detection
  - sigma
reports: []
programs: []
assisted: false
sigma: 7e5653f48a85fd2e12f79f2ead7451776e49dce0
---

The ledger holds 1,673 distinct behaviors from 338 public reports by 12 publishers. Public Sigma rules raise an alert on 55 percent of them. This is the weekly count, with the longest-standing gaps listed below it.

## The count

| Result | Behaviors | Meaning |
| --- | --- | --- |
| Caught | 919 | At least one rule of medium level or higher matches |
| Low signal | 230 | Only a hunting, low or informational rule matches |
| Maybe | 93 | A rule may match, subject to something the report leaves out |
| Missed | 274 | Nothing matches |
| Everyday | 97 | Nothing matches, and an alert would be noise |
| Unclear | 60 | The report shortens the text too much to say |

For 770 of the covered behaviors the rule already existed when the report came out. For 149 it arrived later, by a median of 262 days.

## Programs that keep coming back

`cmd` (357), `powershell` (131), `net` (125), `reg` (117) and `schtasks` (68) account for the most distinct entries.

## Longest open

### Get-NetComputer

```text
Get-NetComputer -operatingsystem *server*
```

Reported in [Ryuk's Return](https://thedfirreport.com/2020/10/08/ryuks-return/) (The DFIR Report, October 8, 2020).

Tested against 2,358 rules, this triggers none of them.

**Where to look.** You need PowerShell script block text: Microsoft-Windows-PowerShell/Operational event 4104, with script block logging enabled. Without the policy, Windows only logs blocks it already considers suspicious. Strings worth searching together: `Get-NetComputer` and `-operatingsystem`.

Published content on the same behavior, matched by text and not evaluated here:

- Splunk rule: [Windows PowerView Constrained Delegation Discovery](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_powerview_constrained_delegation_discovery.yml), which also names `get-netcomputer`
- Splunk rule: [Windows Domain Account Discovery Via Get-NetComputer](https://github.com/splunk/security_content/blob/develop/detections/endpoint/windows_domain_account_discovery_via_get_netcomputer.yml), which also names `get-netcomputer`
- Elastic rule: [Potential PowerShell HackTool Script by Function Names](https://github.com/elastic/detection-rules/blob/main/rules/windows/execution_posh_hacktool_functions.toml), which also names `get-netcomputer`

### rundll32 arti64.dll

```text
rundll32 C:\PerfLogs\arti64.dll, rundll
rundll32 C:\PerfLogs\socks64.dll, rundll
rundll32.exe c:\programdata\95.dll,TstSec 11985756
rundll32.exe "C:\Users\REDACTED\AppData\Local\REDACTED\ikaqkk.dll",update /i:"TimberMule\license.dat"
```

Reported in [Ryuk in 5 Hours](https://thedfirreport.com/2020/10/18/ryuk-in-5-hours/) (The DFIR Report, October 18, 2020).

No rule in the public set fires on any of these. [Schedule Task Creation From Env Variable Or Potentially Suspicious Path Via Schtasks.EXE](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_schtasks_env_folder.yml) would, but only under a specific parent process that the report does not name. The nearest rule is [CobaltStrike Load by Rundll32](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_hktl_cobaltstrike_load_by_rundll32.yml) ([KQL](https://cybrintl.github.io/huntdeck/rules/?q=ae9c6a7c-9521-42a6-915e-5aaa8689d529)) by Wojciech Lesicki. It wants the command line to end with `,StartW"`, `StartW"`, `,StartW` or another string from its list, and the reported text does not.

**Baseline.** Control Panel items, printer dialogs and driver setup, nearly always with a DLL under System32. It ran on seven of the seven clean Windows machines that HuntDeck compares with.

**Worth a look.** A DLL in a user-writable directory, an export called by ordinal, a file without a .dll extension, or no arguments at all.

**Where to look.** You need process creation with the full command line: Security event 4688, with "Include command line in process creation events" enabled; Sysmon event 1; Defender XDR DeviceProcessEvents. Event 4688 omits the command line by default. Confirm the policy before reading an empty result as good news. Strings worth searching together: `rundll32`, `C:\PerfLogs\arti64.dll` and `rundll`.

### svchost blood.dat

```text
svchost.exe /e:VBScript.Encode ""C:\security\blood.dat ,false
```

Reported in [Malware Under The Microscope: Manual Analysis](https://www.huntress.com/blog/malware-under-the-microscope-manual-analysis) (Huntress, January 12, 2021).

No rule in the public set fires on this as reported. Two rules would, but only under specific parent processes that the report does not name. [Mint Sandstorm - AsperaFaspex Suspicious Process Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules-emerging-threats/2023/TA/Mint-Sandstorm/proc_creation_win_apt_mint_sandstorm_aspera_faspex_susp_child_process.yml) is one. The nearest rule is [Svchost Execution Without CLI Flags](https://github.com/SigmaHQ/sigma/blob/7e5653f48a85fd2e12f79f2ead7451776e49dce0/rules/windows/process_creation/proc_creation_win_svchost_execution_with_no_cli_flags.yml) ([KQL](https://cybrintl.github.io/huntdeck/rules/?q=16c37b52-b141-42a5-a3ea-bbe098444397)) by David Burkett. It wants the command line to end with `svchost.exe"` or `svchost.exe`, and the reported text does not.

**Where to look.** Same telemetry as above. Strings worth searching together: `svchost.exe`, `C:\security\blood.dat` and `/e:VBScript.Encode`.

## Limits

A miss means no rule in the public Sigma set fires on the text as reported. Commercial content and private rules are outside the test.

Compiled by [HuntDeck](https://cybrintl.github.io/huntdeck/), an open-source pipeline, from public reporting and [SigmaHQ commit 7e5653f](https://github.com/SigmaHQ/sigma/tree/7e5653f48a85fd2e12f79f2ead7451776e49dce0). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://cybrintl.github.io/huntdeck/method/) explains how each verdict is reached.
