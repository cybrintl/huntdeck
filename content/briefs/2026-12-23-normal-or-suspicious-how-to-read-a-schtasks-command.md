---
title: Normal or suspicious? How to read a schtasks command
date: 2026-12-23
type: normal
description: "37 break-in reports and seven clean Windows machines, side by side: what schtasks does on a normal day and what gives an attacker away."
tags:
  - cybersecurity
  - threathunting
  - windows
reports: []
programs:
  - schtasks.exe
assisted: false
sigma: f76bd016a2a63de3c87ac88324b4a875ae137435
---

`schtasks` ran 83 times on four of seven clean Windows machines whose process logs are public. It also turns up in 37 published reports on break-ins. So the name says little by itself. Look at the options, the folder and the program that started it.

## On clean machines

Software updaters and management tools create tasks in volume, usually with a consistent name and a signed binary as the action.

Nine different programs started it, most often `teamviewer_`, `integrator` and `officeclicktorun`. With so many, the parent alone rarely settles the question.

These commands were seen on the most machines. A `#` stands for a number and a `*` for a part that changes.

| Command | Machines |
| --- | --- |
| `c:\windows\system#\schtasks /delete /tn tvinstallrestore /f` | 3 of 7 |
| `schtasks.exe /delete /f /tn microsoft\office\office automatic updates #` | 2 of 7 |
| `schtasks.exe /change /tn microsoft\office\office automatic updates /enable` | 2 of 7 |
| `schtasks.exe /change /tn microsoft\office\office automatic updates # /enable` | 2 of 7 |
| `schtasks.exe /delete /f /tn microsoft\office\office clicktorun service monitor` | 2 of 7 |
| `schtasks.exe /change /tn microsoft\office\office clicktorun service monitor /enable` | 2 of 7 |

## What sets the attacks apart

The table counts reports and machines for each thing the program was told to do. One of the five never happened on a clean machine.

| What the command does | Break-in reports | Clean machines |
| --- | --- | --- |
| Creates a scheduled task. | 34 | 4 of 7 |
| The program that the task runs. | 28 | 3 of 7 |
| Runs the task with the highest rights on the computer. | 15 | 3 of 7 |
| Deletes a scheduled task. Attackers do this to clean up. | 5 | 4 of 7 |
| Works on another computer. | 2 | 0 of 7 |

## Commands from real break-ins

```text
C:\Windows\system32\schtasks.exe /run /tn MicrosoftEdgeUpdateTaskMachineUC
```

From [Collect, Exfiltrate, Sleep, Repeat](https://thedfirreport.com/2023/02/06/collect-exfiltrate-sleep-repeat/) (The DFIR Report, February 6, 2023). No public Sigma rule fires on it.

```text
SCHTASKS /CREATE /V1 /RU SYSTEM /SC ONSTART /F /TN "TPMProfiler" /TR "C:\Users\<user>\tmp\qemu-system-x86_64.exe -m 1G -smp 1 -hda vault.db - device e1000,netdev=net0 -netdev user,id=net0,hostfwd=tcp::22022-:22"
```

From [SolarWinds Web Help Desk Exploitation - February 2026](https://www.elastic.co/security-labs/blog/solarwinds-whd-exploitation) (Elastic Security Labs, February 10, 2026). The public rule [Schtasks Creation Or Modification With SYSTEM Privileges](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_system.yml) ([KQL](https://cybrintl.github.io/huntdeck/rules/?q=89ca78fd-b37c-4310-b3d3-81a023f83936)) fires on it.

```text
schtasks /query /fo LIST /v | findstr "TaskName> Status> 'Task To Run'> 'Run As User'>"
```

From [OctLurk and SilkLurk: newly identified tailored backdoors in cyber-espionage campaign in Central Asia](https://securelist.com/octlurk-silklurk-backdoors-central-asia/120840/) (Kaspersky Securelist, July 30, 2026). No public Sigma rule fires on it.

```text
schtasks /delete /tn cell /f
```

From [SELECT XMRig FROM SQLServer](https://thedfirreport.com/2022/07/11/select-xmrig-from-sqlserver/) (The DFIR Report, July 11, 2022). No public Sigma rule fires on it.

## How to decide

1. Read the options first. This program does what it is told, so a familiar name says nothing.
2. Find the program that started it, and the account it ran under.
3. What does the task run, and is that file expected?
4. Is the task present on the other computer?
5. Worth a look: Tasks that run as SYSTEM from ProgramData, Temp or a user profile, a create followed by a run and a delete within minutes, and vendor-style names whose action is not that vendor's binary.
6. Search for the same command on other computers. One that appears on a single machine deserves more time than one that appears on hundreds.

You can paste a `schtasks` command into [Check an alert](https://cybrintl.github.io/huntdeck/triage/) and get this comparison for it.

## Rules worth deploying

43 of the 67 reported `schtasks` commands trigger a public alerting rule.

| Reported | Earliest rule that fires | KQL | Level | Rule created |
| --- | --- | --- | --- | --- |
| `"schtasks.exe" /Create /RU "NT AUTHORITY\SYSTEM" /tn juqpxmakfk /tr "regsvr3 ...` and six similar | [Schtasks Creation Or Modification With SYSTEM Privileges](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_system.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=89ca78fd-b37c-4310-b3d3-81a023f83936) | high | 2022-07-28 |
| `schtasks /Change /TN "Microsoft\Windows\ExploitGuard\ExploitGuard MDM policy ...` and four similar | [Disable Important Scheduled Task](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_disable.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=9ac94dc8-9042-493c-ba45-3b5e7c86b980) | high | 2021-12-26 |
| `SCHTASKS /Create /F /TN "Task1" /SC ONCE /ST 00:00 /RL HIGHEST /RU "SYSTEM"` and three similar | [Suspicious Schtasks Schedule Type With High Privileges](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_schedule_type_system.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=7a02e22e-b885-4404-b38b-1ddc7e65258a) | medium | 2022-08-31 |
| `schtasks.exe /Create /F /TN "{E9ADEA37-C329-4967-9CF5-2682DA7D97BE}" /TR "cm ...` and one similar | [Base64 Encoded PowerShell Command Detected](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_powershell_frombase64string.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=e32d4572-9826-4738-b651-95fa63747e8a) | high | 2020-01-29 |
| `schtasks.exe /Create /F /XML C:\windows\temp\Wininet.xml /tn '\Microsoft\Win ...` and 12 similar | [Schedule Task Creation From Env Variable Or Potentially Suspicious Path Via Schtasks.EXE](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_env_folder.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=81325ce1-be01-4250-944f-b4789644556f) | medium | 2022-02-21 |
| `schtasks /create /RL HIGHEST /RU "NT AUTHORITY\SYSTEM" /sc minute /mo 30 /tn ...` and one similar | [Suspicious Command Patterns In Scheduled Task Creation](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_susp_pattern.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=f2c64357-b1d2-41b7-849f-34d2682c0fad) | high | 2022-02-23 |
| `schtasks.exe /create /sc minute /mo 1 /tn "SSH Key Exchange" /rl highest /tr ...` and one similar | [Potential SSH Tunnel Persistence Install Using A Scheduled Task](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_openssh_tunnelling.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=2daa93a0-a5fb-41c5-8cd8-3c11294bfd1f) | high | 2025-07-14 |
| `schtasks /create /sc onstart /tn "\Microsoft\Windows\Windows Defender Advanc ...` and two similar | [Suspicious Schtasks Schedule Types](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_schedule_type.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=24c8392b-aa3c-46b7-a545-43f71657fe98) | high | 2022-09-09 |
| `schtasks /Create /TN "8766714F94DD" /XML "C:\ProgramData\Microsoft\51D7701F6 ...` | [Suspicious Scheduled Task Creation via Masqueraded XML File](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_schedule_via_masqueraded_xml_file.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=dd2a821e-3b07-4d3b-a9ac-929fe4c6ca0c) | medium | 2023-04-20 |
| `schtasks /delete /tn "\Microsoft\Windows\Windows Defender\Windows Defender C ...` and three similar | [Delete Important Scheduled Task](https://github.com/SigmaHQ/sigma/blob/f76bd016a2a63de3c87ac88324b4a875ae137435/rules/windows/process_creation/proc_creation_win_schtasks_delete.yml) | [KQL](https://cybrintl.github.io/huntdeck/rules/?q=dbc1f800-0fe0-4bc0-9c66-292c2abe3f78) | high | 2022-09-09 |

The clean machines come from [evtx-baseline](https://github.com/NextronSystems/evtx-baseline), logs that people donated to reduce false alarms. Seven machines are few, and your own network will have commands that none of them ran. A command missing from this list is not suspicious for that reason alone.

## Limits

These results describe rule logic against reported text. Your field mappings, exclusions and log coverage decide what happens in production.

Compiled by [HuntDeck](https://cybrintl.github.io/huntdeck/), an open-source pipeline, from public reporting and [SigmaHQ commit f76bd01](https://github.com/SigmaHQ/sigma/tree/f76bd016a2a63de3c87ac88324b4a875ae137435). Sigma rules are credited to their authors under the Detection Rule License. The [method](https://cybrintl.github.io/huntdeck/method/) explains how each verdict is reached.
