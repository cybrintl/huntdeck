/** An invented log for trying the page. The hosts, users and times are not real. */
const ROWS: [time: string, host: string, user: string, image: string, command: string, parent: string][] = [
  ...['WS-014', 'WS-022', 'WS-031', 'WS-040'].flatMap((host, i): [string, string, string, string, string, string][] => [
    [`2026-12-01T08:0${i}:11Z`, host, `user${i + 1}`, 'C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE', '"C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"', 'C:\\Windows\\explorer.exe'],
    [`2026-12-01T08:0${i}:40Z`, host, 'SYSTEM', 'C:\\Windows\\System32\\gpupdate.exe', 'gpupdate.exe /target:computer', 'C:\\Windows\\System32\\svchost.exe'],
    [`2026-12-01T09:1${i}:02Z`, host, `user${i + 1}`, 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --profile-directory=Default', 'C:\\Windows\\explorer.exe'],
  ]),
  ['2026-12-01T10:15:20Z', 'WS-022', 'user2', 'C:\\Windows\\System32\\PING.EXE', 'ping.exe 10.0.0.5', 'C:\\Windows\\System32\\cmd.exe'],
  ['2026-12-01T13:41:07Z', 'WS-031', 'user3', 'C:\\Windows\\System32\\rundll32.exe', 'rundll32.exe C:\\Users\\user3\\AppData\\Local\\Temp\\update.dll,Start', 'C:\\Windows\\System32\\wscript.exe'],
  ['2026-12-01T13:44:52Z', 'WS-031', 'user3', 'C:\\Windows\\System32\\nltest.exe', 'nltest /domain_trusts', 'C:\\Windows\\System32\\rundll32.exe'],
  ['2026-12-01T13:45:10Z', 'WS-031', 'user3', 'C:\\Windows\\System32\\net.exe', 'net group "Domain Admins" /domain', 'C:\\Windows\\System32\\rundll32.exe'],
  ['2026-12-01T14:20:33Z', 'SRV-FILE1', 'svc-backup', 'C:\\Windows\\System32\\reg.exe', 'reg add "HKLM\\System\\CurrentControlSet\\Services\\WdFilter" /v "Start" /t REG_DWORD /d "4" /f', 'C:\\Windows\\System32\\cmd.exe'],
  ['2026-12-01T14:31:02Z', 'SRV-FILE1', 'svc-backup', 'C:\\Windows\\System32\\vssadmin.exe', 'vssadmin.exe delete shadows /all /quiet', 'C:\\Windows\\System32\\cmd.exe'],
]
export const SAMPLE_LOG = [['Timestamp', 'DeviceName', 'AccountName', 'FolderPath', 'ProcessCommandLine', 'InitiatingProcessFolderPath'], ...ROWS]
  .map(row => row.map(cell => `"${cell.replaceAll('"', '""')}"`).join(',')).join('\r\n')
