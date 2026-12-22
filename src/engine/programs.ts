import type { Platform } from './types.ts'

/**
 * Programs that reports commonly name without an extension or path. Anything
 * else has to be written as `name.exe` or as a path before it is read as a
 * command, because words such as "windows", "loader" and "remote" are also
 * image names in public rules.
 */
const WINDOWS = `powershell pwsh cmd certutil bitsadmin rundll32 regsvr32 mshta wscript cscript wmic msiexec
schtasks reg sc net net1 netsh nltest whoami ipconfig systeminfo tasklist taskkill vssadmin wbadmin bcdedit wevtutil
fsutil icacls takeown cacls attrib cipher diskshadow esentutl ntdsutil dsquery dsget csvde ldifde klist setspn cmdkey
vaultcmd quser qwinsta query arp nbtstat netstat route tracert nslookup gpresult driverquery hostname installutil regasm
regsvcs msbuild csc vbc cmstp odbcconf forfiles pcalua mavinject control xcopy robocopy makecab extrac32 tar winrs
psexec psexec64 procdump procdump64 adfind rclone mimikatz rubeus sharphound anydesk ngrok winscp plink pscp 7z 7za rar
winrar findstr tscon runas mstsc wsl appcmd auditpol secedit dism sfc bcp sqlcmd osql pnputil verclsid conhost
wmiexec secretsdump ntlmrelayx azcopy nssm reagentc manage-bde winget curl ssh git python node`

const UNIX = `bash sh zsh dash curl wget chmod chown chattr crontab systemctl service nohup sudo su useradd usermod
iptables ufw insmod modprobe ldapsearch python python3 perl ruby php node nc ncat socat cat uname grep awk sed find tar
kill pkill killall touch rm mv cp ps dd ln tee echo history unset export setenforce mount umount scp rsync ssh
ssh-keygen kubectl docker crictl ctr base64 xxd openssl sqlite3 mysql psql redis-cli tcpdump nmap masscan setcap
getcap ldconfig busctl journalctl aws az gcloud npm npx pip pip3 git make gcc xmrig`

const MACOS = `osascript launchctl xattr dscl spctl csrutil ditto defaults security tccutil sysctl system_profiler
sw_vers ioreg hdiutil codesign screencapture pbpaste networksetup scutil softwareupdate installer open`

const words = (list: string): Set<string> => new Set(list.split(/\s+/).filter(Boolean))
const windows = words(WINDOWS)
const unix = words(UNIX)
const macos = words(MACOS)

/** Platform for a bare program name, or null when it should not be trusted. */
export function barePlatform(name: string, line: string): Platform | null {
  const windowsLine = /[a-z]:\\|%\w+%|\\\\|\$env:|\.exe\b|\s\/[a-z]+\b(?!\/)/i.test(line) && !/(?:^|\s)\/(?:etc|tmp|var|usr|bin|opt|home|root|dev)\//.test(line)
  if (macos.has(name) || (unix.has(name) && /\/(?:Library|Users|Applications)\//.test(line))) return 'macos'
  if (windows.has(name) && (windowsLine || !unix.has(name))) return 'windows'
  if (unix.has(name)) return 'linux'
  return null
}

/** Installed on Windows and Unix alike, so the name alone does not settle the platform. */
export const isShared = (name: string): boolean => windows.has(name) && unix.has(name)

/** Everyday programs. Seeing one is context for a timeline, not something to alert on. */
export const ROUTINE = words(`notepad mmc ping tracert pathping nslookup ipconfig gpupdate hostname tzutil findstr find where arp
nbtstat netstat quser query qwinsta systeminfo tasklist more sort timeout`)

/**
 * Read-only questions and housekeeping that administrators, agents and
 * installers ask of a machine all day, with the shell around them removed.
 * Questions about security products, credentials and domain objects are not here.
 */
export const EVERYDAY: readonly RegExp[] = [
  /^cat\s+\/etc\/(?:os-release|hostname|issue)$/,
  /^echo\s+%\w+%$/,
  /^netsh\s+interface\s+(?:ip(?:v[46])?\s+)?show\b/,
  /^net1?\s+config\s+(?:workstation|server)$/,
  /^sc\s+start\s+lanman(?:server|workstation)$/,
  /^sc\s+config\s+(?:dnscache|eventlog|lanmanserver|lanmanworkstation)\s+start=\s*auto$/,
  /^schtasks\s+\/query\b/,
  /^reg\s+query\s.*\\currentversion\\uninstall\b/,
  /^(?:\S*\\)?appcmd\s+list\b/,
  /^(?:chcp\s+\d+|@?pushd\s)/,
  /^(?:get-wmiobject|gwmi)\s+(?:-class\s+)?win32_(?:bios|physicalmemory|processor|diskdrive|networkadapter|networkadapterconfiguration)\b/,
  /^get-(?:service|computerinfo|netipconfiguration|nettcpconnection)(?:\s+-all)?(?:\s*\|\s*out-string)?$/,
  /^(?:netstat|ipconfig)\b[^>]*$/,
  /^mkdir\s/,
  /^import-module\s+activedirectory(?:\s+-erroraction\s+\w+)?$/,
  /^set-executionpolicy\s+remotesigned\s+-scope\s+currentuser$/,
]

/** Programs that do nothing useful with fewer arguments. Shorter text names an option, not a command. */
export const MINIMUM_ARGUMENTS: Record<string, number> = {
  certutil: 2, bitsadmin: 2, powershell: 2, reg: 2, sc: 2, netsh: 3, xattr: 2, msiexec: 2, dscl: 3, icacls: 2, wmic: 2, mshta: 1,
}

/** Interpreters whose bare script argument is an indicator, not a behaviour. */
export const INTERPRETERS = words('node python python3 pythonw java bash sh zsh perl ruby php wscript cscript')

export const SUBCOMMANDS: Record<string, RegExp> = {
  net: /^(?:user|users|group|localgroup|view|use|start|stop|share|accounts|time|session|config)$/i,
  net1: /^(?:user|users|group|localgroup|view|use|start|stop|share|accounts|time|session|config)$/i,
  sc: /^(?:create|stop|delete|config|query|queryex|start|failure|sdset|\\\\)/i,
  vssadmin: /^(?:delete|create|list|resize)$/i,
  wbadmin: /^(?:delete|start|get|stop)$/i,
  ntdsutil: /./,
  wmic: /./,
  netsh: /./,
  reg: /^(?:add|query|save|export|delete|import|load|copy)$/i,
  systemctl: /^(?:enable|start|stop|disable|daemon-reload|restart|mask)$/i,
  launchctl: /^(?:load|unload|bootstrap|bootout|submit|start|remove|list)$/i,
  dscl: /^\.|^\//,
  sysctl: /^-|\./,
  sw_vers: /^-/,
  nltest: /^[/-]/,
  bcdedit: /^\/|^-/,
  npm: /^(?:run|exec|publish|config)$/,
  security: /^(?:find|dump|add|delete|unlock|authorizationdb|import|export)/,
  defaults: /^(?:read|write|delete)$/,
}
