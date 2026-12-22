import type { Artifact } from './types.ts'

/**
 * Titles of posts that show what the author ran in a lab: tool releases,
 * tutorials and detection write-ups. Their commands are not observed behaviour.
 */
const LAB_POST = /\bextractors?\b|bpfdoor scanner|detection engineering|\bhunting for (?:persistence|lateral)|adversary tradecraft 101|container project|\bingest(?:ing|ion)\b|operationali[sz]ing|\bgithub ci\b|\becs(?:aping)?\b|\botel\b|\bemulat(?:ion|ing)\b|\bautomating\b|\bai-augmented\b|\bauditing\b|semantic search|offensive tooling|cybersecurity framework|what it is, types|how ai can|cfp tracker|office hours|npm cooldown|modern[iz]s?ing/i

export const isLabPost = (title: string): boolean => LAB_POST.test(title)

/** Usage text and placeholders, where the report names an argument and gives no value. */
const TEMPLATE = /\bNTLM_HASH\b|\[?TARGET_DC_\w+|\bDomainControllerHostName\b|<dll>\s*,\s*<export>|\{CLSID\}|"<(?:dir|shell)>"|^grep\s.*<cmd>|\/c\s+"C:\\example\.exe\b|\bhidden command$|\(v\d[\d.]+\)$/i

/**
 * Text that stops where its argument should be, or that lost characters on the
 * way out of the page: `C:Users<user>AppData`, `new-object netwebclient`.
 */
const CUT_OFF = new RegExp([
  String.raw`\b[A-Z]:Users`, String.raw`new-object\s+netwebclient`, String.raw`&&\s*\($`, String.raw`\s\+\s+chmod\b`, String.raw`\s\$\s+sudo\b`,
  String.raw`^Start-Process\s+-Verb\s+\w+$`, String.raw`-MethodName\s+Create$`, String.raw`;\s*curl(?:\.exe)?\s+-\w+$`, String.raw`\bqueryout$`,
  String.raw`^(?:sudo\s+-S\s+)?(?:xattr|ditto)(?:\s+--?\w+)+$`, String.raw`^launchctl\s+bootstrap\s+(?:\S+|gui/\$\(id\s-u\))$`, String.raw`^\S*sh\s+-c\s+--\s+\w+$`,
  // A shell and its switches, once or nested, with nothing to run.
  String.raw`^(?:"?[^\s"]*\bcmd(?:\.exe)?"?(?:\s+/[a-z](?::\w+)?)*\s*)+$`, String.raw`^\S*sh(?:\s+--\w+)+$`,
].join('|'), 'i')

const unquoted = (text: string): string => text.replace(/"[^"]*"|'[^']*'/g, '""')

/**
 * Text that parses as a command and is not evidence of one: sentences that open
 * with a program name, lines lifted from a script, and templates.
 */
export function isNoise({ kind, platform, raw }: Pick<Artifact, 'kind' | 'platform' | 'raw'>): boolean {
  if (kind !== 'command' && kind !== 'script') return false
  const bare = unquoted(raw)
  if (/\s[-=]>\s|^(?:wget|curl)\s+\S+\)\.\w|\bexample\.(?:com|org)\b/.test(bare)) return true
  if ((bare.match(/\s(?:the|is|are|of|which|that|it|an|to|and|or|with|this|a|under|into|when|after)(?=\s)/gi)?.length ?? 0) >= 2) return true
  if (/\s(?:-h|--help|\/\?)$/.test(raw)) return true
  if (TEMPLATE.test(raw) || CUT_OFF.test(raw)) return true

  if (kind === 'script') {
    // The middle of a one-liner: it opens inside an argument, a loop or a
    // comment, or stops at a parameter that lost its value.
    if (/^[\\"']*(?:[a-z]:[^"]*\\)?(?:cmd|powershell|pwsh)(?:\.exe)?\b/i.test(raw)) return false
    return /^(?:["'\\#+-]|while\b|foreach\b|if\b)/i.test(raw) || /\s-(?:Path|Seconds|OutFile|Uri|Command|Register)$/i.test(raw) ||
      // Works on a variable whose value is not shown, waits, or makes a folder.
      /^(?:Set-ItemProperty|Remove-Item|New-Item|Expand-Archive|Start-Process)\s+(?:-\w+\s+)?\$(?!env:|MyInvocation)\w+/i.test(raw) || /^Start-Sleep\b[^|;]*$|^New-Item\s[^;]*Directory\b[^;]*$/i.test(raw) ||
      /\\b\)?[|(]|\|\w+\\b/.test(raw)
  }

  // A message printed by a script. Writing or piping it somewhere is different.
  if (/^echo\s/.test(raw) && !/[|>]/.test(bare) && !/%\w+%/.test(raw)) return true
  if (/^openssl\s+list\b|<[\w-]*interface>/.test(raw)) return true
  if (/^docker\s+build\b|^export\s[^&;]*$/.test(raw)) return true
  // `chmod +x "$dispatcher_file"` depends on a script that is not shown.
  if (platform !== 'windows' && /\$\{?(?!HOME\b|USER\b|PWD\b|PATH\b|SHELL\b|TMPDIR\b|env:)[A-Za-z_]\w*/.test(raw)) return true
  // `cmd /c 1.bat` names a file and nothing about what it does.
  // The analyst taking a sample apart, not the operator.
  if (/^(?:"[^"]*[\\/]|\S*[\\/])?(?:python[\d.]*|perl)(?:\.exe)?"?\s+(?![a-z]:|[/~%"-])\S*(?:extract|decrypt|decode|rebuild_pe|load_core|read_configuration)\S*\.(?:py|pl)\b/i.test(raw)) return true
  if (/^(?:cat\s+(?![/~])|pip3?\s+install\s+\.|npm\s+(?:publish|config\s+set\s+min-release)|grep\s+-\S+\s+'[^']*'$)|\/elastic\//.test(raw)) return true
  // Switches with no value: the task, package or policy they act on is missing.
  if (/^\S*(?:schtasks|launchctl|msiexec|powershell)(?:\.exe)?"?(?:\s+(?:[/-][a-z]+|bootstrap|bootout))+(?:\s+gui\/\S+)?$/i.test(raw)) return true
  if (/\s(?:-Command\s+Write-Output\s+\w+|\/c\s+rem\s.*)$/i.test(raw)) return true
  return /^\S*cmd(?:\.exe)?"?(?:\s+\/[a-z]+)+\s+(?:\S*cmd(?:\.exe)?\s+\/c\s+)?(?:"?[^\s"&|<>]+\.(?:bat|cmd|exe)"?|\{\w+\})(?:\s*&)?$/i.test(raw)
}
