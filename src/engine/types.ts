/** Three-valued logic. `null` means the report does not say enough to decide. */
export type Tri = true | false | null

export type Category =
  | 'process_creation'
  | 'registry'
  | 'file_event'
  | 'pipe_created'
  | 'ps_script'

export type Platform = 'windows' | 'linux' | 'macos'

export type Op = 'eq' | 'contains' | 'startswith' | 'endswith' | 're' | 'absent' | 'sameas' | 'unsupported'

/** One field test. `field` is '*' for a Sigma keyword search. */
export interface Atom {
  k: 'atom'
  field: string
  op: Op
  values: string[]
  /** `|all`: every value must match, not just one. */
  all?: true
  cased?: true
}

export type Node =
  | Atom
  | { k: 'and'; of: Node[] }
  | { k: 'or'; of: Node[] }
  | { k: 'not'; of: Node }

export type RuleSet = 'core' | 'emerging' | 'hunting'
export type Level = 'informational' | 'low' | 'medium' | 'high' | 'critical'

export interface Rule {
  id: string
  title: string
  author: string
  level: Level
  status: string
  date: string
  modified: string
  set: RuleSet
  path: string
  platform: Platform
  category: Category
  techniques: string[]
  ast: Node
}

/**
 * A field value reconstructed from a report. Reports quote fragments, so an
 * end of the string may be open: `certutil.exe` has no directory, and
 * `HKLM\...\Run` has no value name.
 */
export interface FieldValue {
  text: string
  openStart?: true
  openEnd?: true
}

export interface SyntheticEvent {
  category: Category
  platform: Platform
  /** Several candidate values are allowed, for example HKCU and HKU\<SID>. */
  fields: Record<string, FieldValue[]>
}

export type ArtifactKind = 'command' | 'registry' | 'file' | 'pipe' | 'script'

export interface Artifact {
  kind: ArtifactKind
  platform: Platform
  /** Text as it appears in the report, whitespace collapsed. */
  raw: string
  /** Lower-case program name for commands. */
  program?: string
  /** Heading the artifact appeared under. */
  section?: string
  /** The report elided part of the value ("...", "<path>", "[REDACTED]"). */
  truncated?: true
}

/**
 * `routine` is a silent result for an everyday command such as `ping` or
 * `mmc.exe dsa.msc`. Nothing matches it, and an alert on it would be noise.
 */
export type Outcome = 'fires' | 'weak' | 'depends' | 'silent' | 'routine' | 'inconclusive'

export interface RuleRef {
  id: string
  title: string
  author: string
  level: Level
  set: RuleSet
  date: string
  path: string
  techniques: string[]
}

export interface RuleHit extends RuleRef {
  /** Exclusions in the rule that the report gives no information about. */
  openExclusions?: true
  /** Fields the rule needs that the report does not give. */
  needs?: string[]
}

export interface Expectation {
  field: string
  op: Op
  /** Literals the reported text lacks, one per dash variant, longest first. */
  values: string[]
  /** True when the rule needs every one of `values`, not just one. */
  every: boolean
}

export interface NearMiss extends RuleRef {
  /** Field tests that failed, with the literals the rule expected. */
  expected: Expectation[]
  /** How much the rule and the event have in common. Comparable between behaviours. */
  closeness: number
}

export interface Verdict {
  outcome: Outcome
  hits: RuleHit[]
  depends: RuleHit[]
  near: NearMiss[]
  /** Rules that match this behaviour only under a parent the report does not name. */
  underParent: RuleHit[]
}
