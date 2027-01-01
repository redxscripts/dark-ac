// TypeScript mirror of the Rust DTOs (serde camelCase). Rust owns all detection logic.

export type Severity = "information" | "warning" | "detection";
export type Confidence = "low" | "medium" | "high" | "confirmed";
export type SupportLevel = "supported" | "partial" | "limited";
export type ScanMode = "quick" | "deep" | "custom";

export interface Evidence {
  kind: string;
  label: string;
  value: string;
  source: string;
}

export interface Finding {
  id: string;
  ruleId: string | null;
  name: string;
  severity: Severity;
  category: string;
  description: string;
  whyFlagged: string;
  explanation: string;
  evidence: Evidence[];
  evidenceSource: string;
  filePath: string | null;
  processId: number | null;
  processName: string | null;
  sha256: string | null;
  firstSeen: string | null;
  lastSeen: string | null;
  confidence: Confidence;
  relatedFindings: string[];
  recommendation: string;
  limitations: string;
  game: string | null;
  tags: string[];
}

export interface CollectionIssue {
  module: string;
  source: string;
  reason: string;
  impact: string;
  requiresAdmin: boolean;
}

export interface SignatureInfo {
  status: string; // valid | invalid | unsigned | unknown
  subject: string | null;
  note: string;
}

export interface ModuleInfo {
  name: string;
  path: string;
  size: number;
  signature: SignatureInfo | null;
  inUserWritableLocation: boolean;
}

export interface ProcessInfo {
  pid: number;
  parentPid: number;
  name: string;
  path: string | null;
  startTime: string | null;
  signature: SignatureInfo | null;
  sha256: string | null;
  commandLine: string | null;
  inUserWritableLocation: boolean;
  isElevated: boolean;
  isSystem: boolean;
  modules: ModuleInfo[];
  modulesError: string | null;
  remoteEndpoints: string[];
}

export interface DriverInfo {
  serviceName: string;
  displayName: string;
  imagePath: string;
  resolvedPath: string | null;
  startType: string;
  driverType: string;
  running: boolean;
  fileExists: boolean;
  signature: SignatureInfo | null;
  sha256: string | null;
  vulnerableKnown: boolean;
  vulnerabilityNote: string | null;
  inUserWritableLocation: boolean;
}

export interface SecurityPosture {
  secureBootEnabled: boolean | null;
  testSigning: boolean | null;
  kernelDebugging: boolean | null;
  noIntegrityChecks: boolean | null;
  hvciEnabled: boolean | null;
  vbsEnabled: boolean | null;
  vulnerableDriverBlocklist: boolean | null;
  firmwareType: string | null;
  dmaDmarTable: boolean | null;
  dmaIvrsTable: boolean | null;
  hypervisorPresent: boolean | null;
  hypervisorVendor: string | null;
  systemStartOptions: string | null;
  uacEnableLua: number | null;
  ioMmuNote: string;
}

export interface UsbDeviceInfo {
  id: string;
  category: string;
  friendlyName: string;
  vendor: string;
  product: string;
  serial: string;
  instanceId: string;
}

export interface SmbiosInfo {
  biosVendor: string | null;
  biosVersion: string | null;
  biosDate: string | null;
  systemVendor: string | null;
  systemProduct: string | null;
  systemSerial: string | null;
  systemUuid: string | null;
  boardVendor: string | null;
  boardProduct: string | null;
  boardSerial: string | null;
}

export interface HardwareInfo {
  system: SystemInfo;
  smbios: SmbiosInfo;
  smbiosNote: string;
  cpuBrand: string;
  logicalCpus: number;
  totalMemoryMb: number;
  gpus: string[];
  tpmPresent: boolean | null;
  tpmNote: string;
  posture: SecurityPosture;
  usbDevices: UsbDeviceInfo[];
  collectionIssues: CollectionIssue[];
}

export interface SecurityStatusItem {
  label: string;
  state: string;
  tone: string; // ok | warn | bad | neutral | unknown
  detail: string;
  source: string;
}

export interface SystemInfo {
  osName: string;
  osEdition: string;
  osVersion: string;
  osBuild: string;
  osArch: string;
  computerName: string;
  userName: string;
  isAdmin: boolean;
  installDate: string | null;
  bootTime: string | null;
  uptimeSeconds: number;
  scanTime: string;
  secureBootEnabled: boolean | null;
  firmwareType: string | null;
  hypervisorPresent: boolean | null;
  collectionNotes: string[];
}

export interface ScanRequest {
  mode: ScanMode;
  drives: string[];
  directories: string[];
  files: string[];
  games: string[];
  categories: string[];
  hashCandidates?: boolean | null;
}

export interface ScanProgress {
  scanId: string;
  phase: string;
  detail: string;
  currentItem: string;
  completed: number;
  total: number;
  percent: number;
  findingsSoFar: number;
}

export interface ScanStats {
  detection: number;
  warning: number;
  information: number;
  total: number;
}

export interface IntegrityFactor {
  label: string;
  severity: Severity;
  impact: number;
  detail: string;
}

export interface IntegrityReport {
  score: number;
  grade: string;
  explanation: string;
  factors: IntegrityFactor[];
}

export interface GameScanSummary {
  gameId: string;
  name: string;
  ran: boolean;
  findings: number;
  notes: string[];
}

export interface ScanResult {
  id: string;
  schemaVersion: string;
  toolVersion: string;
  mode: ScanMode;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  isAdmin: boolean;
  config: ScanRequest;
  system: SystemInfo;
  stats: ScanStats;
  integrity: IntegrityReport;
  findings: Finding[];
  games: GameScanSummary[];
  collectionIssues: CollectionIssue[];
  limitations: string[];
  modulesRun: string[];
  workUnits: number;
  cancelled: boolean;
}

export interface ScanSummary {
  id: string;
  mode: ScanMode;
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  detection: number;
  warning: number;
  information: number;
  total: number;
  integrityScore: number;
  integrityGrade: string;
  cancelled: boolean;
  gamesInstalled: number;
}

export interface FindingChange {
  change: string;
  name: string;
  severity: Severity;
  category: string;
  filePath: string | null;
  ruleId: string | null;
}

export interface ScanComparison {
  baseId: string;
  compareId: string;
  baseStartedAt: string;
  compareStartedAt: string;
  newFindings: FindingChange[];
  resolvedFindings: FindingChange[];
  persistingFindings: FindingChange[];
  baseScore: number;
  compareScore: number;
  scoreDelta: number;
  baseCounts: ScanStats;
  compareCounts: ScanStats;
}

export interface ActivityPoint {
  label: string;
  date: string;
  detections: number;
  warnings: number;
  information: number;
  scans: number;
}

export interface GameCapability {
  key: string;
  label: string;
  level: SupportLevel;
  note: string;
}

export interface GameAdapterInfo {
  id: string;
  name: string;
  publisher: string;
  antiCheat: string[];
  launchers: string[];
  processNames: string[];
  installDirs: string[];
  installed: boolean;
  installPaths: string[];
  running: boolean;
  runningPids: number[];
  supportLevel: SupportLevel;
  capabilities: GameCapability[];
  limitations: string[];
  detectionNotes: string;
}

export interface GameCheckResult {
  info: GameAdapterInfo;
  findings: Finding[];
  notes: string[];
  issues: CollectionIssue[];
}

export interface AppInfo {
  name: string;
  tagline: string;
  version: string;
  schemaVersion: string;
  offline: boolean;
  requiresAccount: boolean;
  requiresSubscription: boolean;
  networkUsedForScanning: boolean;
  principles: string[];
}

export interface DashboardData {
  generatedAt: string;
  app: AppInfo;
  system: SystemInfo;
  hasScans: boolean;
  lastScan: ScanSummary | null;
  totalScans: number;
  latestCounts: ScanStats;
  latestIntegrity: IntegrityReport | null;
  recentScans: ScanSummary[];
  activity: ActivityPoint[];
  activeSuspiciousProcesses: number;
  suspiciousDrivers: number;
  gamesTotal: number;
  gamesInstalled: number;
  gameOverviews: GameAdapterInfo[];
  securityStatus: SecurityStatusItem[];
  recentDetections: FindingChange[];
  monitoringActive: boolean;
  collectionNotes: string[];
}

export interface RuleInfo {
  id: string;
  name: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  kind: string;
  pack: string;
  packVersion: string;
  provenance: string;
  description: string;
  recommendation: string;
  limitations: string;
  enabled: boolean;
}

export interface SelfIntegrity {
  ok: boolean;
  fileOk: boolean;
  memoryTextOk: boolean;
  rulesOk: boolean;
  debuggerAttached: boolean;
  guarded: boolean;
  details: string[];
}

export interface RulePackInfo {
  id: string;
  name: string;
  version: string;
  author: string;
  provenance: string;
  sha256: string;
  ruleCount: number;
  builtIn: boolean;
  path: string | null;
  loadedAt: string;
  notes: string;
}

export type CoverageStatus = "active" | "partial" | "not_implemented";

export interface CoverageCounts {
  total: number;
  active: number;
  partial: number;
  notImplemented: number;
}

export interface CatalogueTotals {
  families: number;
  items: number;
  active: number;
  partial: number;
  notImplemented: number;
  mappedRules: number;
}

export interface CatalogueStatusDefinition {
  status: CoverageStatus;
  label: string;
  description: string;
}

export interface CatalogueSource {
  title: string;
  url: string;
}

export interface CatalogueItem {
  id: string;
  title: string;
  status: CoverageStatus;
  ruleIds: string[];
  dataSources: string[];
  note: string;
}

export interface CatalogueFamily {
  id: string;
  number: number;
  title: string;
  description: string;
  sources: CatalogueSource[];
  items: CatalogueItem[];
  coverage: CoverageCounts;
}

export interface DetectionCatalogue {
  schema: string;
  version: string;
  generated: string;
  title: string;
  description: string;
  statusDefinitions: CatalogueStatusDefinition[];
  families: CatalogueFamily[];
  coverage: CoverageCounts;
  totals: CatalogueTotals;
}

export interface AllowlistEntry {
  id: string;
  kind: string;
  value: string;
  note: string;
  createdAt: string;
}

export interface Settings {
  theme: string;
  animations: boolean;
  hashCandidates: boolean;
  maxHashSizeMb: number;
  deepScanUserDirs: boolean;
  deepScanMaxDepth: number;
  exclusions: string[];
  exportFormat: string;
  logLevel: string;
  monitoringIntervalMs: number;
  updatedChecks: boolean;
  telemetry: boolean;
}

export interface MonitorEvent {
  id: string;
  timestamp: string;
  kind: string;
  summary: string;
  detail: string;
  severity: Severity | null;
  pid: number | null;
  path: string | null;
  finding: Finding | null;
}

export interface MonitorState {
  running: boolean;
  paused: boolean;
  startedAt: string | null;
  watchedDirs: string[];
  intervalMs: number;
  eventsTotal: number;
  findingsTotal: number;
  lastError: string | null;
  processSnapshots: number;
}

export interface MonitorConfig {
  watchedDirs: string[];
  intervalMs?: number | null;
}

export interface ExportResult {
  path: string;
  format: string;
  bytes: number;
  findingsExported: number;
}

export interface FileInspection {
  path: string;
  exists: boolean;
  isFile: boolean;
  size: number | null;
  created: string | null;
  modified: string | null;
  attributes: string[];
  extension: string;
  sha256: string | null;
  signature: SignatureInfo | null;
  heuristicFindings: Finding[];
  executionEvidence: string[];
  note: string;
}

export interface AutorunEntry {
  kind: string;
  location: string;
  name: string;
  command: string;
  flags: string[];
}

export interface ScheduledTaskInfo {
  name: string;
  path: string;
  command: string;
  arguments: string;
  author: string;
  hidden: boolean;
  flags: string[];
}

export interface ComEntryInfo {
  clsid: string;
  name: string;
  inprocServer: string;
  shadowsMachineKey: boolean;
  inUserWritableLocation: boolean;
}

export interface AssociationInfo {
  extension: string;
  handler: string;
  command: string;
  isDefault: boolean;
}

export interface PowerShellInfo {
  historyPath: string;
  historyExists: boolean;
  historyEntries: number;
  historySuspicious: string[];
  historyModified: string | null;
  profilesFound: string[];
  suspiciousProfiles: string[];
  scriptBlockLogging: boolean | null;
  moduleLogging: boolean | null;
  transcription: boolean | null;
  powershellLogMaxSize: number | null;
  note: string;
}

export interface EventLogConfigInfo {
  log: string;
  maxSizeBytes: number | null;
  retentionDays: number | null;
  autoBackup: boolean | null;
}

export interface RegistryOverview {
  collectedAt: string;
  autoruns: AutorunEntry[];
  scheduledTasks: ScheduledTaskInfo[];
  comEntries: ComEntryInfo[];
  associations: AssociationInfo[];
  powershell: PowerShellInfo;
  eventlogConfig: EventLogConfigInfo[];
  runMru: string[];
  findings: Finding[];
  issues: CollectionIssue[];
}

export interface AppPaths {
  dataDir: string;
  baselineDir: string;
  databasePath: string;
  logPath: string;
}

export type PageId =
  | "dashboard"
  | "quick"
  | "deep"
  | "monitor"
  | "games"
  | "processes"
  | "drivers"
  | "files"
  | "registry"
  | "hardware"
  | "rules"
  | "history"
  | "reports"
  | "settings"
  | "about";
