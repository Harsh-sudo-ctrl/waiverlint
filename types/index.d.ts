export type WaiverCategory = "security" | "type" | "lint" | "coverage";
export type ScopeSetting = "off" | "security" | "all";
export type SeveritySetting = "off" | "warning" | "error";
export type FindingSeverity = "warning" | "error";

export interface ToolAdapterInfo {
  readonly id: string;
  readonly category: WaiverCategory;
  readonly description: string;
}

export interface Waiver {
  file: string;
  line: number;
  column: number;
  tool: string;
  category: WaiverCategory;
  directive: string;
  rules: string[];
  isBlanket: boolean;
  isFileWide: boolean;
  expires: string | null;
  rawExpiry: string | null;
  expiryValid: boolean;
  ticket: string | null;
  owner: string | null;
  reason: string | null;
  rawLine: string;
}

export interface SkippedFile {
  file: string;
  reason: string;
}

export interface ScanOptions {
  cwd?: string;
  ignore?: string[];
  extensions?: string[];
  maxFileSizeBytes?: number;
  includeTools?: string[];
  excludeTools?: string[];
}

export interface ScanResult {
  filesScanned: number;
  waivers: Waiver[];
  skipped: SkippedFile[];
}

export interface PolicyOptions {
  today?: string;
  warnDays?: number;
  maxDays?: number | null;
  requireExpiry?: ScopeSetting;
  requireReason?: ScopeSetting;
  requireTicket?: ScopeSetting;
  requireOwner?: ScopeSetting;
  blanketSeverity?: SeveritySetting;
  securityBlanketSeverity?: SeveritySetting;
  fileWideSeverity?: SeveritySetting;
  failOn?: FindingSeverity;
}

export interface Finding {
  ruleId: string;
  severity: FindingSeverity;
  message: string;
  file: string;
  line: number;
  column: number;
  tool: string;
  category: WaiverCategory;
  directive: string;
  rules: string[];
}

export interface PolicySummary {
  totalWaivers: number;
  errors: number;
  warnings: number;
  expired: number;
  expiringSoon: number;
  blanket: number;
  byTool: Record<string, number>;
  byCategory: Record<string, number>;
}

export interface PolicyResult {
  today: string;
  findings: Finding[];
  summary: PolicySummary;
  passed: boolean;
}

export interface Baseline {
  schemaVersion: number;
  total: number;
  entries: Record<string, number>;
}

export interface BaselineDiff {
  increased: Array<{
    key: string;
    baselineCount: number;
    currentCount: number;
    delta: number;
    file: string;
    tool: string;
    rule: string;
  }>;
  decreased: Array<{
    key: string;
    baselineCount: number;
    currentCount: number;
    delta: number;
  }>;
  baselineTotal: number;
  currentTotal: number;
}

export const TOOL_ADAPTERS: readonly ToolAdapterInfo[];
export const KNOWN_TOOLS: Set<string>;
export const DEFAULT_EXTENSIONS: readonly string[];
export const DEFAULT_IGNORE_PATTERNS: readonly string[];
export const DEFAULT_CONFIG: Readonly<Record<string, unknown>>;
export const CONFIG_FILENAMES: readonly string[];
export const BASELINE_SCHEMA_VERSION: number;

export function scanPath(targets: string | string[], options?: ScanOptions): ScanResult;
export function scanContent(
  content: string,
  filePath: string,
  options?: Pick<ScanOptions, "includeTools" | "excludeTools">
): Waiver[];
export function evaluatePolicy(waivers: Waiver[], options?: PolicyOptions): PolicyResult;
export function createBaseline(waivers: Waiver[]): Baseline;
export function compareBaseline(waivers: Waiver[], baseline: Baseline): BaselineDiff;
export function waiverBaselineKey(waiver: Waiver): string;
export function loadConfig(configPath: string): Record<string, unknown>;
export function discoverConfig(startDir: string): string | null;
export function validateConfig(raw: unknown, sourceLabel?: string): Record<string, unknown>;
export function formatText(result: PolicyResult, scanInfo?: ScanResult | null): string;
export function formatJson(result: PolicyResult, scanInfo?: ScanResult | null): string;
export function formatMarkdown(result: PolicyResult, scanInfo?: ScanResult | null): string;
export function formatSarif(result: PolicyResult): string;
export function formatInventory(
  scanInfo: ScanResult,
  format?: "text" | "json" | "markdown"
): string;
export function parseIsoDate(value: string): number | null;
export function formatUtcDate(input?: Date | number): string;
export function diffDaysUtc(fromIso: string, toIso: string): number | null;
export function extractMetadata(rawText: string): {
  expires: string | null;
  rawExpiry: string | null;
  expiryValid: boolean;
  ticket: string | null;
  owner: string | null;
  reason: string | null;
};
