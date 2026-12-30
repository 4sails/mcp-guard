import type { ChildProcess } from "node:child_process";
import type { Server } from "node:http";
import type { Readable, Writable } from "node:stream";

export type Severity = "low" | "medium" | "high" | "critical";
export type RuleTier = "high-confidence" | "heuristic";
export type FrameFraming = "ndjson" | "content-length";
export type ProxyDirection = "agent->mcp" | "mcp->agent";

export interface SecretRule {
  id: string;
  severity: Severity;
  pattern: RegExp;
  pii?: boolean;
  valueGroup?: number;
  prefixGroup?: number;
  entropy?: boolean;
  validate?: (value: string) => boolean;
}

export interface RedactionFinding {
  ruleId: string;
  severity: Severity;
  preview: string;
  hash: string;
  token?: string;
  path?: string;
  inKey?: boolean;
}

export interface PiiPseudonymizerOptions {
  maxEntries?: number;
}

export interface PiiPseudonymizerStats {
  totalUnique: number;
  byType: Record<string, number>;
}

export interface RehydrateTextResult {
  text: string;
  rehydratedCount: number;
  tokens: string[];
}

export interface RehydratePayloadResult<T = unknown> {
  payload: T;
  rehydratedCount: number;
  tokens: string[];
}

export interface PiiPseudonymizer {
  pseudonymize(ruleId: string, rawValue: string): string;
  rehydrateText(text: string): RehydrateTextResult;
  rehydratePayload<T = unknown>(
    value: T,
    options?: { skipEnvelope?: boolean }
  ): RehydratePayloadResult<T>;
  stats(): PiiPseudonymizerStats;
  reset(): void;
}

export interface CustomRedactionRuleInput {
  id: string;
  pattern: string | RegExp;
  flags?: string;
  severity?: Severity;
}

export interface CompiledCustomRedactionRule {
  id: string;
  pattern: RegExp;
  source: string;
  flags: string;
  severity: Severity;
}

export interface CompileSafeRegexOptions {
  requireGlobal?: boolean;
  maxProbeMs?: number;
}

export interface RedactTextOptions {
  redactPii?: boolean;
  pseudonymizePii?: boolean;
  pseudonymizer?: PiiPseudonymizer | null;
  allowEmailDomains?: string[];
  detectHighEntropy?: boolean;
  disabledRules?: Iterable<string> | null;
  customRules?: CustomRedactionRuleInput[] | null;
  allowPatterns?: Array<string | RegExp> | null;
}

export interface RedactPayloadOptions extends RedactTextOptions {
  skipEnvelope?: boolean;
  skipPaths?: Iterable<string> | null;
}

export interface RedactTextResult {
  text: string;
  findings: RedactionFinding[];
}

export interface RedactPayloadResult<T = unknown> {
  sanitized: T;
  findings: RedactionFinding[];
}

export interface FactCitation {
  scopeId: string;
  itemRef?: string;
  [key: string]: unknown;
}

export interface ScopedFact {
  id: string;
  citations?: FactCitation[];
  [key: string]: unknown;
}

export interface DroppedFact {
  factId: string;
  reason: string;
}

export interface AclFilterResult<T extends ScopedFact = ScopedFact> {
  allowed: T[];
  dropped: DroppedFact[];
  strippedCitations: number;
  enforcedScopeCount: number;
}

export interface InjectionRule {
  id: string;
  severity: Severity;
  tier: RuleTier;
  rawOnly?: boolean;
  pattern: RegExp;
}

export interface InjectionAlert {
  ruleId: string;
  severity: Severity;
  tier: RuleTier;
  path: string;
  snippet: string;
  inKey?: boolean;
}

export interface DetectInjectionOptions {
  threshold?: Severity;
}

export interface TaintResult<T = unknown> {
  tainted: T;
  alerts: InjectionAlert[];
  taintedPaths: string[];
}

export interface ParsedFrame {
  framing: FrameFraming;
  raw: string;
}

export interface FrameParser {
  push(chunk: Buffer | string): void;
  end(): void;
}

export interface FrameParserError {
  code: "FRAME_TOO_LARGE" | "HEADER_TOO_LARGE" | "TRUNCATED_FRAME";
  bytes: number;
  maxBytes: number;
}

export interface FrameParserOptions {
  maxFrameBytes?: number;
  onError?: ((err: FrameParserError) => void) | null;
}

export interface PolicyToolsConfig {
  allow?: string[];
  deny?: string[];
  argConstraints?: Record<
    string,
    Record<string, string | number | boolean | Array<string | number | boolean>>
  >;
  allowSecretFields?: Record<string, string[]>;
}

export interface PolicyRedactionConfig {
  redactPii?: boolean;
  redactOutboundPii?: boolean;
  /**
   * Send outbound `tools/call` requests that contain a secret (or an mcp-guard placeholder)
   * with the secret replaced, instead of blocking them with JSON-RPC error -32004. Default `false`.
   */
  rewriteOutboundSecrets?: boolean;
  pseudonymizePii?: boolean;
  rehydrateOutboundPii?: boolean | string[];
  allowEmailDomains?: string[];
  disabledRules?: string[];
  customRules?: CompiledCustomRedactionRule[];
  allowPatterns?: RegExp[];
}

export interface RawPolicyRedactionConfig {
  redactPii?: boolean;
  redactOutboundPii?: boolean;
  /**
   * Send outbound `tools/call` requests that contain a secret (or an mcp-guard placeholder)
   * with the secret replaced, instead of blocking them with JSON-RPC error -32004. Default `false`.
   */
  rewriteOutboundSecrets?: boolean;
  pseudonymizePii?: boolean;
  rehydrateOutboundPii?: boolean | string[];
  allowEmailDomains?: string[];
  disabledRules?: string[];
  customRules?: Array<{
    id: string;
    pattern: string;
    flags?: string;
    severity?: Severity;
  }>;
  allowPatterns?: string[];
}

export interface PolicyInjectionConfig {
  taintUntrusted?: boolean;
  blockInjections?: boolean;
  blockMinRules?: number;
  threshold?: Severity;
}

export interface GuardPolicy {
  tools: {
    allow: string[];
    deny: string[];
    argConstraints: Record<string, Record<string, Array<string | number | boolean>>>;
    allowSecretFields: Record<string, string[]>;
  };
  redaction: PolicyRedactionConfig;
  injection: PolicyInjectionConfig;
  toolPinning?: PolicyToolPinningConfig;
}

export interface PolicyToolPinningConfig {
  lockfile?: string;
  serverId?: string;
  mode?: "block" | "warn";
  firstUse?: "trust" | "block";
  poisoning?: "block" | "warn" | "off";
  maxToolsPerList?: number;
}

export type PolicyPreset = "default" | "github" | "jira" | "slack" | "strict";

export interface RawGuardPolicy {
  $schema?: string;
  tools?: PolicyToolsConfig;
  redaction?: RawPolicyRedactionConfig;
  injection?: PolicyInjectionConfig;
  toolPinning?: PolicyToolPinningConfig;
}

export interface PolicyDecision {
  allowed: boolean;
  ruleId: "POLICY_TOOL_DENIED" | "POLICY_TOOL_NOT_ALLOWED" | "POLICY_ARG_CONSTRAINT" | null;
  reason: string | null;
}

export interface InspectFrameOptions {
  redactPii?: boolean;
  /**
   * Used when neither `redactPii` nor the policy (`redaction.redactPii`, `pseudonymizePii`,
   * `rehydrateOutboundPii`) chooses: `false` is what `--default-no-pii` sets. Default `true`.
   */
  defaultRedactPii?: boolean;
  /** Frames nested deeper than this are refused (JSON-RPC -32005), never walked. Default 256. */
  maxFrameDepth?: number;
  /** Tool pinning guard (`createToolPinGuard`); proxies build one from `toolPinning`. */
  toolGuard?: ToolPinGuard | null;
  /** Tool pinning settings for `runStdioProxy` / `startHttpProxy` (`lockfile` enables it). */
  toolPinning?: (PolicyToolPinningConfig & { lockfile: string }) | null;
  redactOutboundPii?: boolean;
  /**
   * Send outbound `tools/call` requests that contain a secret (or an mcp-guard placeholder)
   * with the secret replaced, instead of blocking them with JSON-RPC error -32004. Default `false`.
   */
  rewriteOutboundSecrets?: boolean;
  pseudonymizePii?: boolean;
  pseudonymizer?: PiiPseudonymizer | null;
  rehydrateOutboundPii?: boolean | string[];
  allowEmailDomains?: string[];
  disabledRules?: Iterable<string> | null;
  customRules?: CustomRedactionRuleInput[] | null;
  allowPatterns?: Array<string | RegExp> | null;
  blockInjections?: boolean;
  blockMinRules?: number;
  taintUntrusted?: boolean;
  injectionThreshold?: Severity;
  policy?: GuardPolicy | null;
}

export interface InspectFrameResult {
  action:
    | "ignore"
    | "forward"
    | "replace"
    | "drop"
    | "drop_and_reply"
    | "tainted"
    | "policy_denied"
    | "secret_blocked"
    | "too_deep"
    | "inspect_failed";
  output: string | null;
  repliesToUpstream: string[];
  repliesToClient: string[];
  findings: RedactionFinding[];
  injectionAlerts: InjectionAlert[];
  policyRules: string[];
  taintedPaths: string[];
  unparseable: boolean;
  isBatch?: boolean;
  batchItems?: Array<{
    id: string | number | null;
    method: string | null;
    tool: string | null;
    action: string;
  }>;
  id: string | number | null;
  method: string | null;
  tool: string | null;
}

export type AuditAction = "allow" | "redacted" | "tainted" | "blocked" | "dropped";

export interface AuditEntry {
  ts: string;
  dir: ProxyDirection;
  method: string | null;
  tool: string | null;
  action: AuditAction;
  rules: string[];
  secretHashes: string[];
  latencyMs: number;
}

export interface BuildAuditEntryInput {
  ts?: string;
  dir: ProxyDirection;
  method?: string | null;
  tool?: string | null;
  action?: AuditAction;
  findings?: RedactionFinding[];
  injectionAlerts?: InjectionAlert[];
  extraRules?: string[];
  latencyMs?: number;
}

export interface AuditLogger {
  write(entry: AuditEntry): boolean;
  close(): Promise<void>;
}

export interface AuditLoggerOptions {
  onError?: ((err: Error) => void) | null;
}

export interface AuditToolSummary {
  tool: string;
  events: number;
  redacted: number;
  tainted: number;
  blocked: number;
  dropped: number;
}

export interface AuditSummary {
  totalEvents: number;
  malformedLines: number;
  timeRange: { firstTs: string | null; lastTs: string | null };
  byDirection: Record<string, number>;
  byAction: Record<string, number>;
  blockedOrDropped: number;
  uniqueSecretHashes: number;
  topRules: Array<{ ruleId: string; count: number }>;
  topTools: AuditToolSummary[];
  latencyMs: { p50: number; p95: number; p99: number; max: number };
}

export interface SseEvent {
  event: string | null;
  id: string | null;
  retry: string | null;
  data: string;
}

export interface SseParser {
  push(chunk: Buffer | string): void;
  end(): void;
}

export interface HttpProxyOptions extends InspectFrameOptions {
  upstream: string;
  host?: string;
  port?: number;
  maxFrameBytes?: number;
  auditLog?: string | null;
  onAuditEntry?: ((entry: AuditEntry) => void) | null;
  stderr?: Writable;
  fetchImpl?: typeof fetch;
  /**
   * Extra `Host` names accepted on any port (e.g. a Docker service name). Loopback names are
   * always accepted; IP literals are accepted when bound to a non-loopback address.
   */
  allowedHosts?: string[];
  /**
   * Extra exact browser origins accepted (e.g. `http://localhost:6274` for MCP Inspector).
   * Only the proxy's own origin is accepted otherwise; requests without `Origin` are accepted.
   */
  allowedOrigins?: string[];
  /** Forward the client's `Cookie` header upstream. Default `false` (stripped). */
  forwardCookies?: boolean;
}

export interface HttpProxyHandle {
  server: Server;
  host: string;
  port: number;
  url: string;
  close(): Promise<void>;
}

export interface WrapConfigOptions {
  wrapperCommand?: string;
  wrapperArgs?: string[];
  proxyFlags?: string[];
  servers?: string[] | null;
  /**
   * Add `--default-no-pii` (a default that a policy's `redaction.redactPii` overrides) to known
   * filesystem/git/code servers when `proxyFlags` makes no PII choice (CLI `--keep-pii` turns
   * this off). Default `true`.
   */
  codeServerNoPii?: boolean;
  /** Add `--lockfile <path> --server-id <server name>` to every wrapped server (tool pinning). */
  lockfile?: string | null;
}

export interface UnwrapConfigOptions {
  servers?: string[] | null;
}

export interface WrapSkippedServer {
  name: string;
  reason: string;
}

export interface WrapConfigResult {
  config: Record<string, unknown>;
  serversKey: "mcpServers" | "servers";
  wrapped: string[];
  alreadyWrapped: string[];
  skipped: WrapSkippedServer[];
  /** Servers that got `--default-no-pii` because they look like filesystem/git/code servers. */
  noPiiDefaulted: string[];
  changed: boolean;
}

export interface UnwrapConfigResult {
  config: Record<string, unknown>;
  serversKey: "mcpServers" | "servers";
  unwrapped: string[];
  notWrapped: string[];
  skipped: WrapSkippedServer[];
  changed: boolean;
}

export interface ApplyWrapOptions extends WrapConfigOptions {
  apply?: boolean;
  maskSecrets?: boolean;
  /**
   * Folders a symlinked config may point into (default: the config's own folder and the
   * user's home). A link leading elsewhere is refused on `apply` (`code ===
   * "SYMLINK_OUTSIDE_ROOT"`) unless `followLinks` is set.
   */
  linkRoots?: string[] | null;
  /** Write through a symlink even when its target is outside `linkRoots`. Default `false`. */
  followLinks?: boolean;
  /**
   * When a file has comments that cannot be kept, rewrite it without them instead of
   * refusing (`code === "JSONC_COMMENTS_WOULD_BE_LOST"`). Default `false`.
   */
  force?: boolean;
  /** Try to keep comments by editing values in place. Default `true`. */
  preserveComments?: boolean;
}

export interface ApplyWrapResult {
  config: Record<string, unknown>;
  serversKey: "mcpServers" | "servers";
  wrapped?: string[];
  alreadyWrapped?: string[];
  unwrapped?: string[];
  notWrapped?: string[];
  skipped: WrapSkippedServer[];
  changed: boolean;
  applied: boolean;
  /** The real file behind a symlinked config path, or `null` when the path is not a link. */
  realPath: string | null;
  /** `true` when the symlink target lies outside `linkRoots`. */
  linkOutsideRoots: boolean;
  backupPath: string | null;
  diff: string;
  /** The file had `//` or block comments (it is read as JSONC). */
  hasComments: boolean;
  /** `true` every comment kept, `false` some would be / were dropped (`force`), `null` not applicable. */
  commentsPreserved: boolean | null;
  /** How many comments would be / were removed (0 when all are kept). */
  commentsLost: number;
}

export interface SpawnSpec {
  command: string;
  args: string[];
  options: {
    windowsVerbatimArguments?: boolean;
    windowsHide?: boolean;
  };
}

export interface StdioProxyOptions extends InspectFrameOptions {
  auditLog?: string | null;
  onAuditEntry?: ((entry: AuditEntry) => void) | null;
  maxFrameBytes?: number;
  input?: Readable;
  output?: Writable;
  stderr?: Writable;
  exit?: (code: number) => void;
  forwardSignals?: boolean;
}

export interface GuardMcpOptions {
  callerScopes?: Iterable<string> | null;
  redactPii?: boolean;
  pseudonymizePii?: boolean;
  pseudonymizer?: PiiPseudonymizer | null;
  allowEmailDomains?: string[];
  disabledRules?: Iterable<string> | null;
  customRules?: CustomRedactionRuleInput[] | null;
  allowPatterns?: Array<string | RegExp> | null;
  injectionThreshold?: Severity;
  taintUntrusted?: boolean;
}

export interface GuardAclReport {
  enforced: boolean;
  blocked: boolean;
  reason?: string;
  allowedCount: number;
  droppedCount: number;
  droppedFactIds: string[];
  strippedCitations: number;
}

export interface GuardMcpReport {
  secretsAndPiiRedacted: number;
  findings: RedactionFinding[];
  injectionAlerts: InjectionAlert[];
  taintedPaths: string[];
  acl: GuardAclReport | null;
  safe: boolean;
}

export interface GuardMcpResult<T = unknown> {
  sanitized: T | null;
  report: GuardMcpReport;
}

export declare const SECRET_RULES: SecretRule[];
export declare const PII_RULES: SecretRule[];
export declare const PII_PSEUDONYM_PREFIX: Readonly<Record<string, string>>;
export declare const INJECTION_PATTERNS: InjectionRule[];
export declare const SEVERITY_RANK: Readonly<Record<Severity, number>>;

export declare function shannonEntropy(str: string): number;
export declare function hashSecret(value: string): string;
export declare function isValidLuhn(value: string): boolean;
export declare function isValidIban(value: string): boolean;
export declare function compileSafeRegex(
  pattern: string,
  flags?: string,
  options?: CompileSafeRegexOptions
): RegExp;
export declare function createPiiPseudonymizer(options?: PiiPseudonymizerOptions): PiiPseudonymizer;
export declare function redactText(text: string, options?: RedactTextOptions): RedactTextResult;
export declare function redactPayload<T = unknown>(
  value: T,
  options?: RedactPayloadOptions
): RedactPayloadResult<T>;

export declare function filterFactsForPrincipal<T extends ScopedFact = ScopedFact>(
  facts: T[],
  callerScopes: Iterable<string>
): AclFilterResult<T>;

export declare function normalizeForInjectionScan(text: string): string;
export declare function detectPromptInjection(
  value: unknown,
  options?: DetectInjectionOptions
): InjectionAlert[];
export declare function taintUntrustedPayload<T = unknown>(
  value: T,
  options?: DetectInjectionOptions
): TaintResult<T>;

export declare const DEFAULT_MAX_FRAME_BYTES: number;
/** Deepest array/object nesting inspected (256); deeper frames are refused with -32005. */
export declare const DEFAULT_MAX_FRAME_DEPTH: number;

export declare function createFrameParser(
  onFrame: (frame: ParsedFrame) => void,
  options?: FrameParserOptions
): FrameParser;
export declare function encodeFrame(payloadStr: string, framing?: FrameFraming): string;
export declare function inspectFrame(
  raw: string,
  direction: ProxyDirection,
  options?: InspectFrameOptions
): InspectFrameResult;
export declare function resolveSpawnSpec(
  command: string,
  args?: string[],
  platform?: NodeJS.Platform
): SpawnSpec;
export declare function runStdioProxy(
  command: string,
  args?: string[],
  options?: StdioProxyOptions
): ChildProcess | null;

export declare const POLICY_PRESETS: readonly PolicyPreset[];
export declare function generateStarterPolicy(
  preset?: PolicyPreset,
  options?: { schema?: string }
): RawGuardPolicy;
export declare function matchGlob(pattern: string, value: string): boolean;
export declare function validatePolicy(raw: RawGuardPolicy): GuardPolicy;
export declare function loadPolicyFile(filePath: string): GuardPolicy;
export declare function evaluateToolCallPolicy(
  toolName: string,
  toolArgs: Record<string, unknown>,
  policy: GuardPolicy | null | undefined
): PolicyDecision;
export declare function getOutboundSecretSkipPaths(
  toolName: string,
  policy: GuardPolicy | null | undefined
): Set<string>;

export declare function buildAuditEntry(input: BuildAuditEntryInput): AuditEntry;
export declare function createAuditLogger(
  filePath: string,
  options?: AuditLoggerOptions
): AuditLogger;
export declare function summarizeAuditLog(jsonlText: string): AuditSummary;
export declare function formatAuditSummary(
  summary: AuditSummary,
  options?: { limit?: number }
): string;

export declare function createSseParser(
  onEvent: (event: SseEvent) => void,
  options?: FrameParserOptions
): SseParser;
export declare function encodeSseEvent(event: Partial<SseEvent>): string;
export declare function startHttpProxy(options: HttpProxyOptions): Promise<HttpProxyHandle>;

export declare function isWrappedServer(entry: unknown): boolean;
export declare function wrapMcpConfig(
  config: Record<string, unknown>,
  options?: WrapConfigOptions
): WrapConfigResult;
export declare function unwrapMcpConfig(
  config: Record<string, unknown>,
  options?: UnwrapConfigOptions
): UnwrapConfigResult;
export declare function formatJsonDiff(
  beforeText: string,
  afterText: string,
  label?: string
): string;
/** The note printed for servers that got `--default-no-pii`, or `null` when there are none. */
export declare function formatCodeServerNote(names: string[] | null | undefined, optOut?: string): string | null;
export declare function applyMcpConfigTransform(
  filePath: string,
  mode: "wrap" | "unwrap",
  options?: ApplyWrapOptions
): ApplyWrapResult;

export interface DiscoverMcpConfigsOptions {
  homeDir?: string;
  cwd?: string;
  platform?: NodeJS.Platform;
  env?: NodeJS.ProcessEnv;
  onlyExisting?: boolean;
}

export interface DiscoveredMcpConfig {
  client: string;
  scope: "project" | "global";
  path: string;
  exists: boolean;
}

export interface DoctorConfigInspection extends DiscoveredMcpConfig {
  valid: boolean;
  error: string | null;
  serversKey: "mcpServers" | "servers" | null;
  hasComments: boolean;
  totalServers: number;
  wrapped: string[];
  unwrapped: string[];
  remote: string[];
  plaintextEnvVars: string[];
}

export interface DoctorOptions extends DiscoverMcpConfigsOptions {
  nodeVersion?: string;
  policyPath?: string | null;
}

export interface DoctorReport {
  ok: boolean;
  node: {
    version: string;
    supported: boolean;
    required: string;
  };
  configs: DoctorConfigInspection[];
  policy: {
    path: string;
    exists: boolean;
    valid: boolean | null;
    error: string | null;
    explicit: boolean;
  };
  summary: {
    configsFound: number;
    invalidConfigs: number;
    totalStdio: number;
    totalWrapped: number;
    totalUnwrapped: number;
    totalRemote: number;
    totalPlaintextEnv: number;
  };
  recommendations: string[];
}

export interface SetupWizardOptions extends DiscoverMcpConfigsOptions {
  input?: Readable;
  output?: Writable;
  wrapperCommand?: string;
  wrapperArgs?: string[];
  /** Apply the wrap with safe defaults and ask nothing (CLI `--yes`). Default `false`. */
  assumeYes?: boolean;
  /**
   * Whether `input` is a person at a terminal. Defaults to `input.isTTY`. When `false` and
   * `assumeYes` is not set, the wizard rejects with `code === "SETUP_NOT_INTERACTIVE"`.
   */
  interactive?: boolean;
  /** Keep PII redaction on filesystem/git/code servers (CLI `setup --keep-pii`). Default `false`. */
  keepPii?: boolean;
}

export interface SetupWizardResult {
  allowDomains: string[];
  createdPolicyPath: string | null;
  wrappedFiles: Array<{
    path: string;
    backupPath: string | null;
    wrapped: string[];
  }>;
  /** Configs that could not be previewed or written; the others were still processed. */
  failedFiles: Array<{ path: string; error: string }>;
  applied: boolean;
}

export interface UiServerOptions extends DiscoverMcpConfigsOptions {
  host?: string;
  port?: number;
  policyPath?: string | null;
  auditLog?: string | null;
  version?: string;
  stderr?: Writable;
  /** Extra `Host` names the dashboard answers to, on any port (default: loopback names only). */
  allowedHosts?: string[];
}

export interface UiServerHandle {
  server: Server;
  host: string;
  port: number;
  url: string;
  close(): Promise<void>;
}

export declare function discoverMcpConfigs(
  options?: DiscoverMcpConfigsOptions
): DiscoveredMcpConfig[];
export declare function runDoctor(options?: DoctorOptions): DoctorReport;
export declare function formatDoctorReport(report: DoctorReport): string;
export declare function runSetupWizard(options?: SetupWizardOptions): Promise<SetupWizardResult>;
export declare function startUiServer(options?: UiServerOptions): Promise<UiServerHandle>;

export declare function guardMcpResponse<T = unknown>(
  payload: T,
  options?: GuardMcpOptions
): GuardMcpResult<T>;

// ---------------------------------------------------------------- tool pinning (#38)

export interface ToolPinHashes {
  description: string;
  inputSchema: string;
  /** Every other field of the tool object (title, annotations, outputSchema, _meta, icons, unknown fields). */
  extra: string;
}

export interface ToolPinEvent {
  ruleId:
    | "TOOL_DRIFT_DETECTED"
    | "TOOL_UNPINNED"
    | "TOOL_POISONING_SUSPECTED"
    | "TOOL_CROSS_REFERENCE_NOTED"
    | "TOOL_DUPLICATE_CONFLICT"
    | "TOOL_MALFORMED"
    | "TOOL_PIN_WRITE_FAILED"
    | "TOOL_PIN_NEW_SERVER"
    | "TOOL_LIST_TOO_LARGE";
  serverId: string;
  tool: string | null;
  fields?: Array<keyof ToolPinHashes>;
  findings?: string[];
  error?: string;
  /** Tool count, for TOOL_LIST_TOO_LARGE. */
  count?: number;
}

export interface ToolPinOptions {
  /** Path of the lockfile (`mcp-guard.lock.json`); created with mode 0600 on first pin. */
  lockfile: string;
  /** Stable identity of the upstream server, from local config (see `defaultServerId`). */
  serverId: string;
  /** `block` (default): strip and refuse changed/unpinned tools. `warn`: report only. */
  mode?: "block" | "warn";
  /** `trust` (default): pin a server's clean tools on its first complete tools/list. */
  firstUse?: "trust" | "block";
  /** What to do with unpinned tools whose descriptions look poisoned. Default `block`. */
  poisoning?: "block" | "warn" | "off";
  log?: (event: ToolPinEvent) => void;
  /** First use ends after this many tools/list pages (default 20). */
  firstUseMaxPages?: number;
  /** First use ends this long after the first tools/list page (default 60 000 ms). */
  firstUseWindowMs?: number;
  /**
   * A tools/list response with more tools is refused (TOOL_LIST_TOO_LARGE). Default 1000; a
   * value that is not an integer >= 1 (NaN, Infinity, 0) falls back to the default.
   */
  maxToolsPerList?: number;
  /** Clock, for tests. */
  now?: () => number;
}

/** One session's view of a tool-pin guard (pins and refusals are shared across sessions). */
export interface ToolPinSession {
  serverId: string;
  lockfile: string;
  /**
   * Reviews a tool list. `pin: false` (a response that matches no pending tools/list) runs every
   * check and strips the same tools but never pins and never advances first use.
   */
  reviewToolsList<T>(message: T, options?: { pin?: boolean }): { message: T; rules: string[] };
  /** `TOOL_NAME_INVALID` for a non-string name. */
  checkCall(name: unknown): { ruleId: string; reason: string } | null;
  /** Ends the first-use window (called on notifications/tools/list_changed). */
  noteListChanged(): void;
  /** Records a pending tools/list request id (agent -> server). */
  noteListRequest(id: unknown): void;
  /**
   * True once when `id` answers exactly one pending tools/list request; numeric strings in
   * JSON-number form match the number ("5" answers 5). Only a matched list may pin.
   */
  takeListResponse(id: unknown): boolean;
}

export interface ToolPinGuard extends ToolPinSession {
  /** A new session view: its own pending ids, first-use window and warn-mode approvals. */
  forSession(): ToolPinSession;
}

export interface ToolPoisoningFinding {
  ruleId:
    | "INVISIBLE_UNICODE"
    | "HIDDEN_INSTRUCTION_TAG"
    | "INSTRUCTION_OVERRIDE"
    | "CONCEAL_FROM_USER"
    | "EXFIL_URL"
    | "SENSITIVE_FILE"
    | "CROSS_TOOL_REFERENCE"
    | "NON_STRING_TEXT"
    | "OVERSIZED_TEXT"
    | "INVALID_TOOL_NAME";
  field: string;
  /** `false` for report-only findings (CROSS_TOOL_REFERENCE): they never block pinning. */
  blocking: boolean;
}

export interface McpGuardLockfile {
  version: 1;
  /** 64 hex characters; keys the default server ids (HMAC). Created on first use. */
  salt?: string;
  servers: Record<string, { pinnedAt: string; tools: Record<string, ToolPinHashes> }>;
}

export declare function createToolPinGuard(options: ToolPinOptions): ToolPinGuard;
export declare function hashToolDefinition(tool: unknown): ToolPinHashes;
export declare function scanToolDescription(tool: unknown, allToolNames?: string[]): ToolPoisoningFinding[];
export declare function loadLockfile(path: string): McpGuardLockfile;
/** Throws without the lockfile salt (64 hex characters, see `ensureLockfileSalt`). */
export declare function defaultServerId(
  source: { command?: string; args?: string[]; url?: string },
  options: { salt: string }
): string;
/** Returns the lockfile's salt, creating it (and the lockfile) when missing. */
export declare function ensureLockfileSalt(path: string): string;
