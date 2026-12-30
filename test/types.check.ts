import {
  buildSarifLog,
  redactText,
  redactPayload,
  shannonEntropy,
  hashSecret,
  isValidLuhn,
  isValidIban,
  compileSafeRegex,
  createPiiPseudonymizer,
  PII_PSEUDONYM_PREFIX,
  SECRET_RULES,
  PII_RULES,
  filterFactsForPrincipal,
  detectPromptInjection,
  taintUntrustedPayload,
  normalizeForInjectionScan,
  INJECTION_PATTERNS,
  SEVERITY_RANK,
  createFrameParser,
  encodeFrame,
  inspectFrame,
  resolveSpawnSpec,
  runStdioProxy,
  DEFAULT_MAX_FRAME_BYTES,
  buildAuditEntry,
  createAuditLogger,
  summarizeAuditLog,
  formatAuditSummary,
  matchGlob,
  validatePolicy,
  loadPolicyFile,
  evaluateToolCallPolicy,
  getOutboundSecretSkipPaths,
  POLICY_PRESETS,
  generateStarterPolicy,
  createSseParser,
  encodeSseEvent,
  startHttpProxy,
  isWrappedServer,
  wrapMcpConfig,
  unwrapMcpConfig,
  formatJsonDiff,
  applyMcpConfigTransform,
  discoverMcpConfigs,
  runDoctor,
  formatDoctorReport,
  runSetupWizard,
  startUiServer,
  guardMcpResponse,
  type AuditSummary,
  type DoctorReport,
  type SetupWizardResult,
  type UiServerHandle,
  type GuardMcpResult,
  type GuardPolicy,
  type HttpProxyHandle,
  type PiiPseudonymizer,
  type Severity,
  type SarifLog,
  type SarifLevel,
} from "@4sails/mcp-guard";

const entropy: number = shannonEntropy("abc123");
const luhnOk: boolean = isValidLuhn("4242424242424242");
const ibanOk: boolean = isValidIban("DE89 3704 0044 0532 0130 00");
const safeRe: RegExp = compileSafeRegex("acme_[A-Za-z0-9]{12}", "i", { requireGlobal: true });
const pseudo: PiiPseudonymizer = createPiiPseudonymizer({ maxEntries: 500 });
const pseudoToken: string = pseudo.pseudonymize("EMAIL_ADDRESS", "maria@client.com");
const rehydratedText = pseudo.rehydrateText(`Assign to ${pseudoToken}`);
const rehydratedPayload = pseudo.rehydratePayload({ assignee: pseudoToken });
const pseudoStats = pseudo.stats();
const textRes = redactText("hello", {
  redactPii: true,
  pseudonymizePii: true,
  pseudonymizer: pseudo,
  allowEmailDomains: ["agency.dev"],
  detectHighEntropy: true,
});
const payloadRes = redactPayload({ ok: true }, { skipEnvelope: true });

const aclRes = filterFactsForPrincipal(
  [{ id: "f1", citations: [{ scopeId: "jira:HBR" }] }],
  ["jira:HBR"]
);

const threshold: Severity = "high";
const norm: string = normalizeForInjectionScan("test");
const alerts = detectPromptInjection({ a: "b" }, { threshold });
const tainted = taintUntrustedPayload({ a: "b" }, { threshold });

const parser = createFrameParser((frame) => {
  const encoded: string = encodeFrame(frame.raw, frame.framing);
  void encoded;
});
parser.push("hello\n");
parser.end();

const spawnSpec = resolveSpawnSpec("npx", ["-y", "@modelcontextprotocol/server-github"], "win32");
const inspected = inspectFrame("{}", "agent->mcp", {
  redactPii: true,
  redactOutboundPii: false,
  blockInjections: true,
  blockMinRules: 2,
  taintUntrusted: true,
  injectionThreshold: "high",
});

const guarded: GuardMcpResult<{ facts: Array<{ id: string }> }> = guardMcpResponse(
  { facts: [{ id: "1" }] },
  {
    callerScopes: ["jira:HBR"],
    allowEmailDomains: ["agency.dev"],
    injectionThreshold: "medium",
    taintUntrusted: true,
  }
);

const sarifLog: SarifLog = buildSarifLog(
  [{ report: guarded.report, uri: "fixtures/export.json", source: "{}", startLine: 1 }],
  { toolVersion: "1.2.0", customRules: [{ id: "ACME_ID", severity: "medium" }] }
);
const sarifLevel: SarifLevel | undefined = sarifLog.runs[0]?.results[0]?.level;

const hash: string = hashSecret("secret");
const auditEntry = buildAuditEntry({
  dir: "agent->mcp",
  method: "tools/call",
  tool: "jira_search",
  action: "redacted",
  findings: textRes.findings,
  latencyMs: 0.12,
});
const auditSummary: AuditSummary = summarizeAuditLog(`${JSON.stringify(auditEntry)}\n`);
const formattedAudit: string = formatAuditSummary(auditSummary, { limit: 5 });

const starter = generateStarterPolicy("github");
const policy: GuardPolicy = validatePolicy({
  tools: {
    allow: ["jira_*"],
    deny: ["*_delete*"],
    argConstraints: { "jira_*": { project_key: ["HBR"] } },
    allowSecretFields: { vault_write_secret: ["value"] },
  },
  redaction: {
    disabledRules: ["PHONE_NUMBER"],
    customRules: [{ id: "ACME_TOKEN", pattern: "acme_[A-Za-z0-9]{16}", severity: "critical" }],
    allowPatterns: ["^555-01\\d{2}$"],
  },
});
const globOk: boolean = matchGlob("jira_*", "jira_get_issue");
const decision = evaluateToolCallPolicy("jira_get_issue", { project_key: "HBR" }, policy);
const skipPaths: Set<string> = getOutboundSecretSkipPaths("vault_write_secret", policy);

const sseParser = createSseParser((evt) => {
  const wire: string = encodeSseEvent(evt);
  void wire;
});
sseParser.push("data: {}\n\n");
sseParser.end();
const startFn: (opts: { upstream: string }) => Promise<HttpProxyHandle> = startHttpProxy;

const wrappedCfg = wrapMcpConfig({ mcpServers: { gh: { command: "npx", args: ["-y", "srv"] } } });
const unwrappedCfg = unwrapMcpConfig(wrappedCfg.config);
const wrappedCheck: boolean = isWrappedServer({ command: "npx", args: ["-y", "@4sails/mcp-guard", "proxy", "--", "srv"] });
const diffText: string = formatJsonDiff("a\n", "b\n");
const discovered = discoverMcpConfigs({ onlyExisting: true });
const doctorReport: DoctorReport = runDoctor();
const formattedDoctor: string = formatDoctorReport(doctorReport);
const setupFn: () => Promise<SetupWizardResult> = runSetupWizard;
const uiFn: (opts?: { port?: number }) => Promise<UiServerHandle> = startUiServer;

void [
  discovered,
  formattedDoctor,
  setupFn,
  uiFn,
  entropy,
  luhnOk,
  ibanOk,
  safeRe,
  pseudoToken,
  rehydratedText,
  rehydratedPayload,
  pseudoStats,
  PII_PSEUDONYM_PREFIX,
  hash,
  auditEntry,
  auditSummary,
  formattedAudit,
  createAuditLogger,
  policy,
  starter,
  POLICY_PRESETS,
  globOk,
  decision,
  skipPaths,
  loadPolicyFile,
  DEFAULT_MAX_FRAME_BYTES,
  startFn,
  wrappedCfg,
  unwrappedCfg,
  wrappedCheck,
  diffText,
  applyMcpConfigTransform,
  textRes,
  payloadRes,
  aclRes,
  norm,
  alerts,
  tainted,
  spawnSpec,
  inspected,
  guarded,
  SECRET_RULES,
  PII_RULES,
  INJECTION_PATTERNS,
  SEVERITY_RANK,
  runStdioProxy,
  sarifLog,
  sarifLevel,
];
