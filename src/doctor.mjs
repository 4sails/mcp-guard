/**
 * Environment diagnostics and zero-config MCP client discovery (`mcp-guard doctor` & `wrap --auto`).
 * Supports Cursor, Claude Desktop, Claude Code, VS Code, and Windsurf on macOS, Linux, and Windows.
 */
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { isWrappedServer } from "./wrap.mjs";
import { loadPolicyFile } from "./policy.mjs";

const ENV_PLACEHOLDER_RE = /^\$\{[^}]+\}$/;

function getClaudeDesktopConfigPath(homeDir, platform, env) {
  if (platform === "darwin") {
    return join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json");
  }
  if (platform === "win32") {
    const appData = env.APPDATA || join(homeDir, "AppData", "Roaming");
    return join(appData, "Claude", "claude_desktop_config.json");
  }
  const xdgConfig = env.XDG_CONFIG_HOME || join(homeDir, ".config");
  return join(xdgConfig, "Claude", "claude_desktop_config.json");
}

function fileHasMcpServersKey(filePath) {
  try {
    const parsed = JSON.parse(readFileSync(filePath, "utf8"));
    return Boolean(
      parsed &&
        typeof parsed === "object" &&
        !Array.isArray(parsed) &&
        ((parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) ||
          (parsed.servers && typeof parsed.servers === "object" && !Array.isArray(parsed.servers)))
    );
  } catch {
    return false;
  }
}

/**
 * Discovers standard MCP client configuration files across macOS, Linux, and Windows.
 * Deduplicates by resolved path and returns metadata for each candidate location.
 */
export function discoverMcpConfigs(options = {}) {
  const {
    homeDir = homedir(),
    cwd = process.cwd(),
    platform = process.platform,
    env = process.env,
    onlyExisting = false,
  } = options;

  const candidates = [
    { client: "Cursor", scope: "project", path: resolve(cwd, ".cursor", "mcp.json") },
    { client: "Claude Code", scope: "project", path: resolve(cwd, ".mcp.json") },
    { client: "VS Code", scope: "project", path: resolve(cwd, ".vscode", "mcp.json") },
    { client: "Cursor", scope: "global", path: resolve(homeDir, ".cursor", "mcp.json") },
    { client: "Claude Desktop", scope: "global", path: resolve(getClaudeDesktopConfigPath(homeDir, platform, env)) },
    { client: "Claude Code", scope: "global", path: resolve(homeDir, ".claude.json"), requireMcpKey: true },
    { client: "Windsurf", scope: "global", path: resolve(homeDir, ".codeium", "windsurf", "mcp_config.json") },
  ];

  const seen = new Set();
  const results = [];

  for (const item of candidates) {
    if (seen.has(item.path)) continue;
    seen.add(item.path);

    const exists = existsSync(item.path);
    if (item.requireMcpKey && exists && !fileHasMcpServersKey(item.path)) {
      continue;
    }
    if (onlyExisting && !exists) continue;

    results.push({
      client: item.client,
      scope: item.scope,
      path: item.path,
      exists,
    });
  }

  return results;
}

function inspectMcpConfigFile(entry) {
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(entry.path, "utf8"));
  } catch (err) {
    return {
      ...entry,
      valid: false,
      error: `Invalid JSON: ${err?.message || err}`,
      serversKey: null,
      totalServers: 0,
      wrapped: [],
      unwrapped: [],
      remote: [],
      plaintextEnvVars: [],
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ...entry,
      valid: false,
      error: "Root must be a JSON object.",
      serversKey: null,
      totalServers: 0,
      wrapped: [],
      unwrapped: [],
      remote: [],
      plaintextEnvVars: [],
    };
  }

  let serversKey = null;
  if (parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) {
    serversKey = "mcpServers";
  } else if (parsed.servers && typeof parsed.servers === "object" && !Array.isArray(parsed.servers)) {
    serversKey = "servers";
  }

  if (!serversKey) {
    return {
      ...entry,
      valid: true,
      error: null,
      serversKey: null,
      totalServers: 0,
      wrapped: [],
      unwrapped: [],
      remote: [],
      plaintextEnvVars: [],
    };
  }

  const wrapped = [];
  const unwrapped = [];
  const remote = [];
  const plaintextEnvVars = [];

  for (const [name, server] of Object.entries(parsed[serversKey])) {
    if (!server || typeof server !== "object") continue;

    if (server.env && typeof server.env === "object" && !Array.isArray(server.env)) {
      for (const [envKey, envVal] of Object.entries(server.env)) {
        if (typeof envVal === "string" && envVal.length > 0 && !ENV_PLACEHOLDER_RE.test(envVal.trim())) {
          plaintextEnvVars.push(`${name}.${envKey}`);
        }
      }
    }

    if (typeof server.command === "string") {
      if (isWrappedServer(server)) {
        wrapped.push(name);
      } else {
        unwrapped.push(name);
      }
    } else if (typeof server.url === "string") {
      remote.push(name);
    }
  }

  return {
    ...entry,
    valid: true,
    error: null,
    serversKey,
    totalServers: wrapped.length + unwrapped.length + remote.length,
    wrapped,
    unwrapped,
    remote,
    plaintextEnvVars,
  };
}

/**
 * Runs a non-destructive health check across Node.js runtime, discovered MCP client configs,
 * and local `mcp-guard.json` policy, returning actionable next-step recommendations.
 */
export function runDoctor(options = {}) {
  const {
    homeDir = homedir(),
    cwd = process.cwd(),
    platform = process.platform,
    env = process.env,
    nodeVersion = process.versions.node,
    policyPath = null,
  } = options;

  const major = Number.parseInt(String(nodeVersion).split(".")[0], 10);
  const nodeOk = Number.isInteger(major) && major >= 20;

  const existingConfigs = discoverMcpConfigs({
    homeDir,
    cwd,
    platform,
    env,
    onlyExisting: true,
  });

  const configs = existingConfigs.map((entry) => inspectMcpConfigFile(entry));

  const resolvedPolicyPath = policyPath
    ? resolve(cwd, policyPath)
    : resolve(cwd, "mcp-guard.json");
  const policyExists = existsSync(resolvedPolicyPath);
  let policyCheck = {
    path: resolvedPolicyPath,
    exists: policyExists,
    valid: null,
    error: null,
    explicit: Boolean(policyPath),
  };

  if (policyExists) {
    try {
      loadPolicyFile(resolvedPolicyPath);
      policyCheck.valid = true;
    } catch (err) {
      policyCheck.valid = false;
      policyCheck.error = err?.message || String(err);
    }
  } else if (policyPath) {
    policyCheck.valid = false;
    policyCheck.error = `Policy file not found: ${resolvedPolicyPath}`;
  }

  let totalStdio = 0;
  let totalWrapped = 0;
  let totalUnwrapped = 0;
  let totalRemote = 0;
  let totalPlaintextEnv = 0;
  let invalidConfigs = 0;

  for (const cfg of configs) {
    if (!cfg.valid) {
      invalidConfigs++;
      continue;
    }
    totalWrapped += cfg.wrapped.length;
    totalUnwrapped += cfg.unwrapped.length;
    totalStdio += cfg.wrapped.length + cfg.unwrapped.length;
    totalRemote += cfg.remote.length;
    totalPlaintextEnv += cfg.plaintextEnvVars.length;
  }

  const recommendations = [];
  if (!nodeOk) {
    recommendations.push(`Upgrade Node.js to >= 20.0.0 (detected v${nodeVersion}).`);
  }
  if (totalUnwrapped > 0) {
    recommendations.push(
      `Protect ${totalUnwrapped} unguarded stdio MCP server(s) in one command: npx -y @4sails/mcp-guard wrap --auto --dry-run`
    );
  }
  if (totalRemote > 0) {
    recommendations.push(
      `Protect remote HTTP/SSE MCP server(s) with: npx -y @4sails/mcp-guard http-proxy --upstream <https://...>`
    );
  }
  if (!policyExists) {
    recommendations.push(
      `Optional: create a starter tool/arg policy with: npx -y @4sails/mcp-guard init --preset default`
    );
  } else if (policyCheck.valid === false) {
    recommendations.push(`Fix validation error in ${resolvedPolicyPath}: ${policyCheck.error}`);
  }
  if (configs.length === 0) {
    recommendations.push(
      `No MCP client configs found yet. Try the 5-second demo: npx -y @4sails/mcp-guard demo`
    );
  }

  const ok = nodeOk && invalidConfigs === 0 && policyCheck.valid !== false;

  return {
    ok,
    node: {
      version: String(nodeVersion),
      supported: nodeOk,
      required: ">=20.0.0",
    },
    configs,
    policy: policyCheck,
    summary: {
      configsFound: configs.length,
      invalidConfigs,
      totalStdio,
      totalWrapped,
      totalUnwrapped,
      totalRemote,
      totalPlaintextEnv,
    },
    recommendations,
  };
}

/**
 * Formats a `runDoctor()` result into a concise, copy-paste-friendly terminal report.
 */
export function formatDoctorReport(report) {
  const lines = [];
  lines.push("mcp-guard doctor");
  lines.push("================");
  lines.push(
    `Runtime: ${report.node.supported ? "OK" : "ERROR"} (Node.js v${report.node.version}, requires ${report.node.required})`
  );

  if (report.policy.exists) {
    lines.push(
      `Policy:  ${report.policy.valid ? "OK" : "INVALID"} (${report.policy.path}${report.policy.error ? ` — ${report.policy.error}` : ""})`
    );
  } else if (report.policy.explicit) {
    lines.push(`Policy:  MISSING (${report.policy.path})`);
  } else {
    lines.push(`Policy:  none (optional — run "mcp-guard init" to create mcp-guard.json)`);
  }

  lines.push("");
  if (report.configs.length === 0) {
    lines.push("MCP configs: none detected in standard Cursor, Claude Desktop, Claude Code, VS Code, or Windsurf paths.");
  } else {
    lines.push(`MCP configs found: ${report.configs.length}`);
    for (const cfg of report.configs) {
      lines.push(`  - ${cfg.client} (${cfg.scope}): ${cfg.path}`);
      if (!cfg.valid) {
        lines.push(`      ERROR: ${cfg.error}`);
        continue;
      }
      lines.push(
        `      stdio=${cfg.wrapped.length + cfg.unwrapped.length} (guarded=${cfg.wrapped.length}, unguarded=${cfg.unwrapped.length}), remote=${cfg.remote.length}`
      );
      if (cfg.unwrapped.length > 0) {
        lines.push(`      unguarded servers: ${cfg.unwrapped.join(", ")}`);
      }
      if (cfg.plaintextEnvVars.length > 0) {
        lines.push(
          `      plaintext env vars (values hidden): ${cfg.plaintextEnvVars.join(", ")}`
        );
      }
    }
  }

  if (report.recommendations.length > 0) {
    lines.push("");
    lines.push("Next steps:");
    for (const rec of report.recommendations) {
      lines.push(`  -> ${rec}`);
    }
  }

  return `${lines.join("\n")}\n`;
}
