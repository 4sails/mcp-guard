/**
 * Zero-dependency interactive onboarding wizard (`mcp-guard setup`).
 * Uses Node.js built-in `node:readline/promises` and accepts injectable streams for testing.
 */
import { existsSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createInterface } from "node:readline/promises";
import { runDoctor } from "./doctor.mjs";
import { applyMcpConfigTransform } from "./wrap.mjs";
import { POLICY_PRESETS, generateStarterPolicy } from "./policy.mjs";

function parseYesNo(raw, defaultValue = true) {
  const trimmed = String(raw || "").trim().toLowerCase();
  if (!trimmed) return defaultValue;
  return trimmed === "y" || trimmed === "yes";
}

function createPrompter(input, output) {
  const isTty = Boolean(input.isTTY);
  const rl = createInterface({ input, output, terminal: isTty });

  if (isTty) {
    return {
      ask: (prompt) => rl.question(prompt),
      close: () => rl.close(),
    };
  }

  // Piped / non-TTY streams can deliver multiple lines before the next `ask()` call
  // and close on EOF; queue lines so piped input never throws ERR_USE_AFTER_CLOSE.
  const queue = [];
  const waiters = [];
  let closed = false;

  rl.on("line", (line) => {
    const next = waiters.shift();
    if (next) next(line);
    else queue.push(line);
  });
  rl.on("close", () => {
    closed = true;
    while (waiters.length > 0) {
      waiters.shift()("");
    }
  });

  return {
    ask(prompt) {
      output.write(prompt);
      if (queue.length > 0) return Promise.resolve(queue.shift());
      if (closed) return Promise.resolve("");
      return new Promise((resolveLine) => {
        waiters.push(resolveLine);
      });
    },
    close() {
      rl.close();
    },
  };
}

/**
 * Runs the interactive 3-step `mcp-guard setup` wizard:
 * 1. Scans installed MCP client configs (via `runDoctor`)
 * 2. Prompts for optional allowlisted company email domain(s) & starter `mcp-guard.json`
 * 3. Previews the wrap diff and asks confirmation before applying (with `.bak` backup)
 */
export async function runSetupWizard(options = {}) {
  const {
    input = process.stdin,
    output = process.stderr,
    cwd = process.cwd(),
    homeDir,
    platform,
    env,
    wrapperCommand,
    wrapperArgs,
  } = options;

  const writeLine = (line = "") => {
    output.write(`${line}\n`);
  };

  const prompter = createPrompter(input, output);

  try {
    writeLine("mcp-guard setup — Interactive Onboarding Wizard");
    writeLine("================================================");
    writeLine("");

    const report = runDoctor({ homeDir, cwd, platform, env });
    if (!report.node.supported) {
      writeLine(`Warning: Node.js v${report.node.version} detected; Node.js ${report.node.required} is recommended.`);
    }

    const wrappableConfigs = report.configs.filter(
      (cfg) => cfg.valid && cfg.unwrapped.length > 0
    );

    if (report.configs.length === 0) {
      writeLine("No MCP client configs detected in standard Cursor, Claude Desktop, Claude Code, VS Code, or Windsurf paths.");
    } else {
      writeLine(
        `Detected ${report.configs.length} MCP config file(s): ${report.summary.totalUnwrapped} unguarded stdio server(s), ${report.summary.totalWrapped} already guarded, ${report.summary.totalRemote} remote.`
      );
      for (const cfg of report.configs) {
        if (!cfg.valid) {
          // Never hide a config we cannot read: the user would think it is protected.
          writeLine(`  - ${cfg.client} (${cfg.scope}): ${cfg.path} [SKIPPED: ${cfg.error}]`);
          continue;
        }
        writeLine(`  - ${cfg.client} (${cfg.scope}): ${cfg.path} [unguarded: ${cfg.unwrapped.length}]`);
      }
    }
    writeLine("");

    // Step 1: Company email domain allowlist
    const domainAnswer = await prompter.ask(
      "1/3 Company email domain(s) to keep unredacted (comma-separated, or Enter to skip): "
    );
    const allowDomains = domainAnswer
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    // Step 2: Optional starter mcp-guard.json policy
    const policyTarget = resolve(cwd, "mcp-guard.json");
    let createdPolicyPath = null;
    if (!existsSync(policyTarget)) {
      const createPolicyAnswer = await prompter.ask(
        `2/3 Create starter mcp-guard.json in ${cwd}? [y/N]: `
      );
      if (parseYesNo(createPolicyAnswer, false)) {
        const presetAnswer = await prompter.ask(
          `    Choose preset (${POLICY_PRESETS.join(", ")}) [default]: `
        );
        const chosenPreset = POLICY_PRESETS.includes(presetAnswer.trim())
          ? presetAnswer.trim()
          : "default";
        const starter = generateStarterPolicy(chosenPreset);
        if (allowDomains.length > 0) {
          starter.redaction.allowEmailDomains = allowDomains;
        }
        writeFileSync(policyTarget, `${JSON.stringify(starter, null, 2)}\n`, "utf8");
        createdPolicyPath = policyTarget;
        writeLine(`    Created ${policyTarget} (preset: ${chosenPreset})`);
      }
    } else {
      writeLine(`2/3 Existing policy found at ${policyTarget} (kept untouched).`);
    }

    // Step 3: Wrap unguarded stdio MCP configs
    const wrappedFiles = [];
    if (wrappableConfigs.length === 0) {
      writeLine("3/3 No unguarded stdio MCP servers to wrap.");
      writeLine("");
      writeLine("Setup complete! Run `mcp-guard doctor` or `mcp-guard ui` anytime.");
      return {
        allowDomains,
        createdPolicyPath,
        wrappedFiles,
        failedFiles: [],
        applied: false,
      };
    }

    const baseProxyFlags = [];
    if (allowDomains.length > 0) {
      baseProxyFlags.push("--allow-domain", allowDomains.join(","));
    }

    const hasGlobalWrappable = wrappableConfigs.some((cfg) => cfg.scope !== "project");
    if (createdPolicyPath && hasGlobalWrappable) {
      writeLine(
        `    Note: project policy ${createdPolicyPath} will only be attached to project-scoped configs (not global client configs).`
      );
    }

    const buildTransformOpts = (cfg, apply) => {
      const proxyFlags = [...baseProxyFlags];
      if (createdPolicyPath && cfg.scope === "project") {
        proxyFlags.push("--policy", createdPolicyPath);
      }
      return {
        apply,
        proxyFlags,
        ...(wrapperCommand ? { wrapperCommand } : {}),
        ...(wrapperArgs ? { wrapperArgs } : {}),
      };
    };

    writeLine("");
    writeLine("3/3 Previewing changes (secrets in env are masked):");
    const failedFiles = [];
    for (const cfg of wrappableConfigs) {
      let preview;
      try {
        preview = applyMcpConfigTransform(cfg.path, "wrap", buildTransformOpts(cfg, false));
      } catch (err) {
        failedFiles.push({ path: cfg.path, error: err?.message || String(err) });
        writeLine(`  Cannot preview ${cfg.path}: ${err?.message || err}`);
        continue;
      }
      if (preview.diff) {
        output.write(preview.diff);
      }
      if (preview.commentsPreserved === false) {
        writeLine(`  Note: ${cfg.path} has comments that could not be kept; it will be skipped (use \`mcp-guard wrap ${cfg.path} --apply --force\`).`);
      }
    }

    const confirmAnswer = await prompter.ask(
      `Apply changes to ${wrappableConfigs.length} config file(s)? (creates .bak backups) [Y/n]: `
    );
    const shouldApply = parseYesNo(confirmAnswer, true);

    if (shouldApply) {
      for (const cfg of wrappableConfigs) {
        if (failedFiles.some((f) => f.path === cfg.path)) continue;
        let res;
        try {
          res = applyMcpConfigTransform(cfg.path, "wrap", buildTransformOpts(cfg, true));
        } catch (err) {
          // Keep going: one unreadable or comment-heavy file must not leave the rest unprotected.
          failedFiles.push({ path: cfg.path, error: err?.message || String(err) });
          writeLine(`  Could not update ${cfg.path}: ${err?.message || err}`);
          continue;
        }
        if (res.applied) {
          wrappedFiles.push({ path: cfg.path, backupPath: res.backupPath, wrapped: res.wrapped });
          writeLine(`  Updated ${cfg.path} (backup: ${res.backupPath})`);
        }
      }
      if (failedFiles.length > 0) {
        writeLine(`  ${failedFiles.length} config file(s) were left unchanged; see the messages above.`);
      }
      writeLine("");
      writeLine("All set! Restart your MCP client to activate mcp-guard.");
      writeLine('Need to undo? Run "mcp-guard unwrap --auto --apply".');
    } else {
      writeLine("Skipped applying changes. Re-run anytime with `mcp-guard wrap --auto --apply`.");
    }

    return {
      allowDomains,
      createdPolicyPath,
      wrappedFiles,
      failedFiles,
      applied: shouldApply && wrappedFiles.length > 0,
    };
  } finally {
    prompter.close();
  }
}
