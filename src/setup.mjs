/**
 * Zero-dependency interactive onboarding wizard (`mcp-guard setup`).
 * Uses Node.js built-in `node:readline` and accepts injectable streams for testing.
 */
import { existsSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { resolve } from "node:path";
import { createInterface } from "node:readline";
import { runDoctor } from "./doctor.mjs";
import { applyMcpConfigTransform, formatCodeServerNote } from "./wrap.mjs";
import { POLICY_PRESETS, generateStarterPolicy } from "./policy.mjs";

/**
 * Parses a [y/n] answer. `null` means the input ended (EOF / Ctrl-D) and is always "no",
 * whatever the prompt's default: a closed stdin is never consent to change files.
 */
function parseYesNo(raw, defaultValue = true) {
  if (raw === null || raw === undefined) return false;
  const trimmed = String(raw).trim().toLowerCase();
  if (!trimmed) return defaultValue;
  return trimmed === "y" || trimmed === "yes";
}

/**
 * Creates a line prompter whose `ask()` resolves to the typed line, or `null` once the input
 * has ended. TTYs use readline's own prompt rendering; other streams queue lines so several
 * buffered lines are never dropped between questions.
 */
function createPrompter(input, output) {
  const isTty = Boolean(input.isTTY);
  const rl = createInterface({ input, output, terminal: isTty });
  let closed = false;
  const waiters = [];
  const queue = [];

  rl.on("close", () => {
    closed = true;
    while (waiters.length > 0) {
      waiters.shift()(null);
    }
  });

  if (isTty) {
    return {
      ask(prompt) {
        if (closed) return Promise.resolve(null);
        return new Promise((resolveLine) => {
          let settled = false;
          const settle = (value) => {
            if (settled) return;
            settled = true;
            resolveLine(value);
          };
          waiters.push(settle);
          rl.question(prompt, (answer) => {
            const idx = waiters.indexOf(settle);
            if (idx !== -1) waiters.splice(idx, 1);
            settle(answer);
          });
        });
      },
      close: () => rl.close(),
    };
  }

  rl.on("line", (line) => {
    const next = waiters.shift();
    if (next) next(line);
    else queue.push(line);
  });

  return {
    ask(prompt) {
      output.write(prompt);
      if (queue.length > 0) return Promise.resolve(queue.shift());
      if (closed) {
        output.write("\n");
        return Promise.resolve(null);
      }
      return new Promise((resolveLine) => {
        waiters.push(resolveLine);
      });
    },
    close() {
      rl.close();
    },
  };
}

/** A prompter for `assumeYes` runs: never reads input, never prints a question. */
function createNonInteractivePrompter() {
  return { ask: () => Promise.resolve(null), close: () => {} };
}

/**
 * Runs the interactive 3-step `mcp-guard setup` wizard:
 * 1. Scans installed MCP client configs (via `runDoctor`)
 * 2. Prompts for optional allowlisted company email domain(s) & starter `mcp-guard.json`
 * 3. Previews the wrap diff and asks confirmation before applying (with `.bak` backup)
 *
 * Consent rules: without a TTY (or `interactive: true`) the wizard refuses to start unless
 * `assumeYes` is set, so a closed or piped stdin can never apply changes. End of input at any
 * prompt counts as "no". With `assumeYes` nothing is asked: no domains are allowlisted, no
 * policy file is created, and the wrap is applied (with `.bak` backups).
 *
 * @throws {Error} with `code === "SETUP_NOT_INTERACTIVE"` when not interactive and not `assumeYes`.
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
    assumeYes = false,
    interactive = Boolean(input?.isTTY),
    keepPii = false,
  } = options;

  if (!interactive && !assumeYes) {
    const err = new Error(
      "setup is interactive and stdin is not a terminal, so nothing was changed. " +
        "Run it in a terminal, pass --yes to apply the defaults without prompts, " +
        "or use `mcp-guard wrap --auto --dry-run` / `--apply`."
    );
    err.code = "SETUP_NOT_INTERACTIVE";
    throw err;
  }

  const writeLine = (line = "") => {
    output.write(`${line}\n`);
  };

  const prompter = assumeYes ? createNonInteractivePrompter() : createPrompter(input, output);
  let inputEnded = false;
  const ask = async (prompt) => {
    const answer = await prompter.ask(prompt);
    if (answer === null) inputEnded = true;
    return answer;
  };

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
    let domainAnswer = "";
    if (assumeYes) {
      writeLine("1/3 Company email domains: none (--yes; pass them later with `wrap --allow-domain`).");
    } else {
      domainAnswer =
        (await ask(
          "1/3 Company email domain(s) to keep unredacted (comma-separated, or Enter to skip): "
        )) ?? "";
    }
    const allowDomains = domainAnswer
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

    // Step 2: Optional starter mcp-guard.json policy
    const policyTarget = resolve(cwd, "mcp-guard.json");
    let createdPolicyPath = null;
    if (existsSync(policyTarget)) {
      writeLine(`2/3 Existing policy found at ${policyTarget} (kept untouched).`);
    } else if (assumeYes) {
      writeLine("2/3 Starter mcp-guard.json: skipped (--yes; create one later with `mcp-guard init`).");
    } else {
      const createPolicyAnswer = await ask(
        `2/3 Create starter mcp-guard.json in ${cwd}? [y/N]: `
      );
      if (parseYesNo(createPolicyAnswer, false)) {
        const presetAnswer =
          (await ask(`    Choose preset (${POLICY_PRESETS.join(", ")}) [default]: `)) ?? "";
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
        // Symlinked configs may only lead into the project (project configs) or the home folder.
        linkRoots: cfg.scope === "project" ? [cwd, homeDir ?? homedir()] : [homeDir ?? homedir()],
        // Same default as `wrap`: file/code servers get --default-no-pii unless --keep-pii.
        codeServerNoPii: !keepPii,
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
      const note = formatCodeServerNote(preview.noPiiDefaulted, "`mcp-guard setup --keep-pii`");
      if (note) writeLine(`  ${note}`);
    }

    let shouldApply;
    if (assumeYes) {
      writeLine(`Applying changes to ${wrappableConfigs.length} config file(s) (--yes; creates .bak backups).`);
      shouldApply = true;
    } else {
      const confirmAnswer = await ask(
        `Apply changes to ${wrappableConfigs.length} config file(s)? (creates .bak backups) [Y/n]: `
      );
      shouldApply = parseYesNo(confirmAnswer, true);
    }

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
    }

    writeLine("");
    if (failedFiles.length > 0) {
      writeLine(`${failedFiles.length} config file(s) were left unchanged; see the messages above.`);
    }
    if (wrappedFiles.length > 0) {
      writeLine("All set! Restart your MCP client to activate mcp-guard.");
      writeLine('Need to undo? Run "mcp-guard unwrap --auto --apply".');
    } else {
      if (inputEnded) {
        writeLine("Input ended before an answer was given, so it was treated as No.");
      }
      // Say why nothing changed: a refusal, failures, or genuinely nothing to do.
      writeLine(
        !shouldApply
          ? "No changes were made to your MCP configs. Re-run `mcp-guard setup`, or apply with `mcp-guard wrap --auto --apply`."
          : failedFiles.length > 0
            ? "No changes were made to your MCP configs: every file that needed wrapping failed (see above)."
            : "No changes were made to your MCP configs (nothing needed wrapping)."
      );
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
