import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { evaluateOrmHookCommand, type RowLatchPolicy, type SchemaCatalog } from "@rowlatch/core";

export type SupportedHarness = "claude" | "codex" | "opencode";

export interface HookInstallResult {
  harness: SupportedHarness;
  filesWritten: string[];
  message: string;
}

/**
 * Installs deterministic PreToolUse ORM/CLI database airlock hooks for
 * Claude Code, Codex CLI, or OpenCode without overwriting existing user configs.
 */
export function installAgentHook(projectDir: string, harness: SupportedHarness): HookInstallResult {
  const root = resolve(projectDir);
  const filesWritten: string[] = [];

  if (harness === "claude") {
    const claudeDir = join(root, ".claude");
    const settingsPath = join(claudeDir, "settings.json");
    mkdirSync(claudeDir, { recursive: true });

    let existing: Record<string, unknown> = {};
    if (existsSync(settingsPath)) {
      existing = JSON.parse(readFileSync(settingsPath, "utf8")) as Record<string, unknown>;
    }
    const hooks = (existing.hooks as Record<string, unknown> | undefined) ?? {};
    const preToolUse = Array.isArray(hooks.PreToolUse) ? [...(hooks.PreToolUse as unknown[])] : [];

    const hookEntry = {
      matcher: "Bash",
      hooks: [
        {
          type: "command",
          command: "rowlatch hook check --stdin",
        },
      ],
    };

    const alreadyPresent = preToolUse.some((h) => JSON.stringify(h).includes("rowlatch hook check"));
    if (!alreadyPresent) {
      preToolUse.push(hookEntry);
    }

    const updated = {
      ...existing,
      hooks: {
        ...hooks,
        PreToolUse: preToolUse,
      },
    };
    writeFileSync(settingsPath, JSON.stringify(updated, null, 2) + "\n", "utf8");
    filesWritten.push(settingsPath);
    return {
      harness,
      filesWritten,
      message: `Installed Claude Code PreToolUse Bash airlock hook in ${settingsPath}.`,
    };
  }

  const rlDir = join(root, ".rowlatch");
  mkdirSync(rlDir, { recursive: true });

  if (harness === "codex") {
    const wrapperPath = join(rlDir, "codex-pretool-airlock.sh");
    const script = `#!/usr/bin/env bash
set -euo pipefail
# RowLatch Codex PreToolUse Database Airlock Wrapper (fail-closed exit 2)
exec rowlatch hook check --cmd "$*"
`;
    writeFileSync(wrapperPath, script, { flag: existsSync(wrapperPath) ? "w" : "wx", mode: 0o755 });
    try {
      chmodSync(wrapperPath, 0o755);
    } catch {
      // ignore
    }
    filesWritten.push(wrapperPath);
    return {
      harness,
      filesWritten,
      message: `Installed Codex CLI airlock wrapper in ${wrapperPath}.`,
    };
  }

  // OpenCode hook manifest
  const openCodePath = join(rlDir, "opencode-hook.json");
  const manifest = {
    name: "rowlatch-db-airlock",
    event: "PreToolUse",
    tool: "bash",
    command: ["rowlatch", "hook", "check", "--stdin"],
    failClosedExitCode: 2,
  };
  writeFileSync(openCodePath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  filesWritten.push(openCodePath);
  return {
    harness,
    filesWritten,
    message: `Installed OpenCode PreToolUse manifest in ${openCodePath}.`,
  };
}

/**
 * Parses Claude Code / OpenCode PreToolUse JSON payload from stdin OR raw CLI command string
 * and returns a fail-closed decision (exit 2 = block/hold, exit 0 = allow).
 */
export function evaluateHookInput(
  rawInput: string,
  options: { catalog?: SchemaCatalog; policy?: Partial<RowLatchPolicy> } = {}
): { exitCode: 0 | 2; decision: ReturnType<typeof evaluateOrmHookCommand> } {
  let command = rawInput.trim();
  if (command.startsWith("{")) {
    try {
      const parsed = JSON.parse(command) as {
        tool_name?: string;
        tool_input?: { command?: string };
        input?: { command?: string };
        command?: string;
      };
      const extracted = parsed.tool_input?.command ?? parsed.input?.command ?? parsed.command;
      if (typeof extracted === "string") {
        command = extracted;
      } else {
        // Non-bash tool call (e.g. Read/Write) -> allow
        return {
          exitCode: 0,
          decision: evaluateOrmHookCommand("", options),
        };
      }
    } catch {
      // Malformed JSON -> fail-closed!
      return {
        exitCode: 2,
        decision: {
          verdict: "BLOCK",
          exitCode: 2,
          riskScore: 100,
          command: rawInput,
          tool: "hook",
          findings: [
            {
              ruleId: "RL-HOOK-000",
              code: "MALFORMED_HOOK_PAYLOAD",
              severity: "critical",
              message: "Malformed JSON hook payload rejected fail-closed.",
              remediation: "Ensure PreToolUse pipes valid JSON to `rowlatch hook check --stdin`.",
            },
          ],
          reason: "Malformed JSON hook payload rejected fail-closed.",
        },
      };
    }
  }

  const decision = evaluateOrmHookCommand(command, options);
  return { exitCode: decision.exitCode, decision };
}
