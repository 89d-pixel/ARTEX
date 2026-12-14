// Turns an Environment Doctor report into shell text the operator can paste.
// Pure functions (no React) so the exact output is easy to test and reuse.
//
// macOS / Linux get a bash script; Windows gets a .cmd batch file rather than
// PowerShell because the server-side guides use cmd syntax (%USERPROFILE%,
// `a && b`), which Windows PowerShell 5.1 does not understand.

import type { DoctorCheckResult, DoctorReport, RevlabHostOS } from "./types";

export type ScriptDialect = "bash" | "cmd";

export function scriptDialect(os: RevlabHostOS): ScriptDialect {
  return os === "windows" ? "cmd" : "bash";
}

export function scriptFileName(os: RevlabHostOS): string {
  return os === "windows" ? "revlab-install-missing.cmd" : "revlab-install-missing.sh";
}

/** Splits "NAME=value" (value may itself contain "="); a bare "NAME" has no suggested value. */
export function parseEnvVar(entry: string): { name: string; value?: string } {
  const i = entry.indexOf("=");
  if (i <= 0) return { name: entry.trim() };
  return { name: entry.slice(0, i).trim(), value: entry.slice(i + 1) };
}

/**
 * ARTEX_* variables configure the ARTEX server container (docker-compose), not the
 * device host the script runs on; exporting them there silently does nothing.
 */
export function isServerEnvVar(entry: string): boolean {
  return parseEnvVar(entry).name.startsWith("ARTEX_");
}

/** Server-side variables as plain KEY=value lines for the ARTEX .env file. */
export function serverEnvLine(entry: string): string {
  const { name, value } = parseEnvVar(entry);
  return value === undefined ? `${name}=<value>` : `${name}=${value}`;
}

/**
 * Some guides append a comment after an operator ("apt-get install x && # or ...").
 * Bash keeps the `&&` list open across the newline, so the next script line becomes
 * its right-hand side, or the script ends with "unexpected end of file". Turning the
 * dangling operator into a plain trailing comment keeps the command self-contained.
 */
export function normalizeCommand(cmd: string, dialect: ScriptDialect): string {
  const trimmed = cmd.trim();
  if (dialect !== "bash") return trimmed;
  const m = /^(.*?)\s*(?:&&|\|\||;)\s*(#.*)$/.exec(trimmed);
  return m ? `${m[1].trim()}  ${m[2]}` : trimmed;
}

/**
 * One env var as a line in the target shell. Values stay unexpanded on purpose:
 * "$HOME/..." and "%LOCALAPPDATA%\\..." must resolve on the operator's machine.
 * A bare NAME is emitted commented out, since only the operator knows the path.
 */
export function envVarLine(entry: string, dialect: ScriptDialect): string {
  const { name, value } = parseEnvVar(entry);
  if (dialect === "cmd") {
    // setx persists for the user (new terminals); `set` makes it visible to this script too.
    if (value === undefined) return `REM setx ${name} "<path on this machine>"`;
    const v = value.replaceAll('"', "");
    return `set "${name}=${v}" & setx ${name} "${v}"`;
  }
  if (value === undefined) return `# export ${name}="<path on this machine>"`;
  // Double quotes keep $HOME expandable; escape the characters that would end or
  // re-interpret the string.
  const v = value.replace(/(["`\\])/g, "\\$1");
  return `export ${name}="${v}"`;
}

function comment(dialect: ScriptDialect, text: string): string {
  return dialect === "cmd" ? `REM ${text}` : `# ${text}`;
}

function echo(dialect: ScriptDialect, text: string): string {
  // cmd treats & | < > ^ as operators even after echo ("macOS & iOS" would run "iOS").
  if (dialect === "cmd") return `echo ==^> ${text.replace(/([&|<>^])/g, "^$1").replace(/%/g, "%%")}`;
  return `echo "==> ${text.replace(/(["`\\$])/g, "\\$1")}"`;
}

// Missing items worth putting in the script: anything not OK that has either a
// command or env vars. Optional-tier items (licensed IDA, heavy sandboxes) are
// included but commented out so running the script never pulls them silently.
export function scriptableChecks(report: DoctorReport): DoctorCheckResult[] {
  return report.checks.filter(
    (c) => isMissing(c) && (!!c.guide.command?.trim() || (c.guide.env_vars ?? []).some((e) => !isServerEnvVar(e))),
  );
}

function isMissing(c: DoctorCheckResult): boolean {
  return c.status === "missing" || c.status === "optional_missing";
}

// Missing items that are fixed on the ARTEX server only (e.g. the :8788 CA); they
// are listed as comments so the operator knows, without anything running locally.
export function serverOnlyChecks(report: DoctorReport): DoctorCheckResult[] {
  const local = new Set(scriptableChecks(report).map((c) => c.id));
  return report.checks.filter((c) => isMissing(c) && !local.has(c.id) && (c.guide.env_vars ?? []).some(isServerEnvVar));
}

export function buildInstallScript(report: DoctorReport, opts?: { generatedAt?: Date }): string {
  const dialect = scriptDialect(report.os);
  const checks = scriptableChecks(report);
  const who = report.host_name || report.host_id || `${report.os} template`;
  const when = (opts?.generatedAt ?? new Date()).toISOString();
  const out: string[] = [];

  if (dialect === "cmd") {
    out.push("@echo off", "setlocal");
  } else {
    out.push("#!/usr/bin/env bash", "# Not `set -e`: one failed install should not block the rest.", "set -u");
  }
  out.push(
    comment(dialect, `RevLab Environment Doctor: missing dependencies for ${who} (${report.os})`),
    comment(dialect, `Generated ${when}. Readiness ${report.score_percent}% before running.`),
    comment(dialect, "Run docker compose lines from the ARTEX repo root. Optional items are commented out."),
    "",
  );

  const serverOnly = serverOnlyChecks(report);
  const serverSection = serverOnly.flatMap((c) => [
    comment(dialect, `[${c.tier}] ${c.name}: set on the ARTEX server (.env), not this machine`),
    ...(c.guide.env_vars ?? []).filter(isServerEnvVar).map((e) => comment(dialect, `  ${serverEnvLine(e)}`)),
    ...(c.guide.notes ? [comment(dialect, `  Note: ${c.guide.notes}`)] : []),
  ]);

  if (checks.length === 0) {
    out.push(comment(dialect, "Nothing to install on this machine."));
    if (serverSection.length) out.push("", ...serverSection);
    return `${out.join("\n")}\n`;
  }

  const isComment = (line: string) => (dialect === "cmd" ? line.startsWith("REM ") : line.startsWith("#"));
  const verify: string[] = [];
  for (const c of checks) {
    const optional = c.tier === "optional";
    const body: string[] = [];
    if (c.guide.command?.trim()) body.push(normalizeCommand(c.guide.command, dialect));
    const envs = c.guide.env_vars ?? [];
    for (const env of envs.filter((e) => !isServerEnvVar(e))) body.push(envVarLine(env, dialect));
    const serverEnvs = envs.filter(isServerEnvVar);

    out.push(comment(dialect, `[${c.tier}] ${c.name}`));
    if (c.impact_missing) out.push(comment(dialect, `Without it: ${c.impact_missing}`));
    if (c.guide.notes) out.push(comment(dialect, `Note: ${c.guide.notes}`));
    if (serverEnvs.length) {
      out.push(comment(dialect, "On the ARTEX server (.env), not this machine:"));
      out.push(...serverEnvs.map((e) => comment(dialect, `  ${serverEnvLine(e)}`)));
    }
    if (optional) {
      out.push(comment(dialect, "Optional: uncomment to install."));
      out.push(...body.map((line) => (isComment(line) ? line : comment(dialect, line))));
    } else {
      out.push(echo(dialect, c.name), ...body);
    }
    if (c.guide.verify_cmd?.trim()) verify.push(c.guide.verify_cmd.trim());
    out.push("");
  }

  if (serverSection.length) out.push(...serverSection, "");
  if (verify.length) {
    out.push(comment(dialect, "Verify in a new terminal (so PATH / env changes apply):"));
    out.push(...verify.map((v) => comment(dialect, `  ${v}`)));
  }
  if (dialect === "bash") {
    out.push("", comment(dialect, "Persist the export lines above in ~/.zshrc (macOS) or ~/.bashrc (Linux)."));
  }
  return `${out.join("\n")}\n`;
}
