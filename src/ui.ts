import type { Finding, ScanResult, Severity } from "./types.ts";
import {
  SEVERITY_LABEL,
  STATUS_LABEL,
  TOOL_NAME,
  TOOL_VERSION,
  formatDateFr,
  formatDuration,
  sanitizeText,
  truncate,
} from "./util.ts";
import { countByStatus, countIssuesBySeverity } from "./scoring.ts";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  magenta: "\x1b[35m",
  cyan: "\x1b[36m",
  gray: "\x1b[90m",
  white: "\x1b[97m",
  brightRed: "\x1b[91m",
  brightYellow: "\x1b[93m",
  brightGreen: "\x1b[92m",
  brightCyan: "\x1b[96m",
};

export interface UiOptions {
  color?: boolean;
  width?: number;
}

export function colorEnabled(stream: NodeJS.WriteStream = process.stdout): boolean {
  if (process.env.NO_COLOR) return false;
  if (process.env.FORCE_COLOR && process.env.FORCE_COLOR !== "0") return true;
  if (process.env.TERM === "dumb") return false;
  return Boolean(stream.isTTY);
}

export function paint(text: string, codes: string[], enabled: boolean): string {
  if (!enabled || codes.length === 0) return text;
  return `${codes.join("")}${text}${ANSI.reset}`;
}

function severityColor(sev: Severity): string {
  switch (sev) {
    case "critical":
      return ANSI.brightRed;
    case "high":
      return ANSI.red;
    case "medium":
      return ANSI.brightYellow;
    case "low":
      return ANSI.blue;
    case "info":
      return ANSI.gray;
  }
}

function statusColor(status: Finding["status"]): string {
  switch (status) {
    case "fail":
      return ANSI.red;
    case "warn":
      return ANSI.yellow;
    case "pass":
      return ANSI.green;
    case "unknown":
      return ANSI.cyan;
    case "info":
      return ANSI.gray;
  }
}

export function wrapText(text: string, width: number, indent = ""): string {
  const max = Math.max(30, width - indent.length);
  const words = sanitizeText(text, 5000).split(/\s+/).filter(Boolean);
  if (words.length === 0) return "";
  const lines: string[] = [];
  let current = "";
  for (const word of words) {
    if (!current) {
      current = word;
    } else if (current.length + 1 + word.length <= max) {
      current += ` ${word}`;
    } else {
      lines.push(indent + current);
      current = word;
    }
  }
  if (current) lines.push(indent + current);
  return lines.join("\n");
}

function statusIcon(status: Finding["status"]): string {
  switch (status) {
    case "fail":
      return "✖";
    case "warn":
      return "▲";
    case "pass":
      return "✔";
    case "unknown":
      return "?";
    case "info":
      return "ℹ";
  }
}

function scoreBar(score: number, enabled: boolean, width = 20): string {
  const filled = Math.round((Math.max(0, Math.min(100, score)) / 100) * width);
  const bar = "█".repeat(filled) + "░".repeat(width - filled);
  const color = score >= 75 ? ANSI.green : score >= 60 ? ANSI.yellow : score >= 40 ? ANSI.red : ANSI.brightRed;
  return paint(bar, [color], enabled);
}

export function banner(color: boolean): string {
  const title = paint(`${TOOL_NAME} ${TOOL_VERSION}`, [ANSI.bold, ANSI.brightCyan], color);
  const sub = paint("Audit de sécurité local et web · non intrusif · assisté par IA", [ANSI.dim], color);
  return `\n  ${title}\n  ${sub}\n`;
}

export function formatProgressLine(message: string, color: boolean): string {
  return `${paint("→", [ANSI.cyan], color)} ${message}`;
}

export function formatErrorLine(message: string, color: boolean): string {
  return `${paint("✖", [ANSI.red], color)} ${message}`;
}

export function formatWarnLine(message: string, color: boolean): string {
  return `${paint("⚠", [ANSI.yellow], color)} ${message}`;
}

export function formatSuccessLine(message: string, color: boolean): string {
  return `${paint("✔", [ANSI.green], color)} ${message}`;
}

function renderFindingTerminal(f: Finding, opts: UiOptions): string {
  const color = opts.color ?? false;
  const width = opts.width ?? 96;
  const lines: string[] = [];
  const status = paint(`${statusIcon(f.status)} [${STATUS_LABEL[f.status]}]`, [statusColor(f.status), ANSI.bold], color);
  const sev = paint(`[${SEVERITY_LABEL[f.severity]}]`, [severityColor(f.severity), ANSI.bold], color);
  lines.push(`${status} ${sev} ${paint(sanitizeText(f.title, 160), [ANSI.bold], color)}`);
  if (f.origin === "ai") {
    lines.push(
      `    ${paint(`Découvert par l'IA${f.source ? ` (sonde ${f.source})` : ""}${f.confidence ? ` · confiance ${f.confidence === "high" ? "élevée" : "moyenne"}` : ""}`, [ANSI.magenta], color)}`,
    );
  }
  const detail = truncate(sanitizeText(f.detail, 900), 900);
  lines.push(wrapText(detail, width, "    "));
  if (f.recommendation) {
    const rec = truncate(sanitizeText(f.recommendation, 600), 600);
    const label = paint("→ Recommandation : ", [ANSI.cyan], color);
    const wrapped = wrapText(rec, width - 4, "      ").replace(/^\s+/, "");
    lines.push(`    ${label}${wrapped}`);
  }
  return lines.join("\n");
}

export function renderTerminal(result: ScanResult, opts: UiOptions = {}): string {
  const color = opts.color ?? false;
  const width = opts.width ?? 96;
  const statusCounts = countByStatus(result.findings);
  const sevCounts = countIssuesBySeverity(result.findings);
  const lines: string[] = [];

  lines.push("");
  const typeHint = result.targetType === "website" ? " (Site web)" : "";
  lines.push(
    `${paint("Cible :", [ANSI.bold], color)} ${paint(sanitizeText(result.target, 200), [ANSI.bold, ANSI.brightCyan], color)}${paint(typeHint, [ANSI.dim], color)}`,
  );
  lines.push(
    `${paint("Date :", [ANSI.dim], color)} ${formatDateFr(result.startedAt)}   ${paint("Durée :", [ANSI.dim], color)} ${formatDuration(result.durationMs)}`,
  );
  lines.push("");

  const scoreColor =
    result.score >= 75 ? ANSI.green : result.score >= 60 ? ANSI.yellow : result.score >= 40 ? ANSI.red : ANSI.brightRed;
  lines.push(
    `  ${paint("Score", [ANSI.bold], color)}  ${paint(`${result.score}/100`, [scoreColor, ANSI.bold], color)}  ${scoreBar(result.score, color)}  ${paint(`Note ${result.grade}`, [ANSI.bold], color)} — ${paint(`Risque ${result.riskLabel}`, [scoreColor, ANSI.bold], color)}`,
  );
  lines.push(
    `  ${paint(`${statusCounts.fail} à corriger`, [statusCounts.fail > 0 ? ANSI.red : ANSI.gray], color)} · ${paint(`${statusCounts.warn} à surveiller`, [statusCounts.warn > 0 ? ANSI.yellow : ANSI.gray], color)} · ${paint(`${statusCounts.unknown} non vérifiés`, [ANSI.cyan], color)} · ${paint(`${statusCounts.pass} conformes`, [ANSI.green], color)} · ${paint(`${statusCounts.info} infos`, [ANSI.gray], color)}`,
  );
  if (sevCounts.critical + sevCounts.high + sevCounts.medium + sevCounts.low > 0) {
    lines.push(
      paint(
        `  Sévérités : critique ${sevCounts.critical} · élevée ${sevCounts.high} · moyenne ${sevCounts.medium} · faible ${sevCounts.low}`,
        [ANSI.dim],
        color,
      ),
    );
  }
  lines.push("");

  if (result.ai) {
    const ai = result.ai;
    lines.push(
      paint(`── Synthèse IA (${ai.provider} · ${ai.model}) ${"─".repeat(Math.max(4, width - 32 - ai.provider.length - ai.model.length))}`, [ANSI.bold, ANSI.cyan], color),
    );
    if (ai.enquete) {
      const count = ai.enquete.nouveaux_constats;
      lines.push(
        paint(
          `  Enquête active : ${ai.enquete.mode === "tools" ? "sondes guidées par l'IA" : "outils indisponibles"} · ${ai.enquete.sondes_executees} sonde(s) · ${count} nouveau(x) constat(s) validé(s)`,
          [ANSI.dim],
          color,
        ),
      );
    }
    if (ai.resume) {
      lines.push(wrapText(ai.resume, width, "  "));
    }
    if (ai.actions_prioritaires.length > 0) {
      lines.push("");
      lines.push(paint("  Actions prioritaires :", [ANSI.bold], color));
      ai.actions_prioritaires.slice(0, 5).forEach((a, i) => {
        const wrapped = wrapText(a, width, "     ");
        lines.push(`  ${i + 1}. ${wrapped.replace(/^\s+/, "")}`);
      });
      if (ai.actions_prioritaires.length > 5) {
        lines.push(paint(`     … et ${ai.actions_prioritaires.length - 5} autre(s) dans le rapport complet.`, [ANSI.dim], color));
      }
    }
    if (ai.scenarios.length > 0 || ai.verifications_manuelles.length > 0) {
      lines.push(
        paint(
          `  ${ai.scenarios.length} scénario(s) d'attaque et ${ai.verifications_manuelles.length} vérification(s) manuelle(s) détaillés dans le rapport.`,
          [ANSI.dim],
          color,
        ),
      );
    }
    lines.push("");
  } else if (result.aiSkipped) {
    lines.push(paint("  Analyse IA ignorée.", [ANSI.dim], color));
    if (result.aiError) lines.push(paint(`  ${result.aiError}`, [ANSI.dim], color));
    lines.push("");
  } else if (result.aiError) {
    lines.push(paint(formatWarnLine(`Analyse IA indisponible : ${result.aiError}`, color), [ANSI.yellow], color));
    lines.push("");
  }

  const issues = result.findings.filter((f) => f.status === "fail" || f.status === "warn");
  const unknowns = result.findings.filter((f) => f.status === "unknown");
  const passed = result.findings.filter((f) => f.status === "pass" || f.status === "info");

  if (issues.length > 0) {
    lines.push(paint(`── Constats à traiter (${issues.length}) ${"─".repeat(Math.max(4, width - 28))}`, [ANSI.bold, ANSI.red], color));
    for (const f of issues) {
      lines.push(renderFindingTerminal(f, opts));
      lines.push("");
    }
  } else {
    lines.push(
      paint(
        "── Aucun problème détecté par les contrôles automatiques" +
          (statusCounts.unknown > 0 ? " (des points restent non vérifiés)." : "."),
        [ANSI.green, ANSI.bold],
        color,
      ),
    );
    lines.push("");
  }

  if (unknowns.length > 0) {
    lines.push(paint(`── Points non vérifiés (${unknowns.length}) ${"─".repeat(Math.max(4, width - 27))}`, [ANSI.bold, ANSI.cyan], color));
    for (const f of unknowns) {
      lines.push(renderFindingTerminal(f, opts));
      lines.push("");
    }
  }

  if (passed.length > 0) {
    lines.push(paint(`── Contrôles conformes et informations (${passed.length})`, [ANSI.bold, ANSI.green], color));
    for (const f of passed) {
      lines.push(`  ${paint(statusIcon(f.status), [statusColor(f.status)], color)} ${sanitizeText(f.title, 140)}`);
    }
    lines.push("");
  }

  const coverageIssues = result.coverage.filter((c) => c.status === "issues");
  const coverageManual = result.coverage.filter((c) => c.status === "manual" || c.status === "partial");
  const coverageProtected = result.coverage.filter((c) => c.status === "protected");
  lines.push(paint("── Couverture des cyberattaques classiques", [ANSI.bold], color));
  lines.push(
    `  ${paint(`${coverageProtected.length} protégée(s)`, [ANSI.green], color)} · ${paint(`${coverageIssues.length} à corriger`, [ANSI.red], color)} · ${paint(`${coverageManual.length} à vérifier manuellement`, [ANSI.yellow], color)}`,
  );
  for (const c of coverageIssues) {
    lines.push(`  ${paint("✖", [ANSI.red], color)} ${sanitizeText(c.name, 140)}`);
  }
  if (coverageManual.length > 0) {
    lines.push(
      `  ${paint("À vérifier manuellement :", [ANSI.dim], color)} ${coverageManual.map((c) => sanitizeText(c.name, 120)).join(" ; ")}`,
    );
  }
  lines.push("");
  return lines.join("\n");
}
