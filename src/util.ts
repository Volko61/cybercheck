import type { Finding, FindingStatus, Severity } from "./types.ts";

export const TOOL_NAME = "CyberCheck";
export const TOOL_VERSION = "1.1.0";

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

export const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 30,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
};

export const STATUS_WEIGHT_FACTOR: Record<FindingStatus, number> = {
  fail: 1,
  warn: 0.6,
  pass: 0,
  unknown: 0,
  info: 0,
};

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critique",
  high: "Élevé",
  medium: "Moyen",
  low: "Faible",
  info: "Info",
};

export const STATUS_LABEL: Record<FindingStatus, string> = {
  fail: "Échec",
  warn: "À surveiller",
  pass: "Conforme",
  unknown: "Non vérifié",
  info: "Information",
};

export function severityRank(severity: Severity): number {
  return SEVERITY_RANK[severity];
}

export function worstSeverity(severities: Severity[]): Severity | undefined {
  let worst: Severity | undefined;
  for (const s of severities) {
    if (!worst || severityRank(s) > severityRank(worst)) worst = s;
  }
  return worst;
}

export function isIssue(finding: Finding): boolean {
  return finding.status === "fail" || finding.status === "warn";
}

export function sortFindings(findings: Finding[]): Finding[] {
  const statusOrder: Record<FindingStatus, number> = {
    fail: 0,
    warn: 1,
    unknown: 2,
    info: 3,
    pass: 4,
  };
  return [...findings].sort((a, b) => {
    const sa = statusOrder[a.status] - statusOrder[b.status];
    if (sa !== 0) return sa;
    const sev = severityRank(b.severity) - severityRank(a.severity);
    if (sev !== 0) return sev;
    return a.title.localeCompare(b.title, "fr");
  });
}

export function slugify(input: string): string {
  return (
    input
      .toLowerCase()
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .replace(/^https?:\/\//, "")
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48) || "cible"
  );
}

/** Removes control characters and clips untrusted text before display or sending to the LLM. */
export function sanitizeText(input: unknown, maxLength = 500): string {
  if (input === null || input === undefined) return "";
  let s = typeof input === "string" ? input : String(input);
  s = s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, " ");
  s = s.replace(/\s+/g, " ").trim();
  if (s.length > maxLength) s = s.slice(0, maxLength - 1) + "…";
  return s;
}

export function truncate(input: string, maxLength: number): string {
  if (maxLength <= 1) return input.slice(0, Math.max(0, maxLength));
  return input.length > maxLength ? input.slice(0, maxLength - 1) + "…" : input;
}

export function escapeHtml(input: unknown): string {
  return String(input ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function escapeMarkdownCell(input: unknown): string {
  return sanitizeText(input, 300).replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

export function escapeMarkdownText(input: unknown): string {
  return String(input ?? "").replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, " ");
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function formatDateFr(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  try {
    return new Intl.DateTimeFormat("fr-FR", {
      dateStyle: "long",
      timeStyle: "medium",
    }).format(d);
  } catch {
    return d.toISOString();
  }
}

export function formatDuration(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const min = Math.floor(ms / 60_000);
  const sec = Math.round((ms % 60_000) / 1000);
  return `${min} min ${sec} s`;
}

export function timestampForFile(date = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function stripBrackets(hostname: string): string {
  return hostname.replace(/^\[/, "").replace(/\]$/, "");
}

export function isIpAddress(host: string): boolean {
  const h = stripBrackets(host);
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(h) || h.includes(":");
}

export function unique<T>(items: T[]): T[] {
  return [...new Set(items)];
}

/** Extracts the first JSON object from an LLM answer, tolerating code fences and prose. */
export function extractJsonObject(text: string): Record<string, unknown> | null {
  const cleaned = text.trim().replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/i, "").trim();
  try {
    const parsed = JSON.parse(cleaned);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Fall through to brace scanning.
  }
  const start = cleaned.indexOf("{");
  if (start === -1) return null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let i = start; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (inString) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) {
        try {
          const parsed = JSON.parse(cleaned.slice(start, i + 1));
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
            return parsed as Record<string, unknown>;
          }
        } catch {
          return null;
        }
      }
    }
  }
  return null;
}

/** Masks a secret value entirely, only keeping its length for reference. */
export function redactSecret(value: string): string {
  const v = value.trim();
  if (!v) return "***";
  return `[secret masqué, ${v.length} caractères]`;
}

/**
 * Redacts secrets, credentials, e-mails and user-specific home paths from a text
 * before it is logged, stored in a report, or sent to the AI provider.
 */
export function redactSensitiveText(value: string): string {
  let s = value;
  // Complete PEM blocks first.
  s = s.replace(
    /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    "[clé privée masquée]",
  );
  s = s.replace(/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g, "[clé privée masquée]");
  // Common secret/token shapes.
  s = s.replace(/\b(?:sk|rk|pk)-[A-Za-z0-9_-]{8,}\b/g, "[secret masqué]");
  s = s.replace(/\bsk_live_[0-9a-zA-Z]{10,}\b/g, "[secret masqué]");
  s = s.replace(/\bgh[pousr]_[A-Za-z0-9_]{10,}\b/g, "[secret masqué]");
  s = s.replace(/\bAKIA[0-9A-Z]{16}\b/g, "[secret masqué]");
  s = s.replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/g, "[jeton masqué]");
  s = s.replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "[secret masqué]");
  s = s.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, "[secret masqué]");
  // URL credentials (https://user:password@host).
  s = s.replace(/(https?:\/\/)[^\s/@:]+:[^\s/@]+@/gi, "$1[identifiants masqués]@");
  // Generic KEY=value / password: value assignments.
  s = s.replace(
    /((?:[A-Za-z0-9_.-]*(?:pass(?:word|wd)?|secret|token|api[_-]?key|private[_-]?key|credential|authorization|bearer)[A-Za-z0-9_.-]*)\s*["']?\s*[:=]\s*)["']?[^\s"'<>,;]{4,}/gi,
    "$1[secret masqué]",
  );
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [jeton masqué]");
  s = s.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, "[e-mail masqué]");
  // User-specific home directory paths.
  s = s.replace(/\/(?:home|Users)\/[^/\s"'<>\\]+/g, "/[utilisateur masqué]");
  s = s.replace(/[A-Za-z]:\\Users\\[^\\\s"'<>]+/gi, "C:\\[utilisateur masqué]");
  return s;
}

export function parseJsonLoose<T = unknown>(text: string): T | null {
  const trimmed = text.trim().replace(/^\uFEFF/, "");
  if (!trimmed) return null;
  try {
    return JSON.parse(trimmed) as T;
  } catch {
    const startObj = trimmed.indexOf("{");
    const startArr = trimmed.indexOf("[");
    const candidates = [startObj, startArr].filter((n) => n >= 0).sort((a, b) => a - b);
    for (const start of candidates) {
      const end = trimmed.lastIndexOf(trimmed[start] === "{" ? "}" : "]");
      if (end > start) {
        try {
          return JSON.parse(trimmed.slice(start, end + 1)) as T;
        } catch {
          // try next
        }
      }
    }
    return null;
  }
}

export function asArray<T>(value: T | T[] | null | undefined): T[] {
  if (value === null || value === undefined) return [];
  return Array.isArray(value) ? value : [value];
}
