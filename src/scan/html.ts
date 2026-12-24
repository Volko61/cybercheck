import { redactSecret, sanitizeText, unique } from "../util.ts";

export interface HtmlFormAnalysis {
  action: string;
  method: string;
  hasPassword: boolean;
}

export interface ExternalAsset {
  url: string;
  host: string;
  integrity: boolean;
}

export interface DetectedComponent {
  name: string;
  version: string;
  outdated: boolean;
  reason?: string;
}

export interface HtmlAnalysis {
  title?: string;
  generator?: string;
  scriptCount: number;
  inlineScriptCount: number;
  externalScripts: ExternalAsset[];
  externalStylesheets: ExternalAsset[];
  activeMixedUrls: string[];
  passiveMixedUrls: string[];
  forms: HtmlFormAnalysis[];
  secrets: { type: string; redacted: string }[];
  components: DetectedComponent[];
}

function decodeEntities(value: string): string {
  return value
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">");
}

function parseAttributes(tag: string): Record<string, string> {
  const attrs: Record<string, string> = {};
  const re = /([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(tag)) !== null) {
    attrs[m[1].toLowerCase()] = decodeEntities(m[2] ?? m[3] ?? m[4] ?? "");
  }
  return attrs;
}

function safeUrl(raw: string, baseUrl: URL): URL | null {
  try {
    return new URL(raw.trim(), baseUrl);
  } catch {
    return null;
  }
}

function versionParts(version: string): number[] {
  return version.split(".").map((n) => Number.parseInt(n, 10) || 0);
}

function isVersionLess(version: string, minimum: string): boolean {
  const a = versionParts(version);
  const b = versionParts(minimum);
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const av = a[i] ?? 0;
    const bv = b[i] ?? 0;
    if (av !== bv) return av < bv;
  }
  return false;
}

export function detectComponentsFromHtml(html: string, generator?: string): DetectedComponent[] {
  const found = new Map<string, DetectedComponent>();
  const add = (name: string, version: string, outdated: boolean, reason?: string) => {
    const key = name.toLowerCase();
    const existing = found.get(key);
    if (!existing || (outdated && !existing.outdated)) {
      found.set(key, { name, version, outdated, reason });
    }
  };

  const jquery =
    /jquery[.\-/]?(?:v)?(\d+\.\d+(?:\.\d+)?)/i.exec(html) ??
    /jquery(?:-[\w.]+)?\.(?:min\.)?js\?.*ver=(\d+\.\d+(?:\.\d+)?)/i.exec(html);
  if (jquery) {
    const v = jquery[1];
    const outdated = isVersionLess(v, "3.5.0");
    add("jQuery", v, outdated, outdated ? "jQuery < 3.5 est affecté par des vulnérabilités XSS connues" : undefined);
  }

  const bootstrap =
    /bootstrap[.\-/]?(?:v)?(\d+\.\d+(?:\.\d+)?)/i.exec(html) ??
    /bootstrap\/(\d+\.\d+(?:\.\d+)?)\//i.exec(html);
  if (bootstrap) {
    const v = bootstrap[1];
    const major = versionParts(v)[0] ?? 0;
    const outdated = major < 5;
    add("Bootstrap", v, outdated, outdated ? "Bootstrap 4 et antérieur ne reçoivent plus de correctifs de sécurité" : undefined);
  }

  const angular = /angular(?:js)?[.\-/]?(?:v)?(\d+\.\d+(?:\.\d+)?)/i.exec(html);
  if (angular) {
    const v = angular[1];
    const major = versionParts(v)[0] ?? 0;
    const outdated = major === 1;
    add("AngularJS", v, outdated, outdated ? "AngularJS 1.x est en fin de vie (EOL) et ne reçoit plus de correctifs" : undefined);
  }

  if (generator) {
    const wp = /wordpress\s+([\d.]+)/i.exec(generator);
    if (wp) {
      const v = wp[1];
      const outdated = isVersionLess(v, "6.0.0");
      add("WordPress", v, outdated, outdated ? "Version WordPress antérieure à 6.0 (vérifier les CVE et mettre à jour)" : undefined);
    }
  }

  return [...found.values()];
}

const SECRET_PATTERNS: { type: string; regex: RegExp }[] = [
  { type: "Clé d'accès AWS", regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { type: "Clé secrète Stripe (live)", regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/g },
  { type: "Clé API OpenAI", regex: /\bsk-[A-Za-z0-9_-]{20,}\b/g },
  { type: "Clé API Google", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: "Jeton GitHub", regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/g },
  { type: "Clé privée PEM", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g },
  { type: "Jeton Slack", regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g },
];

export function findSecretsInHtml(html: string): { type: string; redacted: string }[] {
  const results: { type: string; redacted: string }[] = [];
  const seen = new Set<string>();
  for (const { type, regex } of SECRET_PATTERNS) {
    regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = regex.exec(html)) !== null) {
      const key = `${type}:${m[0].slice(0, 12)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      results.push({ type, redacted: redactSecret(m[0]) });
      if (results.length >= 10) return results;
    }
  }
  return results;
}

export function analyzeHtml(html: string, pageUrl: string): HtmlAnalysis {
  const base = new URL(pageUrl);
  const isHttps = base.protocol === "https:";
  const origin = base.origin;

  const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  const title = titleMatch ? sanitizeText(decodeEntities(titleMatch[1]).replace(/\s+/g, " "), 160) : undefined;

  // Meta generator
  let generator: string | undefined;
  const metaRe = /<meta\b[^>]*>/gi;
  let metaMatch: RegExpExecArray | null;
  while ((metaMatch = metaRe.exec(html)) !== null) {
    const attrs = parseAttributes(metaMatch[0]);
    if ((attrs.name ?? "").toLowerCase() === "generator" && attrs.content) {
      generator = sanitizeText(attrs.content, 160);
      break;
    }
  }

  const externalScripts: ExternalAsset[] = [];
  const externalStylesheets: ExternalAsset[] = [];
  const activeMixed = new Set<string>();
  const passiveMixed = new Set<string>();
  let scriptCount = 0;
  let inlineScriptCount = 0;

  const scriptRe = /<script\b([^>]*)>/gi;
  let m: RegExpExecArray | null;
  while ((m = scriptRe.exec(html)) !== null) {
    scriptCount++;
    const attrs = parseAttributes(m[1] ?? "");
    const src = attrs.src;
    if (!src) {
      inlineScriptCount++;
      continue;
    }
    if (isHttps && /^http:\/\//i.test(src.trim())) activeMixed.add(src.trim());
    const resolved = safeUrl(src, base);
    if (!resolved || (resolved.protocol !== "http:" && resolved.protocol !== "https:")) continue;
    if (resolved.origin !== origin) {
      externalScripts.push({
        url: sanitizeText(resolved.toString(), 300),
        host: resolved.hostname,
        integrity: Boolean(attrs.integrity && attrs.integrity.trim()),
      });
    }
  }

  const linkRe = /<link\b([^>]*)>/gi;
  while ((m = linkRe.exec(html)) !== null) {
    const attrs = parseAttributes(m[1] ?? "");
    const rel = (attrs.rel ?? "").toLowerCase();
    const href = attrs.href;
    if (!href) continue;
    if (rel.split(/\s+/).includes("stylesheet")) {
      if (isHttps && /^http:\/\//i.test(href.trim())) activeMixed.add(href.trim());
      const resolved = safeUrl(href, base);
      if (!resolved || (resolved.protocol !== "http:" && resolved.protocol !== "https:")) continue;
      if (resolved.origin !== origin) {
        externalStylesheets.push({
          url: sanitizeText(resolved.toString(), 300),
          host: resolved.hostname,
          integrity: Boolean(attrs.integrity && attrs.integrity.trim()),
        });
      }
    } else if (rel.split(/\s+/).includes("preload") && attrs.as === "script" && isHttps && /^http:\/\//i.test(href.trim())) {
      activeMixed.add(href.trim());
    }
  }

  // Other tags that load resources
  const resourceTags: { tag: string; attr: string; active: boolean }[] = [
    { tag: "iframe", attr: "src", active: true },
    { tag: "object", attr: "data", active: true },
    { tag: "embed", attr: "src", active: true },
    { tag: "img", attr: "src", active: false },
    { tag: "source", attr: "src", active: false },
    { tag: "video", attr: "src", active: false },
    { tag: "audio", attr: "src", active: false },
  ];
  for (const { tag, attr, active } of resourceTags) {
    const re = new RegExp(`<${tag}\\b([^>]*)>`, "gi");
    while ((m = re.exec(html)) !== null) {
      const attrs = parseAttributes(m[1] ?? "");
      const value = attrs[attr];
      if (!value) continue;
      if (isHttps && /^http:\/\//i.test(value.trim())) {
        (active ? activeMixed : passiveMixed).add(value.trim());
      }
    }
  }

  // Forms
  const forms: HtmlFormAnalysis[] = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  while ((m = formRe.exec(html)) !== null && forms.length < 20) {
    const attrs = parseAttributes(m[1] ?? "");
    const inner = m[2] ?? "";
    const action = attrs.action ?? "";
    if (isHttps && /^http:\/\//i.test(action.trim())) activeMixed.add(action.trim());
    forms.push({
      action: sanitizeText(action, 300),
      method: sanitizeText((attrs.method ?? "get").toLowerCase(), 16),
      hasPassword: /<input\b[^>]*type\s*=\s*["']?password/i.test(inner),
    });
  }

  const components = detectComponentsFromHtml(html, generator);
  const secrets = findSecretsInHtml(html);

  return {
    title,
    generator,
    scriptCount,
    inlineScriptCount,
    externalScripts: dedupeAssets(externalScripts),
    externalStylesheets: dedupeAssets(externalStylesheets),
    activeMixedUrls: unique([...activeMixed]).slice(0, 20),
    passiveMixedUrls: unique([...passiveMixed]).slice(0, 20),
    forms,
    secrets,
    components,
  };
}

function dedupeAssets(assets: ExternalAsset[]): ExternalAsset[] {
  const map = new Map<string, ExternalAsset>();
  for (const asset of assets) {
    const existing = map.get(asset.url);
    if (!existing || (asset.integrity && !existing.integrity)) map.set(asset.url, asset);
  }
  return [...map.values()].slice(0, 40);
}
