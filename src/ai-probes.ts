import { access, stat } from "node:fs/promises";
import type { Stats } from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import type { ScanResult, TargetType } from "./types.ts";
import {
  redactSensitiveText,
  sanitizeText,
  sleep,
  stripBrackets,
  truncate,
  unique,
} from "./util.ts";
import {
  errorMessage,
  headerString,
  parseSetCookieHeaders,
  requestUrl,
  type RawResponse,
} from "./scan/http.ts";
import { analyzeHtml, findSecretsInHtml } from "./scan/html.ts";
import { runCommand, runPowerShellJson } from "./system.ts";

export interface ExecutedProbe {
  id: string;
  outil: string;
  cible: string;
  parametres: Record<string, unknown>;
  ok: boolean;
  resume: string;
  donnees: Record<string, unknown>;
  erreur?: string;
}

export interface ProbeToolDefinition {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface ProbeContext {
  result: ScanResult;
  timeoutMs: number;
  deep: boolean;
  maxProbes: number;
  /** Absolute timestamp (ms) after which no new probe work may start. */
  deadlineAt: number;
}

const SECURITY_HEADERS = [
  "content-type",
  "content-length",
  "server",
  "x-powered-by",
  "location",
  "strict-transport-security",
  "content-security-policy",
  "x-frame-options",
  "x-content-type-options",
  "referrer-policy",
  "permissions-policy",
  "access-control-allow-origin",
  "access-control-allow-credentials",
  "access-control-allow-methods",
  "allow",
  "www-authenticate",
  "content-disposition",
  "x-robots-tag",
];

const COMMON_PORTS: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  143: "IMAP",
  443: "HTTPS",
  445: "SMB",
  993: "IMAPS",
  995: "POP3S",
  1433: "SQL Server",
  1521: "Oracle",
  3000: "Application web",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  8000: "Application web",
  8080: "Application web",
  8443: "HTTPS alternatif",
  9200: "Elasticsearch",
  27017: "MongoDB",
};

function isLoopback(addr: string): boolean {
  const a = addr.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!a) return true;
  if (a === "localhost" || a === "::1" || a === "0:0:0:0:0:0:0:1") return true;
  if (a.startsWith("127.")) return true;
  if (a === "::ffff:127.0.0.1" || a.startsWith("::ffff:127.")) return true;
  return false;
}

function allowedOriginsFor(result: ScanResult): URL[] {
  const origins = new Map<string, URL>();
  const add = (raw: unknown) => {
    if (typeof raw !== "string" || !raw.trim()) return;
    try {
      const u = new URL(raw);
      if (u.protocol === "http:" || u.protocol === "https:") origins.set(u.origin, u);
    } catch {
      // ignore invalid
    }
  };
  add(result.target);
  const httpFacts = result.facts.http as { finalUrl?: unknown } | undefined;
  if (httpFacts) add(httpFacts.finalUrl);
  return [...origins.values()];
}

function baseOriginFor(result: ScanResult): URL {
  const origins = allowedOriginsFor(result);
  return origins[origins.length - 1] ?? new URL(result.target);
}

function sanitizePathForLog(url: URL): string {
  const p = url.pathname || "/";
  return truncate(redactSensitiveText(sanitizeText(p, 200)), 200);
}

function sanitizeLocation(raw: string | undefined, base: string): string | undefined {
  if (!raw) return undefined;
  try {
    const u = new URL(raw, base);
    return truncate(redactSensitiveText(sanitizeText(`${u.origin}${u.pathname}`, 240)), 240);
  } catch {
    return truncate(redactSensitiveText(sanitizeText(raw, 240)), 240);
  }
}

function resolveScopedPath(ctx: ProbeContext, rawPath: unknown): { url: URL; display: string } {
  const raw = typeof rawPath === "string" && rawPath.trim() ? rawPath.trim() : "/";
  if (raw.length > 600) throw new Error("Chemin trop long.");
  if (/[\u0000-\u001f\u007f]/.test(raw)) throw new Error("Chemin invalide.");
  if (raw.startsWith("//")) throw new Error("URL réseau non autorisée.");
  let candidate: URL;
  if (/^https?:\/\//i.test(raw)) {
    candidate = new URL(raw);
  } else if (raw.startsWith("/")) {
    candidate = new URL(raw, baseOriginFor(ctx.result).origin);
  } else {
    candidate = new URL(`/${raw}`, baseOriginFor(ctx.result).origin);
  }
  if (candidate.username || candidate.password) throw new Error("Identifiants dans l'URL interdits.");
  if (candidate.protocol !== "http:" && candidate.protocol !== "https:") {
    throw new Error("Seuls http:// et https:// sont autorisés.");
  }
  const allowed = new Set(allowedOriginsFor(ctx.result).map((u) => u.origin));
  if (!allowed.has(candidate.origin)) {
    throw new Error("Hors périmètre : seule l'origine du site audité est autorisée.");
  }
  candidate.hash = "";
  return { url: candidate, display: sanitizePathForLog(candidate) };
}

function insecureTlsAllowed(result: ScanResult): boolean {
  const httpFacts = result.facts.http as { insecureTlsFetchUsed?: unknown } | undefined;
  if (httpFacts?.insecureTlsFetchUsed === true) return true;
  const tlsFacts = result.facts.tls as { certificate?: { authorized?: unknown } | null } | undefined;
  return tlsFacts?.certificate?.authorized === false;
}

function responseHeadersSelected(res: RawResponse): Record<string, string> {
  const out: Record<string, string> = {};
  for (const name of SECURITY_HEADERS) {
    const value = headerString(res.headers, name);
    if (value !== undefined && value !== "") {
      out[name] = truncate(redactSensitiveText(sanitizeText(value, 400)), 400);
    }
  }
  return out;
}

function looksLikeHtmlResponse(res: RawResponse): boolean {
  const ct = (headerString(res.headers, "content-type") ?? "").toLowerCase();
  if (ct.includes("text/html") || ct.includes("application/xhtml")) return true;
  return /^\s*<!doctype html|^\s*<html/i.test(res.text.slice(0, 300));
}

function looksLikeDirectoryListing(res: RawResponse): boolean {
  if (res.status !== 200) return false;
  const text = res.text.slice(0, 4000);
  return /<title>\s*(?:Index of \/|Directory listing for)/i.test(text) || /<h1>\s*Index of \//i.test(text);
}

function extractLinksAndScripts(
  html: string,
  pageUrl: string,
  allowedOrigins: Set<string>,
): { links: string[]; scripts: string[] } {
  const links = new Set<string>();
  const scripts = new Set<string>();
  const base = new URL(pageUrl);
  const attrRe = /\b(?:href|src|action)\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
  let m: RegExpExecArray | null;
  while ((m = attrRe.exec(html)) !== null) {
    const raw = (m[1] ?? m[2] ?? "").trim();
    if (!raw || /^(?:#|javascript:|mailto:|tel:|data:)/i.test(raw)) continue;
    try {
      const u = new URL(raw, base);
      if ((u.protocol !== "http:" && u.protocol !== "https:") || !allowedOrigins.has(u.origin)) continue;
      const p = truncate(redactSensitiveText(sanitizeText(`${u.pathname}${u.search ? "" : ""}`, 200)), 200);
      if (p) links.add(p);
      if (links.size >= 60) break;
    } catch {
      // ignore invalid URLs
    }
  }
  const scriptRe = /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  while ((m = scriptRe.exec(html)) !== null) {
    const raw = (m[1] ?? m[2] ?? "").trim();
    if (!raw) continue;
    try {
      const u = new URL(raw, base);
      if ((u.protocol !== "http:" && u.protocol !== "https:") || !allowedOrigins.has(u.origin)) continue;
      const p = truncate(redactSensitiveText(sanitizeText(u.pathname, 200)), 200);
      if (p) scripts.add(p);
      if (scripts.size >= 20) break;
    } catch {
      // ignore
    }
  }
  return { links: [...links], scripts: [...scripts] };
}

function detectResourceFlags(pathname: string, res: RawResponse): string[] {
  const flags: string[] = [];
  const lowerPath = pathname.toLowerCase();
  const text = res.text.slice(0, 8000);
  const ct = (headerString(res.headers, "content-type") ?? "").toLowerCase();

  if (/\/\.git(?:\/|$)/i.test(lowerPath)) flags.push("dépôt Git exposé");
  if (/(?:^|\/)\.env(?:\.|$)/i.test(lowerPath)) flags.push("fichier d'environnement possible");
  if (/(?:^|\/)\.(?:svn|hg)(?:\/|$)/i.test(lowerPath)) flags.push("métadonnées de gestion de version exposées");
  if (/(?:^|\/)(?:wp-config|config|settings|configuration)(?:\.php|\.json|\.ya?ml|\.ini|\.bak|~)/i.test(lowerPath)) {
    flags.push("fichier de configuration possible");
  }
  if (/\.(?:bak|old|orig|save|swp|tmp|~)$/i.test(lowerPath) || lowerPath.endsWith("~")) {
    flags.push("sauvegarde ou fichier temporaire");
  }
  if (/\.(?:sql|sqlite|db)$/i.test(lowerPath)) flags.push("fichier de base de données possible");
  if (/\.(?:zip|tar|tgz|gz|rar|7z)$/i.test(lowerPath)) flags.push("archive possible");
  if (/serv(?:er)?-status|phpinfo|actuator|graphql|swagger|openapi|api-docs/i.test(lowerPath)) {
    flags.push("endpoint d'information ou d'API à examiner");
  }
  if (/\.ssh\/|id_rsa|id_ed25519|authorized_keys|known_hosts/i.test(lowerPath)) {
    flags.push("fichier SSH sensible possible");
  }

  if (looksLikeDirectoryListing(res)) flags.push("listing d'annuaires");
  if (res.status === 200 && /PHP Version\s+\d|phpinfo\(\)/i.test(text) && /PHP Credits|PHP License|Configuration/i.test(text)) {
    flags.push("page phpinfo()");
  }
  if (res.status === 200 && /Apache Server Status|Server Version:\s*Apache\//i.test(text)) {
    flags.push("page server-status");
  }
  if (res.status === 200 && !looksLikeHtmlResponse(res)) {
    if (/^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S/m.test(text)) flags.push("variables d'environnement");
    if (/\[core\]\s*\n\s*repositoryformatversion|repositoryformatversion\s*=\s*0/i.test(text)) {
      flags.push("configuration Git");
    }
    if (/(?:^|\n)\s*(?:--|CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE)/i.test(text)) flags.push("export SQL");
    if (/DB_NAME|DB_PASSWORD|DB_USER/.test(text) && /<\?php|define\s*\(/i.test(text)) {
      flags.push("configuration applicative avec identifiants");
    }
  }
  if (res.status === 200 && ct.includes("text/html") && /<form\b/i.test(text) && /type\s*=\s*["']password["']/i.test(text)) {
    flags.push("formulaire de connexion");
  }
  if (res.status === 200 && /swagger|openapi/i.test(text) && (ct.includes("json") || looksLikeHtmlResponse(res))) {
    flags.push("documentation API exposée");
  }
  const secretTypes = findSecretsInHtml(text);
  if (secretTypes.length > 0) flags.push("secret détecté (masqué)");
  return unique(flags);
}

function sensitiveFlag(flags: string[]): boolean {
  return flags.some((f) =>
    /dépôt Git|environnement|gestion de version|configuration|sauvegarde|base de données|archive|SSH|secret détecté|identifiants|phpinfo/i.test(
      f,
    ),
  );
}

function contentSummaryForAi(res: RawResponse, pathname: string): Record<string, unknown> {
  const flags = detectResourceFlags(pathname, res);
  const sensitive = sensitiveFlag(flags);
  const ct = (headerString(res.headers, "content-type") ?? "").toLowerCase();
  const isHtml = looksLikeHtmlResponse(res);
  const data: Record<string, unknown> = {
    flags,
    contenuSensible: sensitive,
  };
  if (sensitive) {
    data.contenuMasque = "Contenu potentiellement sensible non transmis à l'IA.";
    data.typesSecrets = findSecretsInHtml(res.text.slice(0, 12000)).map((s) => s.type);
  } else if (res.text) {
    const max = isHtml ? 2200 : 1200;
    data.extrait = truncate(redactSensitiveText(sanitizeText(res.text, max)), max);
  }
  if (isHtml) {
    try {
      const htmlInfo = analyzeHtml(res.text, res.finalUrl);
      data.analyseHtml = {
        titre: htmlInfo.title ?? null,
        scripts: htmlInfo.scriptCount,
        scriptsInline: htmlInfo.inlineScriptCount,
        formulaires: htmlInfo.forms.slice(0, 10).map((f) => ({
          action: truncate(redactSensitiveText(sanitizeText(f.action, 160)), 160),
          methode: f.method,
          motDePasse: f.hasPassword,
        })),
        contenuMixteActif: htmlInfo.activeMixedUrls.length,
        contenuMixtePassif: htmlInfo.passiveMixedUrls.length,
        secrets: htmlInfo.secrets.map((s) => ({ type: s.type, masque: true })),
        composants: htmlInfo.components.slice(0, 10),
      };
    } catch {
      // ignore malformed HTML
    }
  }
  return data;
}

function selectedHeaderMap(responses: { headers: RawResponse["headers"] } | null): Record<string, string> {
  if (!responses) return {};
  const out: Record<string, string> = {};
  for (const name of SECURITY_HEADERS) {
    const value = headerString(responses.headers, name);
    if (value !== undefined && value !== "") {
      out[name] = truncate(redactSensitiveText(sanitizeText(value, 400)), 400);
    }
  }
  return out;
}

interface WebRequestOutcome {
  res?: RawResponse;
  error?: string;
}

async function webRequest(
  ctx: ProbeContext,
  url: URL,
  opts: { method?: "GET" | "HEAD" | "OPTIONS"; maxBytes?: number; timeoutMs?: number; headers?: Record<string, string> } = {},
): Promise<WebRequestOutcome> {
  const remainingMs = ctx.deadlineAt - Date.now();
  if (remainingMs <= 0) {
    return { error: "Budget de temps des sondes IA dépassé." };
  }
  try {
    await sleep(Math.min(120, Math.max(0, remainingMs - 100)));
    const res = await requestUrl(url.toString(), {
      method: opts.method ?? "GET",
      followRedirects: false,
      readBody: (opts.method ?? "GET") !== "HEAD" && (opts.method ?? "GET") !== "OPTIONS",
      maxBytes: opts.maxBytes ?? 128 * 1024,
      timeoutMs: Math.max(250, Math.min(ctx.timeoutMs, opts.timeoutMs ?? 8000, ctx.deadlineAt - Date.now())),
      rejectUnauthorized: !insecureTlsAllowed(ctx.result),
      headers: { accept: "text/html,application/json,text/plain,*/*", ...(opts.headers ?? {}) },
    });
    return { res };
  } catch (err) {
    return { error: sanitizeText(redactSensitiveText(errorMessage(err)), 220) };
  }
}

async function probeWebFetch(ctx: ProbeContext, args: Record<string, unknown>): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  const { url, display } = resolveScopedPath(ctx, args.chemin);
  const method = typeof args.methode === "string" && args.methode.toUpperCase() === "HEAD" ? "HEAD" : "GET";
  const req = await webRequest(ctx, url, { method, maxBytes: 96 * 1024 });
  if (!req.res) {
    return { cible: display, ok: false, resume: `${method} ${display} — échec : ${req.error ?? "requête impossible"}`, donnees: {}, erreur: req.error };
  }
  const res = req.res;
  const cookies = parseSetCookieHeaders(res.setCookies).slice(0, 15).map((c) => ({
    nom: c.name,
    secure: c.secure,
    httpOnly: c.httpOnly,
    sameSite: c.sameSite ?? null,
  }));
  const data: Record<string, unknown> = {
    methode: method,
    statut: res.status,
    typeContenu: headerString(res.headers, "content-type") ?? null,
    tailleLue: res.body.length,
    tronque: res.truncated,
    enTetes: responseHeadersSelected(res),
    cookies,
    redirections: res.chain.slice(0, 5).map((h) => ({
      statut: h.status,
      location: sanitizeLocation(h.location, h.url) ?? null,
    })),
    ...contentSummaryForAi(res, url.pathname),
  };
  if (method === "GET" && looksLikeHtmlResponse(res) && res.status < 400) {
    const allowed = new Set(allowedOriginsFor(ctx.result).map((u) => u.origin));
    const { links, scripts } = extractLinksAndScripts(res.text, res.finalUrl, allowed);
    data.liensMemeOrigine = links.slice(0, 40);
    data.scriptsMemeOrigine = scripts.slice(0, 15);
  }
  const flags = Array.isArray(data.flags) ? (data.flags as string[]) : [];
  const suffix = flags.length > 0 ? ` — ${flags.slice(0, 4).join(", ")}` : "";
  return {
    cible: display,
    ok: true,
    resume: `${method} ${display} → HTTP ${res.status} (${data.tailleLue} octets lus)${suffix}`,
    donnees: data,
  };
}

async function probeWebPaths(ctx: ProbeContext, args: Record<string, unknown>): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  const rawList = Array.isArray(args.chemins) ? args.chemins : [];
  const paths = rawList.filter((p): p is string => typeof p === "string" && p.trim() !== "").slice(0, 8);
  if (paths.length === 0) throw new Error("Paramètre « chemins » requis (1 à 8 chemins).");
  const results: Record<string, unknown>[] = [];
  const exposed: string[] = [];
  for (const rawPath of paths) {
    let url: URL;
    let display: string;
    try {
      const resolved = resolveScopedPath(ctx, rawPath);
      url = resolved.url;
      display = resolved.display;
    } catch (err) {
      results.push({ chemin: truncate(sanitizeText(rawPath, 120), 120), erreur: sanitizeText(errorMessage(err), 160) });
      continue;
    }
    const req = await webRequest(ctx, url, { method: "GET", maxBytes: 16 * 1024, timeoutMs: 6000 });
    if (!req.res) {
      results.push({ chemin: display, erreur: req.error ?? "échec" });
      continue;
    }
    const res = req.res;
    const flags = detectResourceFlags(url.pathname, res);
    if (res.status === 200 && sensitiveFlag(flags)) exposed.push(display);
    const entry: Record<string, unknown> = {
      chemin: display,
      statut: res.status,
      typeContenu: headerString(res.headers, "content-type") ?? null,
      taille: res.body.length,
      flags,
      contenuSensible: res.status === 200 && sensitiveFlag(flags),
    };
    const location = headerString(res.headers, "location");
    if (location) entry.redirection = sanitizeLocation(location, res.finalUrl);
    if (looksLikeHtmlResponse(res)) {
      const title = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(res.text.slice(0, 4000));
      if (title) entry.titre = truncate(redactSensitiveText(sanitizeText(title[1], 120)), 120);
    }
    if (res.status === 200 && !entry.contenuSensible && res.text) {
      entry.extrait = truncate(redactSensitiveText(sanitizeText(res.text, 500)), 500);
    }
    results.push(entry);
  }
  const summary =
    exposed.length > 0
      ? `${paths.length} chemin(s) testé(s), ${exposed.length} réponse(s) potentiellement sensible(s) : ${exposed.join(", ")}`
      : `${paths.length} chemin(s) testé(s), aucune ressource sensible évidente`;
  return {
    cible: paths.slice(0, 3).join(", ") + (paths.length > 3 ? "…" : ""),
    ok: true,
    resume: summary,
    donnees: { resultats: results },
  };
}

function extractEndpointsFromText(text: string): string[] {
  const found = new Set<string>();
  const re = /["'`](\/(?:api|v\d+|graphql|rest|auth|admin|internal|debug|actuator|swagger|openapi|\.well-known|oauth|login|signup|upload|files?)[A-Za-z0-9_\-./{}:]*)(?:[?#][^"'`]*)?["'`]/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(text)) !== null) {
    const p = truncate(redactSensitiveText(sanitizeText(m[1], 180)), 180);
    if (p && !/\.(?:css|png|jpe?g|gif|svg|woff2?|ico|map)$/i.test(p)) found.add(p);
    if (found.size >= 60) break;
  }
  return [...found];
}

async function probeWebAnalyzeJs(ctx: ProbeContext, args: Record<string, unknown>): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  const allowed = new Set(allowedOriginsFor(ctx.result).map((u) => u.origin));
  const scriptUrls: { url: URL; display: string }[] = [];
  const direct = Array.isArray(args.chemins) ? args.chemins.filter((c): c is string => typeof c === "string" && c.trim() !== "") : [];
  if (direct.length > 0) {
    for (const raw of direct.slice(0, 4)) {
      try {
        const r = resolveScopedPath(ctx, raw);
        scriptUrls.push({ url: r.url, display: r.display });
      } catch {
        // ignore out-of-scope entries
      }
    }
  } else {
    const pageRaw = typeof args.page === "string" && args.page.trim() ? args.page : "/";
    let page: { url: URL; display: string };
    try {
      page = resolveScopedPath(ctx, pageRaw);
    } catch (err) {
      return { cible: "scripts", ok: false, resume: `Analyse JS — page invalide : ${sanitizeText(errorMessage(err), 160)}`, donnees: {}, erreur: sanitizeText(errorMessage(err), 160) };
    }
    const pageReq = await webRequest(ctx, page.url, { method: "GET", maxBytes: 300 * 1024 });
    if (!pageReq.res) {
      return { cible: page.display, ok: false, resume: `Analyse JS — page inaccessible : ${pageReq.error ?? "échec"}`, donnees: {}, erreur: pageReq.error };
    }
    const { scripts } = extractLinksAndScripts(pageReq.res.text, pageReq.res.finalUrl, allowed);
    for (const rel of scripts.slice(0, 3)) {
      try {
        const r = resolveScopedPath(ctx, rel);
        scriptUrls.push({ url: r.url, display: r.display });
      } catch {
        // ignore
      }
    }
  }
  if (scriptUrls.length === 0) {
    return { cible: "scripts", ok: true, resume: "Aucun script JavaScript même origine trouvé sur la page.", donnees: { scripts: [], aucunScript: true } };
  }
  const scripts: Record<string, unknown>[] = [];
  for (const { url, display } of scriptUrls.slice(0, 3)) {
    const req = await webRequest(ctx, url, { method: "GET", maxBytes: 250 * 1024, timeoutMs: 7000 });
    if (!req.res) {
      scripts.push({ script: display, erreur: req.error ?? "échec" });
      continue;
    }
    const res = req.res;
    if (res.status !== 200) {
      scripts.push({ script: display, statut: res.status });
      continue;
    }
    const text = res.text;
    const secrets = findSecretsInHtml(text.slice(0, 200_000)).map((s) => ({ type: s.type, masque: true }));
    const endpoints = extractEndpointsFromText(text);
    const signals: string[] = [];
    const evalCount = (text.match(/\beval\s*\(/g) ?? []).length;
    if (evalCount > 0) signals.push(`eval (${evalCount})`);
    if (/\bnew\s+Function\s*\(/.test(text)) signals.push("new Function");
    if (/document\.write\s*\(/.test(text)) signals.push("document.write");
    if (/\.innerHTML\s*=/.test(text)) signals.push("innerHTML");
    if (/\/\/[#@]\s*sourceMappingURL=/.test(text)) signals.push("sourceMappingURL");
    const httpRefs = (text.match(/["'`]http:\/\/[^"'`\s]+/g) ?? []).length;
    if (httpRefs > 0) signals.push(`URL HTTP en clair (${httpRefs})`);
    scripts.push({
      script: display,
      statut: res.status,
      taille: res.body.length,
      tronque: res.truncated,
      secrets,
      endpoints: endpoints.slice(0, 40),
      signaux: unique(signals),
    });
  }
  const endpointTotal = scripts.reduce((n, s) => n + (Array.isArray(s.endpoints) ? s.endpoints.length : 0), 0);
  const secretTotal = scripts.reduce((n, s) => n + (Array.isArray(s.secrets) ? s.secrets.length : 0), 0);
  return {
    cible: scriptUrls.map((s) => s.display).slice(0, 3).join(", "),
    ok: true,
    resume: `${scripts.length} script(s) analysé(s), ${endpointTotal} endpoint(s) repéré(s), ${secretTotal} type(s) de secret détecté(s)`,
    donnees: { scripts },
  };
}

async function probeWebOptions(ctx: ProbeContext, args: Record<string, unknown>): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  const { url, display } = resolveScopedPath(ctx, args.chemin);
  const req = await webRequest(ctx, url, { method: "OPTIONS", timeoutMs: 5000 });
  if (!req.res) {
    return { cible: display, ok: false, resume: `OPTIONS ${display} — échec : ${req.error ?? "requête impossible"}`, donnees: {}, erreur: req.error };
  }
  const res = req.res;
  return {
    cible: display,
    ok: true,
    resume: `OPTIONS ${display} → HTTP ${res.status}`,
    donnees: {
      statut: res.status,
      enTetes: responseHeadersSelected(res),
    },
  };
}

function tcpOpen(host: string, port: number, timeoutMs: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host: stripBrackets(host), port });
    let done = false;
    const finish = (value: boolean) => {
      if (done) return;
      done = true;
      socket.removeAllListeners();
      socket.destroy();
      resolve(value);
    };
    socket.setTimeout(timeoutMs, () => finish(false));
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

async function probeWebPorts(ctx: ProbeContext, args: Record<string, unknown>): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  if (!ctx.deep) throw new Error("La sonde de ports est disponible uniquement avec --deep.");
  const raw = Array.isArray(args.ports) ? args.ports : [];
  const ports = unique(
    raw
      .map((p) => (typeof p === "number" ? p : Number.parseInt(String(p), 10)))
      .filter((p) => Number.isInteger(p) && p in COMMON_PORTS),
  ).slice(0, 10);
  if (ports.length === 0) throw new Error("Paramètre « ports » requis (liste de ports courants).");
  const host = baseOriginFor(ctx.result).hostname;
  const results: Record<string, unknown>[] = [];
  for (const port of ports) {
    const open = await tcpOpen(host, port, 1500);
    results.push({ port, service: COMMON_PORTS[port], ouvert: open });
  }
  const openList = results.filter((r) => r.ouvert === true).map((r) => r.port);
  return {
    cible: host,
    ok: true,
    resume: `${ports.length} port(s) testé(s) : ${openList.length > 0 ? `ouverts ${openList.join(", ")}` : "aucun ouvert"}`,
    donnees: { ports: results },
  };
}

/* ------------------------------- Local probes ------------------------------- */

function modeOctal(mode: number): string {
  return (mode & 0o777).toString(8).padStart(3, "0");
}

async function statSafe(p: string): Promise<Stats | null> {
  try {
    return await stat(p);
  } catch {
    return null;
  }
}

async function existsSafe(p: string): Promise<boolean> {
  try {
    await access(p);
    return true;
  } catch {
    return false;
  }
}

async function probeLocalSensitiveFiles(ctx: ProbeContext): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  const home = os.homedir();
  const unix = process.platform !== "win32";
  const entries: Record<string, unknown>[] = [];
  let privateKeyIssues = 0;
  let credentialFiles = 0;
  let historyFiles = 0;

  const checkFile = async (
    label: string,
    filePath: string,
    kind: "private-key" | "ssh-meta" | "credential" | "history",
  ) => {
    const st = await statSafe(filePath);
    if (!st || !st.isFile()) return;
    let perms: string | null = null;
    let tooOpen = false;
    let observation = "";
    if (unix) {
      const mode = st.mode & 0o777;
      perms = modeOctal(mode);
      if (kind === "private-key") {
        tooOpen = (mode & 0o077) !== 0;
        observation = tooOpen ? "Clé privée accessible au groupe ou aux autres utilisateurs." : "Permissions restrictives.";
        if (tooOpen) privateKeyIssues++;
      } else if (kind === "ssh-meta") {
        tooOpen = (mode & 0o022) !== 0;
        observation = tooOpen ? "Fichier SSH modifiable par le groupe ou les autres." : "Permissions correctes.";
      } else if (kind === "credential") {
        tooOpen = (mode & 0o077) !== 0;
        observation = tooOpen ? "Fichier d'identifiants lisible par d'autres utilisateurs." : "Fichier présent avec permissions restrictives.";
        credentialFiles++;
      } else {
        historyFiles++;
        observation = "Historique de commandes présent (peut contenir des informations sensibles).";
      }
    } else {
      observation = kind === "history" ? "Historique présent." : "Fichier présent.";
      if (kind === "credential") credentialFiles++;
      if (kind === "private-key" && (await existsSafe(filePath))) privateKeyIssues += 0;
      if (kind === "history") historyFiles++;
    }
    entries.push({
      element: label,
      type: kind,
      present: true,
      permissions: perms,
      permissionsTropLarges: unix ? tooOpen : null,
      observation,
    });
  };

  const sshDir = await statSafe(path.join(home, ".ssh"));
  if (sshDir && sshDir.isDirectory()) {
    let tooOpen = false;
    let perms: string | null = null;
    if (unix) {
      const mode = sshDir.mode & 0o777;
      perms = modeOctal(mode);
      tooOpen = (mode & 0o022) !== 0;
    }
    entries.push({
      element: "Dossier SSH personnel (.ssh)",
      type: "ssh-dir",
      present: true,
      permissions: perms,
      permissionsTropLarges: unix ? tooOpen : null,
      observation: tooOpen ? "Le dossier .ssh est modifiable par le groupe ou les autres." : "Dossier SSH présent.",
    });
  }
  for (const keyName of ["id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"]) {
    await checkFile(`Clé privée SSH (${keyName})`, path.join(home, ".ssh", keyName), "private-key");
  }
  await checkFile("Clés autorisées SSH (authorized_keys)", path.join(home, ".ssh", "authorized_keys"), "ssh-meta");
  await checkFile("Configuration cliente SSH (config)", path.join(home, ".ssh", "config"), "ssh-meta");

  await checkFile("Identifiants AWS (~/.aws/credentials)", path.join(home, ".aws", "credentials"), "credential");
  await checkFile("Configuration AWS (~/.aws/config)", path.join(home, ".aws", "config"), "credential");
  await checkFile("Configuration Docker (~/.docker/config.json)", path.join(home, ".docker", "config.json"), "credential");
  await checkFile("Identifiants npm (~/.npmrc)", path.join(home, ".npmrc"), "credential");
  await checkFile("Identifiants PyPI (~/.pypirc)", path.join(home, ".pypirc"), "credential");
  await checkFile("Identifiants réseau (~/.netrc)", path.join(home, ".netrc"), "credential");
  await checkFile("Identifiants Git (~/.git-credentials)", path.join(home, ".git-credentials"), "credential");
  await checkFile("Configuration Kubernetes (~/.kube/config)", path.join(home, ".kube", "config"), "credential");
  for (const hist of [".bash_history", ".zsh_history", ".python_history"]) {
    await checkFile(`Historique (${hist})`, path.join(home, hist), "history");
  }

  return {
    cible: "ordinateur local — fichiers sensibles",
    ok: true,
    resume: `Métadonnées de fichiers analysées : ${entries.length} élément(s), ${privateKeyIssues} problème(s) de permissions de clé privée, ${credentialFiles} fichier(s) d'identifiants, ${historyFiles} historique(s).`,
    donnees: {
      plateforme: process.platform,
      elements: entries.slice(0, 40),
      resumes: { clesPrivees: entries.filter((e) => e.type === "private-key").length, identifiants: credentialFiles, historiques: historyFiles },
      note: "Aucun contenu de fichier n'a été lu ni transmis.",
    },
  };
}

async function probeLocalCriticalPermissions(ctx: ProbeContext): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  if (process.platform === "win32") {
    return {
      cible: "ordinateur local — permissions système",
      ok: true,
      resume: "Permissions système critiques non évaluées sur Windows par cette sonde.",
      donnees: { plateforme: "win32", elements: [], nonEvalue: "Vérifier les ACL avec icacls ou Get-Acl sur les dossiers système." },
    };
  }
  interface Check {
    id: string;
    label: string;
    filePath: string;
    kind: "file" | "dir";
    bad: (st: Stats) => boolean;
    badText: string;
  }
  const checks: Check[] = [
    {
      id: "passwd",
      label: "/etc/passwd non modifiable par tous",
      filePath: "/etc/passwd",
      kind: "file",
      bad: (st) => (st.mode & 0o002) !== 0,
      badText: "Fichier modifiable par tous les utilisateurs.",
    },
    {
      id: "shadow",
      label: "/etc/shadow non lisible par tous",
      filePath: "/etc/shadow",
      kind: "file",
      bad: (st) => (st.mode & 0o077) !== 0,
      badText: "Fichier lisible ou modifiable par le groupe ou les autres.",
    },
    {
      id: "master_passwd",
      label: "/etc/master.passwd non lisible par tous",
      filePath: "/etc/master.passwd",
      kind: "file",
      bad: (st) => (st.mode & 0o077) !== 0,
      badText: "Fichier lisible ou modifiable par le groupe ou les autres.",
    },
    {
      id: "sudoers",
      label: "/etc/sudoers non lisible par tous",
      filePath: "/etc/sudoers",
      kind: "file",
      bad: (st) => (st.mode & 0o007) !== 0,
      badText: "Fichier sudoers lisible par les autres utilisateurs.",
    },
    {
      id: "sshd_config",
      label: "/etc/ssh/sshd_config non modifiable par le groupe ou les autres",
      filePath: "/etc/ssh/sshd_config",
      kind: "file",
      bad: (st) => (st.mode & 0o022) !== 0,
      badText: "Configuration SSH modifiable par le groupe ou les autres.",
    },
    {
      id: "tmp_sticky",
      label: "/tmp protégé par le bit sticky",
      filePath: "/tmp",
      kind: "dir",
      bad: (st) => (st.mode & 0o1000) === 0,
      badText: "Le répertoire /tmp n'a pas le bit sticky.",
    },
    {
      id: "docker_sock",
      label: "Socket Docker non accessible en écriture par tous",
      filePath: "/var/run/docker.sock",
      kind: "file",
      bad: (st) => (st.mode & 0o002) !== 0,
      badText: "Le socket Docker est accessible en écriture à tous les utilisateurs (équivalent root).",
    },
  ];
  const results: Record<string, unknown>[] = [];
  let nonConformes = 0;
  for (const check of checks) {
    const st = await statSafe(check.filePath);
    if (!st) {
      results.push({ controle: check.label, present: false, conforme: null, observation: "Chemin absent sur ce système." });
      continue;
    }
    const isExpectedKind = check.kind === "dir" ? st.isDirectory() : st.isFile();
    if (!isExpectedKind) {
      results.push({ controle: check.label, present: false, conforme: null, observation: "Type de fichier inattendu." });
      continue;
    }
    const bad = check.bad(st);
    if (bad) nonConformes++;
    results.push({
      controle: check.label,
      present: true,
      permissions: modeOctal(st.mode & 0o777),
      conforme: !bad,
      observation: bad ? check.badText : "Permissions conformes.",
    });
  }
  return {
    cible: "ordinateur local — permissions système",
    ok: true,
    resume: `${results.filter((r) => r.present === true).length} contrôle(s) de permissions, ${nonConformes} non conforme(s).`,
    donnees: { plateforme: process.platform, elements: results },
  };
}

const REMOTE_TOOLS: { name: string; category: string; bins: string[]; procs: string[]; apps: string[] }[] = [
  {
    name: "AnyDesk",
    category: "accès distant",
    bins: ["anydesk"],
    procs: ["anydesk"],
    apps: ["/Applications/AnyDesk.app", "C:\\Program Files (x86)\\AnyDesk\\AnyDesk.exe", "C:\\Program Files\\AnyDesk\\AnyDesk.exe"],
  },
  {
    name: "TeamViewer",
    category: "accès distant",
    bins: ["teamviewer"],
    procs: ["teamviewer", "tv_w32", "tv_x64"],
    apps: ["/Applications/TeamViewer.app", "C:\\Program Files\\TeamViewer\\TeamViewer.exe"],
  },
  {
    name: "RustDesk",
    category: "accès distant",
    bins: ["rustdesk"],
    procs: ["rustdesk"],
    apps: ["/Applications/RustDesk.app", "C:\\Program Files\\RustDesk\\rustdesk.exe"],
  },
  {
    name: "Serveur VNC",
    category: "accès distant",
    bins: ["vncserver", "x11vnc", "tigervncserver", "vncserver-virtual", "Xvnc"],
    procs: ["xvnc", "x11vnc", "vncserver", "vncagent"],
    apps: ["/Applications/Vine Server.app", "/Applications/TigerVNC.app"],
  },
  {
    name: "Chrome Remote Desktop",
    category: "accès distant",
    bins: ["chrome-remote-desktop"],
    procs: ["remoting_host", "chrome-remote-desktop"],
    apps: ["/Applications/Chrome Remote Desktop.app"],
  },
  {
    name: "Splashtop",
    category: "accès distant",
    bins: ["splashtop"],
    procs: ["splashtop", "srbusinessservice"],
    apps: ["/Applications/Splashtop Streamer.app", "C:\\Program Files (x86)\\Splashtop\\Splashtop Streamer\\SRService.exe"],
  },
  {
    name: "ngrok",
    category: "tunnel",
    bins: ["ngrok"],
    procs: ["ngrok"],
    apps: [],
  },
  {
    name: "Tor",
    category: "anonymisation",
    bins: ["tor"],
    procs: ["tor"],
    apps: ["/Applications/Tor Browser.app"],
  },
  {
    name: "OpenVPN",
    category: "VPN",
    bins: ["openvpn"],
    procs: ["openvpn"],
    apps: ["/Applications/OpenVPN Connect.app", "C:\\Program Files\\OpenVPN\\bin\\openvpn.exe"],
  },
  {
    name: "WireGuard",
    category: "VPN",
    bins: ["wg", "wg-quick", "wireguard"],
    procs: ["wireguard"],
    apps: ["/Applications/WireGuard.app", "C:\\Program Files\\WireGuard\\wireguard.exe"],
  },
  {
    name: "Tailscale",
    category: "VPN",
    bins: ["tailscale", "tailscaled"],
    procs: ["tailscale", "tailscaled"],
    apps: ["/Applications/Tailscale.app", "C:\\Program Files\\Tailscale\\tailscale-ipn.exe"],
  },
  {
    name: "ZeroTier",
    category: "VPN",
    bins: ["zerotier-cli", "zerotier-one"],
    procs: ["zerotier-one"],
    apps: ["/Applications/ZeroTier One.app", "C:\\Program Files (x86)\\ZeroTier\\One\\zerotier-one_x64.exe"],
  },
];

async function listRunningProcessNames(): Promise<Set<string>> {
  const names = new Set<string>();
  if (process.platform === "win32") {
    const res = await runCommand("tasklist", ["/FO", "CSV", "/NH"], 4000);
    if (res.stdout) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const m = /^"([^"]+)"/.exec(line.trim());
        if (m) names.add(m[1].toLowerCase().replace(/\.exe$/i, ""));
      }
    }
  } else {
    const res = await runCommand("ps", ["-axo", "comm="], 4000);
    if (res.stdout) {
      for (const line of res.stdout.split(/\r?\n/)) {
        const base = path.basename(line.trim()).toLowerCase();
        if (base) names.add(base);
      }
    }
  }
  return names;
}

async function findBinaryInPath(bin: string): Promise<boolean> {
  const dirs = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean);
  for (const dir of dirs.slice(0, 60)) {
    if (await existsSafe(path.join(dir, bin))) return true;
    if (process.platform === "win32" && (await existsSafe(path.join(dir, `${bin}.exe`)))) return true;
  }
  return false;
}

async function probeLocalRemoteTools(ctx: ProbeContext): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  const procs = await listRunningProcessNames();
  const detected: Record<string, unknown>[] = [];
  for (const tool of REMOTE_TOOLS) {
    let installed = false;
    let running = false;
    for (const appPath of tool.apps) {
      if (await existsSafe(appPath)) {
        installed = true;
        break;
      }
    }
    if (!installed) {
      for (const bin of tool.bins) {
        if (await findBinaryInPath(bin)) {
          installed = true;
          break;
        }
      }
    }
    for (const proc of tool.procs) {
      if (procs.has(proc.toLowerCase())) {
        running = true;
        installed = true;
        break;
      }
    }
    if (installed || running) {
      detected.push({ nom: tool.name, categorie: tool.category, installe: installed, enCours: running });
    }
  }
  return {
    cible: "ordinateur local — outils d'accès distant et tunnels",
    ok: true,
    resume: detected.length > 0
      ? `${detected.length} outil(s) d'accès distant, tunnel ou VPN détecté(s) : ${detected.map((d) => d.nom).join(", ")}`
      : "Aucun outil d'accès distant, tunnel ou VPN courant détecté.",
    donnees: { outils: detected, nbDetectes: detected.length },
  };
}

function parseSsOutput(stdout: string): Record<string, unknown>[] {
  const seen = new Set<string>();
  const out: Record<string, unknown>[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length < 5) continue;
    const proto = cols[0].toLowerCase();
    if (!proto.startsWith("tcp")) continue;
    const local = cols[4] ?? "";
    const idx = local.lastIndexOf(":");
    if (idx < 0) continue;
    const port = Number.parseInt(local.slice(idx + 1), 10);
    if (!Number.isInteger(port)) continue;
    const host = local.slice(0, idx).replace(/^\[|\]$/g, "");
    const exposed = !isLoopback(host) && host !== "*" && host !== "::" && host !== "0.0.0.0";
    const m = /users:\(\("([^"]+)"/.exec(trimmed);
    const proc = m ? truncate(redactSensitiveText(sanitizeText(path.basename(m[1]), 80)), 80) : "non visible";
    const key = `${port}:${proc}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ port, interface: exposed ? "reseau" : "loopback", processus: proc });
    if (out.length >= 60) break;
  }
  return out;
}

function parseLsofOutput(stdout: string): Record<string, unknown>[] {
  const seen = new Set<string>();
  const out: Record<string, unknown>[] = [];
  for (const line of stdout.split(/\r?\n/).slice(1)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const cols = trimmed.split(/\s+/);
    if (cols.length < 9) continue;
    const proc = truncate(redactSensitiveText(sanitizeText(path.basename(cols[0]), 80)), 80);
    const name = cols[cols.length - 1];
    const idx = name.lastIndexOf(":");
    if (idx < 0) continue;
    const port = Number.parseInt(name.slice(idx + 1).replace(/[^0-9]/g, ""), 10);
    if (!Number.isInteger(port)) continue;
    const host = name.slice(0, idx);
    const exposed = !isLoopback(host) && host !== "*" && host !== "::" && host !== "0.0.0.0";
    const key = `${port}:${proc}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ port, interface: exposed ? "reseau" : "loopback", processus: proc });
    if (out.length >= 60) break;
  }
  return out;
}

async function probeLocalListeningProcesses(ctx: ProbeContext): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
  let entries: Record<string, unknown>[] = [];
  let note: string | null = null;
  if (process.platform === "linux") {
    const res = await runCommand("ss", ["-tulpnH"], 4000);
    if (!res.ok && !res.stdout) {
      note = "Commande ss indisponible ou droits insuffisants.";
    } else {
      entries = parseSsOutput(res.stdout);
    }
  } else if (process.platform === "darwin") {
    const res = await runCommand("lsof", ["-nP", "-iTCP", "-sTCP:LISTEN"], 5000);
    if (!res.ok && !res.stdout) {
      note = "Commande lsof indisponible ou droits insuffisants.";
    } else {
      entries = parseLsofOutput(res.stdout);
    }
  } else if (process.platform === "win32") {
    const script =
      "Get-NetTCPConnection -State Listen | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; [pscustomobject]@{ LocalAddress = $_.LocalAddress; LocalPort = $_.LocalPort; Process = $p.ProcessName } } | ConvertTo-Json -Compress";
    const raw = await runPowerShellJson<unknown>(script, 7000);
    const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const rec = item as Record<string, unknown>;
      const port = Number(rec.LocalPort);
      if (!Number.isInteger(port)) continue;
      const addr = String(rec.LocalAddress ?? "");
      const exposed = !isLoopback(addr) && addr !== "*" && addr !== "::" && addr !== "0.0.0.0";
      const proc = truncate(redactSensitiveText(sanitizeText(rec.Process ?? "inconnu", 80)), 80);
      entries.push({ port, interface: exposed ? "reseau" : "loopback", processus: proc });
      if (entries.length >= 60) break;
    }
    if (entries.length === 0 && raw === null) note = "Impossible d'obtenir les processus en écoute via PowerShell.";
  }
  const exposedCount = entries.filter((e) => e.interface === "reseau").length;
  return {
    cible: "ordinateur local — ports en écoute et processus",
    ok: true,
    resume: `${entries.length} service(s) en écoute (${exposedCount} sur le réseau, ${entries.length - exposedCount} en boucle locale).`,
    donnees: { services: entries, note },
  };
}

/* ------------------------- Tool definitions and runner ------------------------ */

const LOCAL_TOOL_DEFS: ProbeToolDefinition[] = [
  {
    type: "function",
    function: {
      name: "local_sensitive_files",
      description:
        "Vérifie, sans lire leur contenu, la présence et les permissions de fichiers sensibles de l'ordinateur local (clés SSH privées, dossier .ssh, identifiants cloud/Dev, historiques de commandes). Retourne des métadonnées anonymisées.",
      parameters: { type: "object", properties: {}, additionalProperties: false },
    },
  },
  {
    type: "function",
    function: {
      name: "local_critical_permissions",
      description:
        "Vérifie en lecture seule les permissions de fichiers système critiques (shadow, sudoers, sshd_config, /tmp, socket Docker) sur l'ordinateur local.",
      parameters: { type: "object", properties: {}, additionalProperties: false },
    },
  },
  {
    type: "function",
    function: {
      name: "local_remote_access_tools",
      description:
        "Recherche la présence ou l'exécution d'outils d'accès distant, de tunnel ou de VPN courants (AnyDesk, TeamViewer, RustDesk, VNC, ngrok, Tor, OpenVPN, WireGuard, Tailscale, ZeroTier).",
      parameters: { type: "object", properties: {}, additionalProperties: false },
    },
  },
  {
    type: "function",
    function: {
      name: "local_listening_processes",
      description:
        "Liste les ports TCP en écoute sur l'ordinateur local avec le nom du processus associé et l'exposition réseau (boucle locale ou réseau).",
      parameters: { type: "object", properties: {}, additionalProperties: false },
    },
  },
];

function webToolDefs(deep: boolean): ProbeToolDefinition[] {
  const defs: ProbeToolDefinition[] = [
    {
      type: "function",
      function: {
        name: "web_fetch",
        description:
          "Effectue une requête GET ou HEAD strictement non destructive sur une URL du même site audité. Retourne code HTTP, en-têtes de sécurité, cookies (sans valeurs), redirections, analyse HTML, liens/scripts même origine et un extrait masqué. Refuse toute autre origine.",
        parameters: {
          type: "object",
          properties: {
            chemin: { type: "string", description: "Chemin du site (ex. /robots.txt, /.well-known/security.txt) ou URL complète de la même origine." },
            methode: { type: "string", enum: ["GET", "HEAD"], description: "GET (défaut) ou HEAD." },
          },
          required: ["chemin"],
          additionalProperties: false,
        },
      },
    },
    {
      type: "function",
      function: {
        name: "web_probe_paths",
        description:
          "Teste en GET jusqu'à 8 chemins du même site (fichiers de configuration, sauvegardes, endpoints d'API, panneaux d'administration, etc.) et indique lesquels semblent sensibles ou exposés. Le contenu potentiellement sensible est masqué et n'est jamais transmis.",
        parameters: {
          type: "object",
          properties: {
            chemins: {
              type: "array",
              minItems: 1,
              maxItems: 8,
              items: { type: "string", description: "Chemin commençant par / (ex. /api/docs, /backup.zip, /.git/HEAD)." },
            },
          },
          required: ["chemins"],
          additionalProperties: false,
        },
      },
    },
    {
      type: "function",
      function: {
        name: "web_analyze_js",
        description:
          "Découvre et analyse les scripts JavaScript du même site (ou des chemins JS fournis) : endpoints d'API repérés, types de secrets exposés (masqués), présence d'eval/innerHTML/source maps/URL HTTP. Ne transmet jamais le code brut.",
        parameters: {
          type: "object",
          properties: {
            page: { type: "string", description: "Page HTML où découvrir les scripts (défaut /)." },
            chemins: { type: "array", maxItems: 4, items: { type: "string" }, description: "Chemins JS précis à analyser (optionnel)." },
          },
          additionalProperties: false,
        },
      },
    },
    {
      type: "function",
      function: {
        name: "web_options",
        description:
          "Envoie une requête OPTIONS non destructive à une URL du même site pour observer les méthodes autorisées (Allow) et les en-têtes CORS.",
        parameters: {
          type: "object",
          properties: {
            chemin: { type: "string", description: "Chemin du site (ex. /api/)." },
          },
          required: ["chemin"],
          additionalProperties: false,
        },
      },
    },
  ];
  if (deep) {
    defs.push({
      type: "function",
      function: {
        name: "web_port_check",
        description:
          "Teste par simple connexion TCP (sans bannière ni exploitation) une sélection de ports courants sur le même hôte, disponible uniquement en mode --deep.",
        parameters: {
          type: "object",
          properties: {
            ports: {
              type: "array",
              minItems: 1,
              maxItems: 10,
              items: { type: "integer", enum: Object.keys(COMMON_PORTS).map((p) => Number(p)) },
              description: "Ports courants à vérifier.",
            },
          },
          required: ["ports"],
          additionalProperties: false,
        },
      },
    });
  }
  return defs;
}

export function getProbeToolDefinitions(targetType: TargetType, deep: boolean): ProbeToolDefinition[] {
  return targetType === "website" ? webToolDefs(deep) : LOCAL_TOOL_DEFS;
}

export function describeProbeTools(targetType: TargetType, deep: boolean): string {
  return getProbeToolDefinitions(targetType, deep)
    .map((d) => {
      const props = (d.function.parameters.properties ?? {}) as Record<string, unknown>;
      const args = Object.keys(props);
      return `- ${d.function.name}${args.length ? ` (${args.join(", ")})` : ""} : ${d.function.description}`;
    })
    .join("\n");
}

function clampProbeValue(value: unknown, depth = 0): unknown {
  if (depth > 5) return null;
  if (value === null || value === undefined) return null;
  if (typeof value === "string") {
    return truncate(redactSensitiveText(sanitizeText(value, 4000)), 4000);
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.slice(0, 40).map((v) => clampProbeValue(v, depth + 1));
  }
  if (typeof value === "object") {
    const out: Record<string, unknown> = {};
    let count = 0;
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (count >= 50) break;
      out[k] = clampProbeValue(v, depth + 1);
      count++;
    }
    return out;
  }
  return null;
}

export class ProbeRunner {
  private count = 0;
  readonly results: ExecutedProbe[] = [];
  private readonly ctx: ProbeContext;
  private readonly tools: ProbeToolDefinition[];
  private readonly allowedNames: Set<string>;

  constructor(ctx: ProbeContext) {
    this.ctx = ctx;
    this.tools = getProbeToolDefinitions(ctx.result.targetType, ctx.deep);
    this.allowedNames = new Set(this.tools.map((t) => t.function.name));
  }

  get remaining(): number {
    return Math.max(0, this.ctx.maxProbes - this.count);
  }

  get used(): number {
    return this.count;
  }

  private async runTool(name: string, args: Record<string, unknown>): Promise<Omit<ExecutedProbe, "id" | "outil" | "parametres">> {
    if (this.ctx.result.targetType === "website") {
      switch (name) {
        case "web_fetch":
          return probeWebFetch(this.ctx, args);
        case "web_probe_paths":
          return probeWebPaths(this.ctx, args);
        case "web_analyze_js":
          return probeWebAnalyzeJs(this.ctx, args);
        case "web_options":
          return probeWebOptions(this.ctx, args);
        case "web_port_check":
          return probeWebPorts(this.ctx, args);
      }
    } else {
      switch (name) {
        case "local_sensitive_files":
          return probeLocalSensitiveFiles(this.ctx);
        case "local_critical_permissions":
          return probeLocalCriticalPermissions(this.ctx);
        case "local_remote_access_tools":
          return probeLocalRemoteTools(this.ctx);
        case "local_listening_processes":
          return probeLocalListeningProcesses(this.ctx);
      }
    }
    throw new Error(`Outil inconnu ou non disponible : ${name}`);
  }

  async execute(name: string, rawArgs: unknown): Promise<ExecutedProbe> {
    if (!this.allowedNames.has(name)) {
      const rejected: ExecutedProbe = {
        id: "refus",
        outil: truncate(sanitizeText(name, 80), 80),
        cible: "—",
        parametres: {},
        ok: false,
        resume: `Sonde refusée : outil « ${name} » non autorisé pour cette cible.`,
        donnees: {},
        erreur: "outil_non_autorise",
      };
      return rejected;
    }
    if (this.count >= this.ctx.maxProbes) {
      const rejected: ExecutedProbe = {
        id: "limite",
        outil: name,
        cible: "—",
        parametres: {},
        ok: false,
        resume: "Limite maximale de sondes IA atteinte.",
        donnees: {},
        erreur: "limite_sondes",
      };
      return rejected;
    }
    if (Date.now() >= this.ctx.deadlineAt) {
      const rejected: ExecutedProbe = {
        id: "limite",
        outil: name,
        cible: "—",
        parametres: {},
        ok: false,
        resume: "Budget de temps des sondes IA atteint.",
        donnees: {},
        erreur: "limite_temps",
      };
      return rejected;
    }
    const id = `S${++this.count}`;
    let args: Record<string, unknown> = {};
    if (rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)) {
      args = rawArgs as Record<string, unknown>;
    }
    try {
      const outcome = await this.runTool(name, args);
      const probe: ExecutedProbe = {
        id,
        outil: name,
        cible: sanitizeText(outcome.cible, 160),
        parametres: clampProbeValue(args) as Record<string, unknown>,
        ok: outcome.ok,
        resume: sanitizeText(outcome.resume, 300),
        donnees: clampProbeValue(outcome.donnees) as Record<string, unknown>,
        erreur: outcome.erreur ? sanitizeText(outcome.erreur, 200) : undefined,
      };
      this.results.push(probe);
      return probe;
    } catch (err) {
      const probe: ExecutedProbe = {
        id,
        outil: name,
        cible: "—",
        parametres: clampProbeValue(args) as Record<string, unknown>,
        ok: false,
        resume: `Sonde ${id} (${name}) refusée ou en erreur : ${sanitizeText(redactSensitiveText(errorMessage(err)), 200)}`,
        donnees: {},
        erreur: sanitizeText(redactSensitiveText(errorMessage(err)), 200),
      };
      this.results.push(probe);
      return probe;
    }
  }
}

/** Converts a probe result into the JSON-serialisable tool content sent back to the model. */
export function probeForModel(probe: ExecutedProbe): Record<string, unknown> {
  return {
    id: probe.id,
    outil: probe.outil,
    cible: probe.cible,
    ok: probe.ok,
    resume: probe.resume,
    donnees: probe.donnees,
    erreur: probe.erreur,
  };
}
