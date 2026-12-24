import net from "node:net";
import type { Finding } from "../types.ts";
import { sanitizeText, sleep, stripBrackets, truncate } from "../util.ts";
import { errorMessage, headerString, requestUrl, type RawResponse } from "./http.ts";

export interface DeepScanOptions {
  timeoutMs?: number;
  rejectUnauthorized?: boolean;
  onProgress?: (message: string) => void;
}

export interface DeepScanResult {
  findings: Finding[];
  facts: Record<string, unknown>;
}

async function mapPool<T, R>(items: T[], limit: number, fn: (item: T, index: number) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  let cursor = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    while (true) {
      const index = cursor++;
      if (index >= items.length) return;
      results[index] = await fn(items[index], index);
    }
  });
  await Promise.all(workers);
  return results;
}

interface ProbeResult {
  res?: RawResponse;
  error?: string;
}

async function probe(
  base: URL,
  path: string,
  opts: DeepScanOptions,
  extraHeaders: Record<string, string> = {},
): Promise<ProbeResult> {
  const url = new URL(path, base.origin);
  try {
    const res = await requestUrl(url.toString(), {
      method: "GET",
      followRedirects: false,
      readBody: true,
      maxBytes: 8192,
      timeoutMs: opts.timeoutMs ?? 6000,
      rejectUnauthorized: opts.rejectUnauthorized ?? true,
      headers: {
        accept: "*/*",
        ...extraHeaders,
      },
    });
    await sleep(40);
    return { res };
  } catch (err) {
    return { error: errorMessage(err) };
  }
}

function isHtmlResponse(res: RawResponse): boolean {
  const ct = (headerString(res.headers, "content-type") ?? "").toLowerCase();
  return ct.includes("text/html") || /^\s*<!doctype html|^\s*<html/i.test(res.text.slice(0, 200));
}

function hasBinaryPrefix(bytes: Uint8Array, prefix: number[]): boolean {
  if (bytes.length < prefix.length) return false;
  return prefix.every((b, i) => bytes[i] === b);
}

interface SensitiveProbe {
  path: string;
  title: string;
  severity: "critical" | "high" | "medium";
  detect: (res: RawResponse) => boolean;
  evidence?: (res: RawResponse) => string;
}

const SENSITIVE_PROBES: SensitiveProbe[] = [
  {
    path: "/.git/HEAD",
    title: "Dépôt Git exposé (/.git/HEAD)",
    severity: "critical",
    detect: (res) =>
      res.status === 200 && /^(?:ref:\s+refs\/|[0-9a-f]{40}\b)/.test(res.text.trimStart()),
    evidence: () => "HEAD de dépôt Git lisible publiquement",
  },
  {
    path: "/.git/config",
    title: "Configuration Git exposée (/.git/config)",
    severity: "critical",
    detect: (res) =>
      res.status === 200 && /\[core\]/i.test(res.text) && /repositoryformatversion/i.test(res.text) && !isHtmlResponse(res),
    evidence: () => "Fichier de configuration Git lisible publiquement",
  },
  {
    path: "/.env",
    title: "Fichier .env exposé",
    severity: "critical",
    detect: (res) => {
      if (res.status !== 200 || isHtmlResponse(res)) return false;
      const text = res.text;
      const looksEnv = /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S/m.test(text);
      const sensitive = /(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|DB_|DATABASE_URL|APP_KEY|AWS_|REDIS_URL|MAIL_PASSWORD)/i.test(text);
      return looksEnv && sensitive;
    },
    evidence: () => "Variables d'environnement sensibles accessibles (valeurs non affichées)",
  },
  {
    path: "/.env.bak",
    title: "Sauvegarde .env.bak exposée",
    severity: "critical",
    detect: (res) => {
      if (res.status !== 200 || isHtmlResponse(res)) return false;
      return /^\s*[A-Z][A-Z0-9_]{2,}\s*=\s*\S/m.test(res.text) &&
        /(PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|DB_|DATABASE_URL|APP_KEY|AWS_)/i.test(res.text);
    },
    evidence: () => "Sauvegarde de fichier d'environnement accessible (valeurs non affichées)",
  },
  {
    path: "/wp-config.php.bak",
    title: "Sauvegarde wp-config.php.bak exposée",
    severity: "critical",
    detect: (res) => res.status === 200 && !isHtmlResponse(res) && /DB_NAME|DB_PASSWORD|DB_USER/.test(res.text) && /<\?php|define\s*\(/i.test(res.text),
    evidence: () => "Identifiants de base de données WordPress potentiellement exposés (valeurs non affichées)",
  },
  {
    path: "/wp-config.php~",
    title: "Sauvegarde wp-config.php~ exposée",
    severity: "critical",
    detect: (res) => res.status === 200 && !isHtmlResponse(res) && /DB_NAME|DB_PASSWORD|DB_USER/.test(res.text) && /<\?php|define\s*\(/i.test(res.text),
    evidence: () => "Identifiants de base de données WordPress potentiellement exposés (valeurs non affichées)",
  },
  {
    path: "/.DS_Store",
    title: "Fichier .DS_Store exposé",
    severity: "medium",
    detect: (res) => res.status === 200 && (hasBinaryPrefix(res.body, [0x00, 0x00, 0x00, 0x01, 0x42, 0x75, 0x64, 0x31]) || /Bud1/.test(res.text)),
    evidence: () => "Métadonnées macOS exposant parfois la liste des fichiers du dossier",
  },
  {
    path: "/server-status",
    title: "Page Apache server-status exposée",
    severity: "high",
    detect: (res) => res.status === 200 && /Apache Server Status|Server Version:\s*Apache\//i.test(res.text),
    evidence: () => "Statut détaillé du serveur Apache lisible publiquement",
  },
  {
    path: "/phpinfo.php",
    title: "Page phpinfo() exposée",
    severity: "high",
    detect: (res) =>
      res.status === 200 &&
      /(?:PHP Version\s+\d|phpinfo\(\))/i.test(res.text) &&
      /(?:PHP Credits|PHP License|Configuration|phpinfo)/i.test(res.text),
    evidence: () => "Informations détaillées sur PHP et la configuration du serveur",
  },
  {
    path: "/backup.zip",
    title: "Archive backup.zip exposée",
    severity: "critical",
    detect: (res) => {
      if (res.status !== 200) return false;
      const ct = (headerString(res.headers, "content-type") ?? "").toLowerCase();
      const cd = (headerString(res.headers, "content-disposition") ?? "").toLowerCase();
      return hasBinaryPrefix(res.body, [0x50, 0x4b, 0x03, 0x04]) || ((ct.includes("zip") || cd.includes("attachment")) && !isHtmlResponse(res));
    },
    evidence: () => "Archive ZIP accessible publiquement (contenu non téléchargé)",
  },
  {
    path: "/backup.tar.gz",
    title: "Archive backup.tar.gz exposée",
    severity: "critical",
    detect: (res) => {
      if (res.status !== 200) return false;
      const ct = (headerString(res.headers, "content-type") ?? "").toLowerCase();
      const cd = (headerString(res.headers, "content-disposition") ?? "").toLowerCase();
      const gzipMagic = hasBinaryPrefix(res.body, [0x1f, 0x8b]);
      return gzipMagic && (!ct.includes("text/html") || cd.includes("attachment"));
    },
    evidence: () => "Archive gzip accessible publiquement (contenu non téléchargé)",
  },
  {
    path: "/db.sql",
    title: "Export SQL db.sql exposé",
    severity: "high",
    detect: (res) =>
      res.status === 200 &&
      !isHtmlResponse(res) &&
      /(?:^|\n)\s*(?:--|CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE)/i.test(res.text.slice(0, 4000)),
    evidence: () => "Fichier SQL accessible publiquement (contenu non affiché)",
  },
  {
    path: "/dump.sql",
    title: "Export SQL dump.sql exposé",
    severity: "high",
    detect: (res) =>
      res.status === 200 &&
      !isHtmlResponse(res) &&
      /(?:^|\n)\s*(?:--|CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE)/i.test(res.text.slice(0, 4000)),
    evidence: () => "Fichier SQL accessible publiquement (contenu non affiché)",
  },
  {
    path: "/actuator/env",
    title: "Endpoint Spring Boot Actuator /env exposé",
    severity: "high",
    detect: (res) =>
      res.status === 200 && /"propertySources"|"activeProfiles"|"systemProperties"/.test(res.text) && /^\s*[\[{]/.test(res.text),
    evidence: () => "Variables et propriétés de l'application exposées via Actuator",
  },
];

const LISTING_PATHS = ["/uploads/", "/files/", "/backup/", "/assets/"];

const HIGH_RISK_PORTS: Record<number, string> = {
  23: "Telnet",
  445: "SMB",
  1433: "SQL Server",
  1521: "Oracle",
  3306: "MySQL",
  3389: "RDP",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  9200: "Elasticsearch",
  11211: "Memcached",
  27017: "MongoDB",
};

const STANDARD_PORTS: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  25: "SMTP",
};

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

function looksLikeDirectoryListing(res: RawResponse): boolean {
  if (res.status !== 200) return false;
  const text = res.text.slice(0, 4000);
  return /<title>\s*(?:Index of \/|Directory listing for)/i.test(text) || /<h1>\s*Index of \//i.test(text);
}

export async function runDeepWebScan(base: URL, opts: DeepScanOptions = {}): Promise<DeepScanResult> {
  const findings: Finding[] = [];
  const progress = opts.onProgress ?? (() => {});
  const host = stripBrackets(base.hostname);
  const deepFacts: Record<string, unknown> = { ran: true };

  progress("Recherche de fichiers sensibles exposés…");
  const sensitiveResults = await mapPool(SENSITIVE_PROBES, 4, async (probeDef) => {
    const r = await probe(base, probeDef.path, opts);
    if (!r.res) return null;
    try {
      if (probeDef.detect(r.res)) {
        return {
          path: probeDef.path,
          title: probeDef.title,
          severity: probeDef.severity,
          evidence: sanitizeText(probeDef.evidence?.(r.res) ?? "Accessible publiquement", 200),
        };
      }
    } catch {
      // Detection error: treat as not exposed.
    }
    return null;
  });
  const exposed = sensitiveResults.filter((x): x is NonNullable<typeof x> => x !== null);
  deepFacts.filesTested = SENSITIVE_PROBES.length;
  deepFacts.exposedPaths = exposed.map((e) => e.path);

  if (exposed.length > 0) {
    const worst = exposed.some((e) => e.severity === "critical")
      ? "critical"
      : exposed.some((e) => e.severity === "high")
        ? "high"
        : "medium";
    findings.push({
      id: "web.deep.files",
      title: "Fichiers ou sauvegardes sensibles accessibles publiquement",
      category: ["web_data_exposure", "web_access_control"],
      status: "fail",
      severity: worst,
      detail: `${exposed.length} fichier(s)/endpoint(s) sensible(s) détecté(s) : ${exposed.map((e) => e.title).join(" ; ")}.`,
      recommendation:
        "Retirez ces fichiers du serveur web, bloquez leur accès au niveau du serveur ou du pare-feu, et faites immédiatement rotation des secrets qui auraient pu être exposés (mots de passe, clés API, jetons).",
      evidence: truncate(exposed.map((e) => `${e.path} — ${e.evidence}`).join(" | "), 600),
    });
  } else {
    findings.push({
      id: "web.deep.files",
      title: "Aucun fichier sensible courant accessible",
      category: ["web_data_exposure", "web_access_control"],
      status: "pass",
      severity: "info",
      detail: `${SENSITIVE_PROBES.length} chemins sensibles courants ont été testés sans exposition détectée.`,
      recommendation: "Aucune action requise. Continuez à ne pas versionner ni sauvegarder de secrets dans le dossier web.",
    });
  }

  progress("Vérification des listings d'annuaires…");
  const listingResults = await mapPool(LISTING_PATHS, 3, async (path) => {
    const r = await probe(base, path, opts);
    return r.res && looksLikeDirectoryListing(r.res) ? path : null;
  });
  const listings = listingResults.filter((p): p is string => p !== null);
  deepFacts.directoryListings = listings;
  if (listings.length > 0) {
    findings.push({
      id: "web.deep.directory_listing",
      title: "Listing d'annuaires activé",
      category: ["web_data_exposure", "web_misconfig"],
      status: "warn",
      severity: "medium",
      detail: `Un listing automatique des fichiers est visible sur : ${listings.join(", ")}.`,
      recommendation: "Désactivez l'indexation automatique des répertoires (Options -Indexes sur Apache, autoindex off sur Nginx) et supprimez les fichiers inutiles.",
      evidence: truncate(listings.join(", "), 200),
    });
  } else {
    findings.push({
      id: "web.deep.directory_listing",
      title: "Aucun listing d'annuaire courant détecté",
      category: ["web_data_exposure", "web_misconfig"],
      status: "pass",
      severity: "info",
      detail: `Aucun listing automatique détecté sur ${LISTING_PATHS.join(", ")}.`,
      recommendation: "Aucune action requise.",
    });
  }

  progress("Vérification WordPress / XML-RPC…");
  const [xmlrpcRes, wpUsersRes, readmeRes] = await Promise.all([
    probe(base, "/xmlrpc.php", opts),
    probe(base, "/wp-json/wp/v2/users", opts, { accept: "application/json" }),
    probe(base, "/readme.html", opts),
  ]);

  // XML-RPC
  let xmlrpcStatus: "active" | "blocked" | "absent" | "unknown" = "unknown";
  if (xmlrpcRes.res) {
    const r = xmlrpcRes.res;
    const body = r.text.slice(0, 3000);
    if (r.status === 405 && /XML-RPC server accepts POST requests only/i.test(body)) xmlrpcStatus = "active";
    else if (r.status === 200 && /XML-RPC/i.test(body) && !isHtmlResponse(r)) xmlrpcStatus = "active";
    else if (r.status === 403) xmlrpcStatus = "blocked";
    else xmlrpcStatus = "absent";
  }
  if (xmlrpcStatus === "active") {
    findings.push({
      id: "web.deep.xmlrpc",
      title: "XML-RPC WordPress actif",
      category: ["web_auth", "web_misconfig"],
      status: "warn",
      severity: "medium",
      detail: "Le fichier /xmlrpc.php répond comme un serveur XML-RPC actif. Il peut être utilisé pour des attaques par force brute ou d'amplification.",
      recommendation: "Désactivez XML-RPC s'il n'est pas utilisé (règle serveur ou plugin) ou limitez les tentatives et exigez des mots de passe forts/MFA.",
    });
  } else {
    findings.push({
      id: "web.deep.xmlrpc",
      title: "XML-RPC non actif ou bloqué",
      category: ["web_auth", "web_misconfig"],
      status: "pass",
      severity: "info",
      detail:
        xmlrpcStatus === "blocked"
          ? "L'accès à /xmlrpc.php est refusé (403)."
          : xmlrpcStatus === "absent"
            ? "Aucun serveur XML-RPC WordPress actif détecté."
            : "Impossible de déterminer l'état de XML-RPC (réponse inattendue).",
      recommendation: "Aucune action requise.",
    });
  }
  deepFacts.xmlrpc = xmlrpcStatus;

  // WordPress user enumeration
  let wpUserEnumeration = false;
  if (wpUsersRes.res) {
    const r = wpUsersRes.res;
    if (r.status === 200) {
      try {
        const parsed = JSON.parse(r.text);
        if (
          Array.isArray(parsed) &&
          parsed.some((u) => u && typeof u === "object" && ("slug" in u || "name" in u))
        ) {
          wpUserEnumeration = true;
        }
      } catch {
        // Not JSON: probably an HTML fallback.
      }
    }
  }
  deepFacts.wpUserEnumeration = wpUserEnumeration;
  if (wpUserEnumeration) {
    findings.push({
      id: "web.deep.wp_users",
      title: "Énumération des utilisateurs WordPress accessible",
      category: ["web_auth", "web_access_control"],
      status: "warn",
      severity: "high",
      detail: "L'API /wp-json/wp/v2/users expose publiquement la liste des comptes (slugs/noms), ce qui facilite la force brute ciblée.",
      recommendation: "Restreignez l'accès à l'API users, utilisez des identifiants de connexion non devinables, activez la limitation des tentatives et la 2FA.",
    });
  } else {
    findings.push({
      id: "web.deep.wp_users",
      title: "Pas d'énumération d'utilisateurs WordPress détectée",
      category: ["web_auth", "web_access_control"],
      status: "pass",
      severity: "info",
      detail: "L'endpoint /wp-json/wp/v2/users n'expose pas de liste d'utilisateurs (ou WordPress n'est pas utilisé).",
      recommendation: "Aucune action requise.",
    });
  }

  // WordPress readme/version disclosure
  let readmeVersion: string | undefined;
  if (readmeRes.res && readmeRes.res.status === 200) {
    const body = readmeRes.res.text.slice(0, 5000);
    if (/WordPress/i.test(body) && /<html|<!doctype/i.test(body)) {
      const m = /Version\s+([\d.]+)/i.exec(body);
      readmeVersion = m?.[1];
      findings.push({
        id: "web.deep.readme",
        title: "Page readme.html WordPress exposée",
        category: ["web_outdated", "web_misconfig"],
        status: "warn",
        severity: "low",
        detail: `La page /readme.html expose des informations sur WordPress${readmeVersion ? ` (version ${sanitizeText(readmeVersion, 20)})` : ""}.`,
        recommendation: "Supprimez ou bloquez l'accès à readme.html et gardez WordPress à jour.",
      });
    }
  }
  if (!readmeVersion) {
    findings.push({
      id: "web.deep.readme",
      title: "Aucune page readme.html WordPress exposée",
      category: ["web_outdated", "web_misconfig"],
      status: "pass",
      severity: "info",
      detail: "La page /readme.html n'expose pas de version de WordPress.",
      recommendation: "Aucune action requise.",
    });
  }
  deepFacts.readmeVersion = readmeVersion ?? null;

  // Ports
  progress("Vérification des ports réseau courants…");
  const ports = [...Object.keys(HIGH_RISK_PORTS), ...Object.keys(STANDARD_PORTS)].map(Number);
  const portResults = await mapPool(ports, 8, async (port) => ({
    port,
    open: await tcpOpen(host, port, Math.min(opts.timeoutMs ?? 1200, 1500)),
  }));
  const highRiskOpen = portResults.filter((p) => p.open && HIGH_RISK_PORTS[p.port]);
  const standardOpen = portResults.filter((p) => p.open && STANDARD_PORTS[p.port]);
  deepFacts.portsTested = ports;
  deepFacts.portsOpen = portResults.filter((p) => p.open).map((p) => p.port);

  if (highRiskOpen.length > 0) {
    findings.push({
      id: "web.deep.ports",
      title: "Ports sensibles accessibles publiquement",
      category: ["web_misconfig", "web_access_control", "web_data_exposure"],
      status: "fail",
      severity: "high",
      detail: `Les ports TCP suivants ont accepté une connexion depuis Internet : ${highRiskOpen.map((p) => `${p.port}/${HIGH_RISK_PORTS[p.port]}`).join(", ")}.`,
      recommendation:
        "Fermez ces ports au niveau du pare-feu/security group, écoutez uniquement sur 127.0.0.1 ou passez par un VPN/bastion. Les bases de données et services d'administration ne doivent pas être exposés publiquement.",
      evidence: highRiskOpen.map((p) => `${p.port}/${HIGH_RISK_PORTS[p.port]}`).join(", "),
    });
  } else if (standardOpen.length > 0) {
    findings.push({
      id: "web.deep.ports",
      title: "Ports standards ouverts (SSH/FTP/SMTP)",
      category: ["web_misconfig"],
      status: "info",
      severity: "info",
      detail: `Ports standards ouverts : ${standardOpen.map((p) => `${p.port}/${STANDARD_PORTS[p.port]}`).join(", ")}. Aucun port de base de données ou d'administration à risque élevé détecté.`,
      recommendation: "Vérifiez que ces accès sont restreints (clés SSH, MFA, pare-feu) et que FTP est remplacé par SFTP/FTPS si possible.",
    });
  } else {
    findings.push({
      id: "web.deep.ports",
      title: "Aucun port à risque courant accessible",
      category: ["web_misconfig", "web_access_control", "web_data_exposure"],
      status: "pass",
      severity: "info",
      detail: `${ports.length} ports courants testés en TCP : aucun n'a accepté de connexion (un filtrage silencieux est possible).`,
      recommendation: "Aucune action requise.",
    });
  }

  return {
    findings,
    facts: {
      deep: deepFacts,
    },
  };
}

export function summarizeDeepFacts(facts: Record<string, unknown>): Record<string, unknown> {
  const deep = facts.deep as Record<string, unknown> | undefined;
  if (!deep) return {};
  return {
    ran: deep.ran,
    filesTested: deep.filesTested,
    exposedPaths: deep.exposedPaths,
    directoryListings: deep.directoryListings,
    xmlrpc: deep.xmlrpc,
    wpUserEnumeration: deep.wpUserEnumeration,
    readmeVersion: deep.readmeVersion,
    portsOpen: deep.portsOpen,
  };
}
