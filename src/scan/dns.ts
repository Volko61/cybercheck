import { promises as dns } from "node:dns";
import type { Finding } from "../types.ts";
import { isIpAddress, sanitizeText, stripBrackets, truncate, unique } from "../util.ts";

export interface SpfInfo {
  records: string[];
  selected?: string;
  policy: "strict" | "soft" | "neutral" | "fail" | "none";
  lookupCount?: number;
}

export interface DmarcInfo {
  records: string[];
  selected?: string;
  policy?: string;
  pct?: number;
}

export interface DnsAnalysis {
  hostname: string;
  registrableDomain: string;
  isIp: boolean;
  resolved: boolean;
  ipv4: string[];
  ipv6: string[];
  mx: string[];
  spf?: SpfInfo;
  dmarc?: DmarcInfo;
  dkim: { checkedSelectors: string[]; foundSelectors: string[] };
  errors: string[];
}

const SECOND_LEVEL_TLDS = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "me.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.nz",
  "co.jp",
  "ne.jp",
  "or.jp",
  "co.kr",
  "or.kr",
  "com.br",
  "com.cn",
  "com.hk",
  "com.sg",
  "com.tw",
  "com.mx",
  "com.ar",
  "com.co",
  "com.pe",
  "com.ve",
  "com.tr",
  "com.ua",
  "com.pl",
  "co.za",
  "co.in",
  "co.id",
  "co.th",
  "co.il",
  "com.my",
  "com.ph",
  "com.vn",
  "com.eg",
  "com.sa",
  "com.pk",
  "com.ng",
]);

export function registrableDomain(hostname: string): string {
  const host = stripBrackets(hostname).toLowerCase().replace(/\.$/, "");
  if (isIpAddress(host)) return host;
  const labels = host.split(".").filter(Boolean);
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  if (SECOND_LEVEL_TLDS.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join(".");
  }
  return lastTwo;
}

async function timeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((resolve) => {
        timer = setTimeout(() => resolve(fallback), ms);
      }),
    ]);
  } catch {
    return fallback;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function resolveTxtSafe(name: string): Promise<string[]> {
  try {
    const records = await dns.resolveTxt(name);
    return records.map((chunks) => chunks.join(""));
  } catch {
    return [];
  }
}

async function resolveAnySafe<T>(fn: () => Promise<T>, fallback: T): Promise<T> {
  try {
    return await fn();
  } catch {
    return fallback;
  }
}

export function parseSpfInfo(records: string[]): SpfInfo {
  const spfRecords = unique(records.filter((r) => /^v=spf1(?:\s|$)/i.test(r.trim())));
  if (spfRecords.length === 0) return { records: [], policy: "none" };
  const selected = spfRecords[0];
  const tokens = selected.trim().split(/\s+/).slice(1).filter(Boolean);
  let policy: SpfInfo["policy"] = "fail";
  const allToken = tokens.find((t) => /^[+\-~?]?all$/i.test(t));
  if (!allToken) policy = "fail";
  else if (allToken.startsWith("-")) policy = "strict";
  else if (allToken.startsWith("~")) policy = "soft";
  else if (allToken.startsWith("?")) policy = "neutral";
  else if (allToken.startsWith("+") || allToken.toLowerCase() === "all") policy = "fail";
  const lookupMechanisms = tokens.filter((t) =>
    /^(include:|a(?::|\/|$)|mx(?::|\/|$)|ptr(?::|$)|exists:|redirect=)/i.test(t),
  );
  if (!allToken && policy === "fail") {
    // Missing "all" mechanism: neutral/undefined policy, treated as dangerous.
    policy = "fail";
  }
  return {
    records: spfRecords,
    selected,
    policy,
    lookupCount: lookupMechanisms.length,
  };
}

export function parseDmarcInfo(records: string[]): DmarcInfo {
  const dmarcRecords = unique(records.filter((r) => /^v=DMARC1\s*;/i.test(r.trim())));
  if (dmarcRecords.length === 0) return { records: [] };
  const selected = dmarcRecords[0];
  const policy = /(?:^|;)\s*p\s*=\s*([a-z]+)/i.exec(selected)?.[1]?.toLowerCase();
  const pctRaw = /(?:^|;)\s*pct\s*=\s*(\d{1,3})/i.exec(selected)?.[1];
  return {
    records: dmarcRecords,
    selected,
    policy,
    pct: pctRaw ? Number(pctRaw) : undefined,
  };
}

const DKIM_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "s1", "mail", "dkim"];

export async function analyzeDns(hostnameInput: string): Promise<DnsAnalysis> {
  const hostname = stripBrackets(hostnameInput).toLowerCase();
  const domain = registrableDomain(hostname);
  const errors: string[] = [];
  const isIp = isIpAddress(hostname);

  if (isIp) {
    return {
      hostname,
      registrableDomain: hostname,
      isIp: true,
      resolved: true,
      ipv4: hostname.includes(":") ? [] : [hostname],
      ipv6: hostname.includes(":") ? [hostname] : [],
      mx: [],
      dkim: { checkedSelectors: [], foundSelectors: [] },
      errors,
    };
  }

  const [ipv4, ipv6, mxRecords] = await Promise.all([
    resolveAnySafe(() => dns.resolve4(hostname), [] as string[]),
    resolveAnySafe(() => dns.resolve6(hostname), [] as string[]),
    resolveAnySafe(() => dns.resolveMx(domain), [] as { exchange: string; priority: number }[]),
  ]);
  const resolved = ipv4.length > 0 || ipv6.length > 0;
  if (!resolved) errors.push("Le domaine ne résout vers aucune adresse IP (A/AAAA).");
  const mx = mxRecords
    .sort((a, b) => a.priority - b.priority)
    .map((m) => sanitizeText(m.exchange, 120))
    .slice(0, 8);

  const txtNames = unique([hostname, domain]);
  const txtLists = await Promise.all(txtNames.map((n) => resolveTxtSafe(n)));
  const txtRecords = unique(txtLists.flat());
  const spf = parseSpfInfo(txtRecords);

  const dmarcNames = unique([`_dmarc.${hostname}`, `_dmarc.${domain}`]);
  const dmarcLists = await Promise.all(dmarcNames.map((n) => resolveTxtSafe(n)));
  const dmarcRecords = unique(dmarcLists.flat());
  const dmarc = parseDmarcInfo(dmarcRecords);

  const dkimLookups = await Promise.all(
    DKIM_SELECTORS.map(async (selector) => {
      const records = await timeout(resolveTxtSafe(`${selector}._domainkey.${domain}`), 2500, [] as string[]);
      const valid = records.some((r) => /(?:^|;)\s*p\s*=\s*[a-z0-9+/=]{20,}/i.test(r) || /v=DKIM1/i.test(r));
      return valid ? selector : null;
    }),
  );
  const foundSelectors = dkimLookups.filter((s): s is string => s !== null);
  if (foundSelectors.length === 0) {
    errors.push("Aucun sélecteur DKIM courant détecté (un sélecteur personnalisé est possible).");
  }

  return {
    hostname,
    registrableDomain: domain,
    isIp,
    resolved,
    ipv4,
    ipv6,
    mx,
    spf,
    dmarc,
    dkim: { checkedSelectors: DKIM_SELECTORS, foundSelectors },
    errors,
  };
}

export function dnsFindings(analysis: DnsAnalysis): Finding[] {
  const findings: Finding[] = [];
  const category = ["web_phishing_email"];

  if (analysis.isIp) {
    findings.push({
      id: "web.dns.resolution",
      title: "Cible identifiée par adresse IP",
      category: [],
      status: "info",
      severity: "info",
      detail: "La cible est une adresse IP : les contrôles DNS (SPF, DMARC, DKIM) ne s'appliquent pas.",
      recommendation: "Pour un site public, utilisez un nom de domaine afin de pouvoir auditer aussi la messagerie.",
    });
    return findings;
  }

  if (!analysis.resolved) {
    findings.push({
      id: "web.dns.resolution",
      title: "Le domaine ne résout pas (DNS)",
      category: [],
      status: "fail",
      severity: "critical",
      detail: "Aucune adresse A ou AAAA n'a été trouvée pour ce nom de domaine.",
      recommendation: "Vérifiez l'enregistrement DNS du domaine ou l'orthographe de l'adresse.",
    });
    return findings;
  }

  findings.push({
    id: "web.dns.resolution",
    title: "Résolution DNS du domaine",
    category: [],
    status: "pass",
    severity: "info",
    detail: `Le domaine résout (${analysis.ipv4.length} adresse(s) IPv4, ${analysis.ipv6.length} adresse(s) IPv6).`,
    recommendation: "Aucune action requise.",
  });

  // SPF
  const spf = analysis.spf;
  const hasMx = analysis.mx.length > 0;
  if (!spf || spf.records.length === 0) {
    findings.push({
      id: "web.email.spf",
      title: "Aucun enregistrement SPF",
      category,
      status: "warn",
      severity: hasMx ? "medium" : "low",
      detail:
        "Le domaine ne publie pas de record SPF. Un attaquant peut usurper l'adresse d'expédition dans des e-mails de hameçonnage.",
      recommendation:
        "Publiez un record TXT SPF (par exemple « v=spf1 include:votre-fournisseur -all ») listant uniquement les serveurs autorisés à envoyer du courrier.",
    });
  } else if (spf.records.length > 1) {
    findings.push({
      id: "web.email.spf",
      title: "Plusieurs enregistrements SPF",
      category,
      status: "fail",
      severity: "high",
      detail: `${spf.records.length} records SPF ont été détectés. Plusieurs SPF rendent la politique invalide (permerror).`,
      recommendation: "Fusionnez les règles en un seul record SPF et supprimez les doublons.",
      evidence: sanitizeText(spf.records.join(" | "), 400),
    });
  } else if (spf.policy === "fail") {
    findings.push({
      id: "web.email.spf",
      title: "Politique SPF permissive ou absente",
      category,
      status: "fail",
      severity: "high",
      detail:
        "Le record SPF ne se termine pas par une politique restrictive (-all, ~all, ?all) ou autorise trop largement l'envoi (+all / all).",
      recommendation: "Terminez le record SPF par « -all » après avoir listé tous les serveurs légitimes.",
      evidence: sanitizeText(spf.selected ?? "", 400),
    });
  } else if (spf.policy === "neutral" || spf.policy === "soft") {
    findings.push({
      id: "web.email.spf",
      title: `Politique SPF ${spf.policy === "soft" ? "souple (~all)" : "neutre (?all)"}`,
      category,
      status: "warn",
      severity: spf.policy === "soft" ? "low" : "medium",
      detail:
        spf.policy === "soft"
          ? "SPF en ~all : les serveurs non autorisés sont marqués mais pas rejetés, ce qui laisse passer davantage de courrier usurpé."
          : "SPF en ?all : aucun serveur n'est explicitement autorisé ou refusé.",
      recommendation: "Passez à « -all » et combinez avec DMARC pour rejeter les usurpations.",
      evidence: sanitizeText(spf.selected ?? "", 400),
    });
  } else if ((spf.lookupCount ?? 0) > 10) {
    findings.push({
      id: "web.email.spf",
      title: "SPF trop complexe (> 10 lookups DNS)",
      category,
      status: "warn",
      severity: "medium",
      detail: `Le record SPF contient ${spf.lookupCount} mécanismes nécessitant une résolution DNS, au-delà de la limite de 10 : risque de permerror.`,
      recommendation: "Réduisez les includes ou utilisez un service de gestion SPF pour rester sous la limite de 10 lookups.",
      evidence: sanitizeText(spf.selected ?? "", 400),
    });
  } else {
    findings.push({
      id: "web.email.spf",
      title: "Enregistrement SPF présent et strict",
      category,
      status: "pass",
      severity: "info",
      detail: "Un record SPF unique avec politique restrictive (-all) protège contre l'usurpation simple.",
      recommendation: "Aucune action requise.",
      evidence: sanitizeText(spf.selected ?? "", 400),
    });
  }

  // DMARC
  const dmarc = analysis.dmarc;
  if (!dmarc || dmarc.records.length === 0) {
    findings.push({
      id: "web.email.dmarc",
      title: "Aucune politique DMARC",
      category,
      status: "warn",
      severity: hasMx ? "medium" : "low",
      detail:
        "Aucun record _dmarc n'est publié. Les destinataires ne savent pas quoi faire des e-mails qui échouent SPF/DKIM.",
      recommendation:
        "Publiez un record TXT « _dmarc » (par exemple « v=DMARC1; p=reject; rua=mailto:dmarc@votre-domaine »), en commençant éventuellement par p=none pour surveiller.",
    });
  } else if (dmarc.records.length > 1) {
    findings.push({
      id: "web.email.dmarc",
      title: "Plusieurs enregistrements DMARC",
      category,
      status: "fail",
      severity: "high",
      detail: `${dmarc.records.length} records DMARC ont été détectés ; un seul est autorisé.`,
      recommendation: "Supprimez les records DMARC en double et conservez une seule politique.",
      evidence: sanitizeText(dmarc.records.join(" | "), 400),
    });
  } else if (dmarc.policy === "none") {
    findings.push({
      id: "web.email.dmarc",
      title: "DMARC en mode surveillance uniquement (p=none)",
      category,
      status: "warn",
      severity: "medium",
      detail: "La politique DMARC est p=none : les e-mails usurpés ne sont pas rejetés.",
      recommendation: "Après analyse des rapports, passez à p=quarantine puis p=reject.",
      evidence: sanitizeText(dmarc.selected ?? "", 400),
    });
  } else if (dmarc.policy === "quarantine" && (dmarc.pct === undefined || dmarc.pct < 100)) {
    findings.push({
      id: "web.email.dmarc",
      title: "DMARC appliqué partiellement (pct < 100)",
      category,
      status: "warn",
      severity: "low",
      detail: `La politique DMARC est quarantine avec pct=${dmarc.pct ?? "100"} : une partie des messages n'est pas filtrée.`,
      recommendation: "Montez progressivement pct à 100 puis passez à p=reject.",
      evidence: sanitizeText(dmarc.selected ?? "", 300),
    });
  } else if (dmarc.policy === "reject" || dmarc.policy === "quarantine") {
    findings.push({
      id: "web.email.dmarc",
      title: `Politique DMARC active (p=${dmarc.policy})`,
      category,
      status: "pass",
      severity: "info",
      detail: `DMARC est configuré avec la politique ${dmarc.policy}.`,
      recommendation: dmarc.policy === "quarantine" ? "Envisagez p=reject une fois la configuration validée." : "Aucune action requise.",
      evidence: sanitizeText(dmarc.selected ?? "", 400),
    });
  } else {
    findings.push({
      id: "web.email.dmarc",
      title: "Politique DMARC non reconnue",
      category,
      status: "warn",
      severity: "medium",
      detail: `La politique DMARC détectée est « ${sanitizeText(dmarc.policy ?? "absente", 40)} », ce qui n'est pas une des valeurs attendues (none, quarantine, reject).`,
      recommendation: "Corrigez le record DMARC pour utiliser p=none, p=quarantine ou p=reject.",
      evidence: sanitizeText(dmarc.selected ?? "", 400),
    });
  }

  // DKIM
  if (analysis.dkim.foundSelectors.length > 0) {
    findings.push({
      id: "web.email.dkim",
      title: "Signature DKIM détectée",
      category,
      status: "pass",
      severity: "info",
      detail: `Un ou plusieurs sélecteurs DKIM courants sont configurés (${analysis.dkim.foundSelectors.join(", ")}).`,
      recommendation: "Aucune action requise.",
    });
  } else {
    findings.push({
      id: "web.email.dkim",
      title: "DKIM non détecté via les sélecteurs courants",
      category,
      status: "unknown",
      severity: "medium",
      detail:
        "Aucun enregistrement DKIM n'a été trouvé pour les sélecteurs standards (default, google, selector1, k1, s1, mail, dkim). Un sélecteur personnalisé peut être utilisé.",
      recommendation:
        "Vérifiez dans votre fournisseur d'e-mail que DKIM est activé et publiez la clé publique correspondante.",
    });
  }

  return findings;
}

export function dnsSummaryForFacts(analysis: DnsAnalysis): Record<string, unknown> {
  return {
    registrableDomain: analysis.registrableDomain,
    resolved: analysis.resolved,
    ipv4Count: analysis.ipv4.length,
    ipv6Count: analysis.ipv6.length,
    mx: analysis.mx.slice(0, 5),
    spf: analysis.spf?.selected ? truncate(sanitizeText(analysis.spf.selected, 400), 400) : null,
    spfPolicy: analysis.spf?.policy ?? "none",
    dmarc: analysis.dmarc?.selected ? truncate(sanitizeText(analysis.dmarc.selected, 400), 400) : null,
    dmarcPolicy: analysis.dmarc?.policy ?? null,
    dkimSelectorsFound: analysis.dkim.foundSelectors,
    dnsErrors: analysis.errors,
  };
}
