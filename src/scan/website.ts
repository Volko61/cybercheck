import type { Finding, ScanResult, Severity } from "../types.ts";
import {
  sanitizeText,
  severityRank,
  stripBrackets,
  truncate,
  unique,
} from "../util.ts";
import { finalizeResult } from "../scoring.ts";
import { analyzeDns, dnsFindings, dnsSummaryForFacts } from "./dns.ts";
import { inspectTls } from "./tls.ts";
import {
  errorCode,
  errorMessage,
  headerString,
  isRedirectStatus,
  isTlsCertificateError,
  parseSetCookieHeaders,
  requestUrl,
  type RawResponse,
} from "./http.ts";
import {
  analyzeCsp,
  analyzeHeadersTech,
  analyzeHsts,
  analyzeReferrerPolicy,
  hasInfoLeakBanner,
  isValidXFrameOptions,
} from "./headers.ts";
import { analyzeHtml, type HtmlAnalysis } from "./html.ts";
import { runDeepWebScan } from "./deep.ts";

export interface WebsiteScanOptions {
  deep?: boolean;
  timeoutMs?: number;
  onProgress?: (message: string) => void;
}

export interface NormalizedWebsiteTarget {
  url: URL;
  hostname: string;
  explicitScheme: boolean;
  input: string;
}

export function normalizeWebsiteTarget(input: string): NormalizedWebsiteTarget {
  const trimmed = input.trim();
  if (!trimmed) throw new Error("Adresse de site manquante.");
  const explicitScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed);
  let candidate = trimmed;
  if (!explicitScheme) candidate = `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    throw new Error("Adresse de site invalide.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Seules les adresses http:// et https:// sont prises en charge.");
  }
  if (!parsed.hostname) throw new Error("Nom de domaine manquant.");
  parsed.username = "";
  parsed.password = "";
  parsed.hash = "";
  parsed.search = "";
  parsed.pathname = "/";
  return {
    url: new URL(parsed.origin + "/"),
    hostname: stripBrackets(parsed.hostname),
    explicitScheme,
    input: trimmed,
  };
}

function sanitizeUrlForFacts(value: string): string {
  try {
    const u = new URL(value);
    return truncate(sanitizeText(`${u.protocol}//${u.host}${u.pathname}`, 300), 300);
  } catch {
    return truncate(sanitizeText(value, 300), 300);
  }
}

function evidence(value: unknown, max = 300): string {
  return truncate(sanitizeText(value, max), max);
}

function looksLikeHtml(res: RawResponse): boolean {
  const ct = (headerString(res.headers, "content-type") ?? "").toLowerCase();
  if (ct.includes("text/html") || ct.includes("application/xhtml")) return true;
  return /^\s*<!doctype html|^\s*<html/i.test(res.text.slice(0, 300));
}

function isSessionCookie(name: string): boolean {
  return /sess|sid|auth|token|jwt|login|remember|csrf|xsrf/i.test(name);
}

interface CorsCheck {
  finding: Finding;
  facts: Record<string, unknown>;
}

async function checkCors(
  url: string,
  rejectUnauthorized: boolean,
  timeoutMs: number,
): Promise<CorsCheck> {
  const testOrigin = "https://cybercheck.invalid";
  try {
    const res = await requestUrl(url, {
      method: "GET",
      followRedirects: false,
      readBody: false,
      timeoutMs: Math.min(timeoutMs, 8000),
      rejectUnauthorized,
      headers: { origin: testOrigin },
    });
    const allowOrigin = headerString(res.headers, "access-control-allow-origin");
    const allowCredentials = (headerString(res.headers, "access-control-allow-credentials") ?? "").toLowerCase() === "true";
    const facts = {
      testedOrigin: testOrigin,
      allowOrigin: allowOrigin ? sanitizeText(allowOrigin, 120) : null,
      allowCredentials,
      httpStatus: res.status,
    };
    if (allowOrigin === testOrigin && allowCredentials) {
      return {
        facts,
        finding: {
          id: "web.headers.cors",
          title: "CORS reflète n'importe quelle origine avec credentials",
          category: ["web_access_control"],
          status: "fail",
          severity: "high",
          detail:
            "Le serveur renvoie l'origine de test dans Access-Control-Allow-Origin avec Access-Control-Allow-Credentials: true. Un site malveillant peut lire des réponses authentifiées.",
          recommendation:
            "Utilisez une liste blanche stricte d'origines autorisées, ne reflétez jamais l'en-tête Origin brut et n'activez Allow-Credentials que pour des origines de confiance.",
          evidence: `Access-Control-Allow-Origin: ${sanitizeText(allowOrigin, 80)} | Allow-Credentials: true`,
        },
      };
    }
    if (allowOrigin === testOrigin) {
      return {
        facts,
        finding: {
          id: "web.headers.cors",
          title: "CORS reflète n'importe quelle origine",
          category: ["web_access_control"],
          status: "warn",
          severity: "medium",
          detail:
            "Le serveur renvoie l'origine de test dans Access-Control-Allow-Origin. Sans credentials l'impact est limité, mais cela peut exposer des données publiques ou mal protégées.",
          recommendation:
            "Restreignez Access-Control-Allow-Origin aux origines réellement utilisées par vos applications.",
          evidence: `Access-Control-Allow-Origin: ${sanitizeText(allowOrigin, 80)}`,
        },
      };
    }
    if (allowOrigin === "*" && allowCredentials) {
      return {
        facts,
        finding: {
          id: "web.headers.cors",
          title: "CORS wildcard avec credentials",
          category: ["web_access_control"],
          status: "warn",
          severity: "medium",
          detail:
            "Access-Control-Allow-Origin vaut * avec Allow-Credentials: true. Les navigateurs bloquent cette combinaison, mais la configuration est dangereuse et à corriger.",
          recommendation: "Définissez des origines explicites et supprimez Allow-Credentials: true si les cookies ne sont pas nécessaires.",
        },
      };
    }
    if (allowOrigin === "*") {
      return {
        facts,
        finding: {
          id: "web.headers.cors",
          title: "CORS public sans credentials",
          category: ["web_access_control"],
          status: "pass",
          severity: "info",
          detail: "Access-Control-Allow-Origin vaut * sans Allow-Credentials. C'est acceptable pour une API publique, à surveiller pour des données sensibles.",
          recommendation: "Vérifiez que les endpoints ainsi exposés ne renvoient aucune donnée privée.",
        },
      };
    }
    return {
      facts,
      finding: {
        id: "web.headers.cors",
        title: "Pas de réflexion CORS arbitraire détectée",
        category: ["web_access_control"],
        status: "pass",
        severity: "info",
        detail: allowOrigin
          ? `Access-Control-Allow-Origin est fixé à une origine précise (${sanitizeText(allowOrigin, 80)}).`
          : "Aucun en-tête CORS permissif renvoyé pour une origine tierce.",
        recommendation: "Aucune action requise.",
      },
    };
  } catch (err) {
    return {
      facts: { error: sanitizeText(errorMessage(err), 160) },
      finding: {
        id: "web.headers.cors",
        title: "Test CORS non concluant",
        category: ["web_access_control"],
        status: "unknown",
        severity: "low",
        detail: `La requête de test CORS a échoué : ${sanitizeText(errorMessage(err), 160)}.`,
        recommendation: "Vérifiez manuellement les en-têtes CORS des endpoints sensibles.",
      },
    };
  }
}

function buildTlsFindings(tls: Awaited<ReturnType<typeof inspectTls>>, hostname: string, httpsPort: number): Finding[] {
  const findings: Finding[] = [];
  if (!tls.connected) {
    findings.push({
      id: "web.https.available",
      title: "HTTPS indisponible ou handshake TLS impossible",
      category: ["web_crypto"],
      status: "fail",
      severity: "critical",
      detail: `Impossible d'établir une connexion HTTPS/TLS sur ${hostname}:${httpsPort} : ${sanitizeText(tls.error ?? "erreur inconnue", 200)}.`,
      recommendation:
        "Activez HTTPS avec un certificat valide (Let's Encrypt ou autorité reconnue), supportez au moins TLS 1.2 et redirigez tout le trafic HTTP vers HTTPS.",
    });
    return findings;
  }

  findings.push({
    id: "web.https.available",
    title: "HTTPS disponible",
    category: ["web_crypto"],
    status: "pass",
    severity: "info",
    detail: `Connexion TLS réussie sur ${hostname}:${httpsPort} (${tls.protocol ?? "protocol inconnu"}${tls.cipher ? `, ${tls.cipher}` : ""}).`,
    recommendation: "Aucune action requise.",
  });

  // Protocol versions
  const legacySupported: string[] = [];
  if (tls.legacyTls10 === "supported") legacySupported.push("TLS 1.0");
  if (tls.legacyTls11 === "supported") legacySupported.push("TLS 1.1");
  if (legacySupported.length > 0) {
    findings.push({
      id: "web.tls.protocol",
      title: "Protocoles TLS obsolètes encore acceptés",
      category: ["web_crypto"],
      status: "fail",
      severity: "high",
      detail: `Le serveur accepte ${legacySupported.join(" et ")} en plus de ${tls.protocol ?? "TLS"}. Ces protocoles sont obsolètes et vulnérables.`,
      recommendation: "Désactivez TLS 1.0 et TLS 1.1 côté serveur et ne conservez que TLS 1.2 et TLS 1.3 avec des suites modernes.",
    });
  } else if (tls.legacyTls10 === "unknown" || tls.legacyTls11 === "unknown") {
    findings.push({
      id: "web.tls.protocol",
      title: "Test des anciens protocoles TLS non concluant",
      category: ["web_crypto"],
      status: "unknown",
      severity: "medium",
      detail: `Le serveur négocie ${tls.protocol ?? "TLS"}, mais le test des protocoles TLS 1.0/1.1 n'a pas pu aboutir depuis ce client.`,
      recommendation: "Vérifiez la configuration TLS avec un outil dédié (SSL Labs) pour confirmer que TLS 1.0/1.1 sont désactivés.",
    });
  } else if (!["TLSv1.2", "TLSv1.3"].includes(tls.protocol ?? "")) {
    findings.push({
      id: "web.tls.protocol",
      title: "Version TLS négociée obsolète",
      category: ["web_crypto"],
      status: "fail",
      severity: "high",
      detail: `Le serveur a négocié ${tls.protocol ?? "une version TLS inconnue"} au lieu de TLS 1.2/1.3.`,
      recommendation: "Configurez le serveur pour n'accepter que TLS 1.2 minimum (idéalement TLS 1.2 + TLS 1.3).",
    });
  } else {
    findings.push({
      id: "web.tls.protocol",
      title: "Configuration TLS moderne",
      category: ["web_crypto"],
      status: "pass",
      severity: "info",
      detail: `${tls.protocol} négocié ; TLS 1.0 et TLS 1.1 refusés.`,
      recommendation: "Aucune action requise.",
    });
  }

  // Certificate
  const cert = tls.cert;
  if (!cert) {
    findings.push({
      id: "web.tls.certificate",
      title: "Certificat TLS non récupéré",
      category: ["web_crypto"],
      status: "unknown",
      severity: "medium",
      detail: "La connexion TLS a réussi mais aucun certificat exploitable n'a pu être lu.",
      recommendation: "Vérifiez le certificat présenté par le serveur avec un outil TLS dédié.",
    });
    return findings;
  }

  const issues: string[] = [];
  if (cert.expired) issues.push("certificat expiré");
  if (cert.notYetValid) issues.push("certificat pas encore valide");
  if (cert.selfSigned) issues.push("certificat auto-signé");
  if (cert.hostnameValid === false) {
    issues.push(`nom d'hôte invalide${cert.hostnameError ? ` (${cert.hostnameError})` : ""}`);
  }
  if (
    cert.authorized === false &&
    !cert.selfSigned &&
    !cert.expired &&
    !cert.notYetValid &&
    cert.hostnameValid !== false
  ) {
    issues.push(`chaîne de confiance non approuvée${cert.authorizationError ? ` (${cert.authorizationError})` : ""}`);
  }

  const certEvidence = [
    cert.issuer ? `émetteur: ${cert.issuer}` : null,
    cert.subject ? `sujet: ${cert.subject}` : null,
    cert.validTo ? `expire: ${cert.validTo}` : null,
    cert.daysRemaining !== undefined ? `jours restants: ${cert.daysRemaining}` : null,
  ]
    .filter(Boolean)
    .join(" | ");

  if (issues.length > 0) {
    findings.push({
      id: "web.tls.certificate",
      title: "Certificat TLS invalide ou non approuvé",
      category: ["web_crypto"],
      status: "fail",
      severity: "critical",
      detail: `Problème(s) détecté(s) : ${issues.join(", ")}.`,
      recommendation:
        "Renouvelez le certificat auprès d'une autorité reconnue, installez la chaîne intermédiaire complète et assurez-vous que le nom d'hôte correspond au certificat.",
      evidence: evidence(certEvidence),
    });
  } else if (cert.daysRemaining !== undefined && cert.daysRemaining <= 14) {
    findings.push({
      id: "web.tls.certificate",
      title: "Certificat TLS expirant dans moins de 14 jours",
      category: ["web_crypto"],
      status: "warn",
      severity: "high",
      detail: `Le certificat expire dans ${cert.daysRemaining} jour(s) (${cert.validTo ?? "date inconnue"}).`,
      recommendation: "Renouvelez et déployez le certificat immédiatement, puis automatisez le renouvellement.",
      evidence: evidence(certEvidence),
    });
  } else if (cert.daysRemaining !== undefined && cert.daysRemaining <= 30) {
    findings.push({
      id: "web.tls.certificate",
      title: "Certificat TLS expirant bientôt",
      category: ["web_crypto"],
      status: "warn",
      severity: "medium",
      detail: `Le certificat expire dans ${cert.daysRemaining} jour(s) (${cert.validTo ?? "date inconnue"}).`,
      recommendation: "Planifiez le renouvellement et vérifiez que le renouvellement automatique fonctionne.",
      evidence: evidence(certEvidence),
    });
  } else {
    findings.push({
      id: "web.tls.certificate",
      title: "Certificat TLS valide",
      category: ["web_crypto"],
      status: "pass",
      severity: "info",
      detail: `Certificat approuvé${cert.daysRemaining !== undefined ? `, valide encore ${cert.daysRemaining} jour(s)` : ""}.`,
      recommendation: "Aucune action requise.",
      evidence: evidence(certEvidence),
    });
  }

  return findings;
}

async function checkHttpRedirect(base: URL, explicitHttpInput: boolean, timeoutMs: number): Promise<Finding> {
  const httpProbe = new URL(base.toString());
  httpProbe.protocol = "http:";
  if (explicitHttpInput && base.port) httpProbe.port = base.port;
  else httpProbe.port = "";
  httpProbe.pathname = "/";

  try {
    const res = await requestUrl(httpProbe.toString(), {
      method: "GET",
      followRedirects: false,
      readBody: false,
      timeoutMs: Math.min(timeoutMs, 6000),
    });
    const location = headerString(res.headers, "location");
    if (isRedirectStatus(res.status) && location) {
      let target: URL | null = null;
      try {
        target = new URL(location, httpProbe);
      } catch {
        target = null;
      }
      if (target && target.protocol === "https:") {
        return {
          id: "web.http.redirect",
          title: "HTTP redirige vers HTTPS",
          category: ["web_crypto"],
          status: "pass",
          severity: "info",
          detail: `Le port HTTP répond avec une redirection ${res.status} vers HTTPS${res.status === 301 || res.status === 308 ? "" : " (redirection temporaire, préférez 301/308)"}.`,
          recommendation: "Aucune action requise. Utilisez idéalement une redirection permanente 301 ou 308.",
        };
      }
      return {
        id: "web.http.redirect",
        title: "HTTP accessible sans redirection vers HTTPS",
        category: ["web_crypto"],
        status: "warn",
        severity: "medium",
        detail: `Le port HTTP renvoie une redirection ${res.status} mais pas vers HTTPS (${location ? sanitizeText(location, 160) : "destination absente"}).`,
        recommendation: "Redirigez tout le trafic HTTP vers l'URL HTTPS avec un code 301 ou 308.",
      };
    }
    if (res.status >= 500) {
      return {
        id: "web.http.redirect",
        title: "Port HTTP accessible sans redirection HTTPS",
        category: ["web_crypto"],
        status: "warn",
        severity: "low",
        detail: `Le port HTTP répond avec une erreur serveur ${res.status}, sans redirection vers HTTPS.`,
        recommendation: "Redirigez tout le trafic HTTP vers HTTPS et n'exposez pas d'application en clair.",
      };
    }
    if (res.status >= 400) {
      return {
        id: "web.http.redirect",
        title: "Port HTTP accessible sans redirection HTTPS",
        category: ["web_crypto"],
        status: "warn",
        severity: "low",
        detail: `Le port HTTP répond ${res.status} sans redirection vers HTTPS.`,
        recommendation: "Redirigez tout le trafic HTTP vers HTTPS avec un code 301 ou 308.",
      };
    }
    return {
      id: "web.http.redirect",
      title: "Site accessible en HTTP sans redirection vers HTTPS",
      category: ["web_crypto"],
      status: "fail",
      severity: "high",
      detail: `Le port HTTP répond ${res.status} en clair sans rediriger vers HTTPS.`,
      recommendation:
        "Mettez en place une redirection permanente (301/308) de http:// vers https:// pour tout le site et activez HSTS.",
    };
  } catch (err) {
    const code = errorCode(err) ?? "";
    if (/ECONNREFUSED|EHOSTUNREACH|ENETUNREACH/i.test(code)) {
      return {
        id: "web.http.redirect",
        title: "Port HTTP fermé",
        category: ["web_crypto"],
        status: "pass",
        severity: "info",
        detail: "Le port HTTP (80) refuse les connexions : aucun trafic en clair n'est servi.",
        recommendation: "Aucune action requise.",
      };
    }
    if (/ENOTFOUND|EAI_AGAIN|ETIMEDOUT/i.test(code)) {
      return {
        id: "web.http.redirect",
        title: "Test de redirection HTTP non concluant",
        category: ["web_crypto"],
        status: "unknown",
        severity: "low",
        detail: `Le test HTTP a échoué : ${sanitizeText(errorMessage(err), 160)}.`,
        recommendation: "Vérifiez manuellement que http:// redirige bien vers https://.",
      };
    }
    return {
      id: "web.http.redirect",
      title: "Test de redirection HTTP non concluant",
      category: ["web_crypto"],
      status: "unknown",
      severity: "low",
      detail: `Le test HTTP a échoué : ${sanitizeText(errorMessage(err), 160)}.`,
      recommendation: "Vérifiez manuellement que http:// redirige bien vers https://.",
    };
  }
}

function buildHeaderFindings(
  res: RawResponse,
  html: HtmlAnalysis | undefined,
  isHttpsPage: boolean,
): { findings: Finding[]; headerFacts: Record<string, unknown>; cookieFacts: Record<string, unknown> } {
  const findings: Finding[] = [];
  const headers = res.headers;

  // HSTS
  if (isHttpsPage) {
    const hsts = analyzeHsts(headerString(headers, "strict-transport-security"));
    if (!hsts.present) {
      findings.push({
        id: "web.headers.hsts",
        title: "En-tête HSTS absent",
        category: ["web_crypto"],
        status: "warn",
        severity: "medium",
        detail: "Strict-Transport-Security n'est pas envoyé. Le navigateur peut être forcé vers HTTP lors de la première visite.",
        recommendation: "Ajoutez « Strict-Transport-Security: max-age=31536000; includeSubDomains » une fois HTTPS validé partout.",
      });
    } else if (hsts.maxAge === undefined || hsts.maxAge < 15_552_000) {
      findings.push({
        id: "web.headers.hsts",
        title: "HSTS trop court ou invalide",
        category: ["web_crypto"],
        status: "warn",
        severity: "low",
        detail: `HSTS est présent avec max-age=${hsts.maxAge ?? "absent"} (recommandé : au moins 15 552 000 secondes, soit 180 jours).`,
        recommendation: "Augmentez max-age à au moins 15552000 (idéalement 31536000) et ajoutez includeSubDomains.",
      });
    } else {
      findings.push({
        id: "web.headers.hsts",
        title: "HSTS actif",
        category: ["web_crypto"],
        status: "pass",
        severity: "info",
        detail: `Strict-Transport-Security actif (max-age=${hsts.maxAge}${hsts.includeSubDomains ? ", includeSubDomains" : ""}).`,
        recommendation: hsts.includeSubDomains ? "Aucune action requise." : "Envisagez d'ajouter includeSubDomains si tous les sous-domaines sont en HTTPS.",
      });
    }
  }

  // CSP
  const csp = analyzeCsp(headerString(headers, "content-security-policy"));
  if (!csp.present) {
    findings.push({
      id: "web.headers.csp",
      title: "Content-Security-Policy absente",
      category: ["web_injection", "web_misconfig"],
      status: "warn",
      severity: "medium",
      detail: "Aucune CSP n'est envoyée : le navigateur n'a pas de défense en profondeur contre l'injection de scripts (XSS).",
      recommendation:
        "Déployez une CSP restrictive (par exemple default-src 'self'; script-src 'self' 'nonce-…'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'), en commençant par Report-Only si nécessaire.",
    });
  } else {
    const weaknesses: string[] = [];
    if (csp.unsafeInline) weaknesses.push("'unsafe-inline' sans nonce/hash");
    if (csp.unsafeEval) weaknesses.push("'unsafe-eval'");
    if (weaknesses.length > 0) {
      findings.push({
        id: "web.headers.csp",
        title: "CSP présente mais affaiblie",
        category: ["web_injection", "web_misconfig"],
        status: "warn",
        severity: csp.unsafeInline ? "medium" : "low",
        detail: `La CSP est présente mais contient : ${weaknesses.join(", ")}.`,
        recommendation: "Supprimez 'unsafe-inline' et 'unsafe-eval' en utilisant des nonces/hashes ou des scripts externes de confiance.",
        evidence: evidence(csp.value, 260),
      });
    } else {
      findings.push({
        id: "web.headers.csp",
        title: "Content-Security-Policy présente",
        category: ["web_injection", "web_misconfig"],
        status: "pass",
        severity: "info",
        detail: "Une politique CSP est envoyée sans 'unsafe-inline' ni 'unsafe-eval' détecté dans la politique de scripts.",
        recommendation: "Aucune action requise.",
        evidence: evidence(csp.value, 260),
      });
    }
  }

  // Clickjacking
  const xfo = headerString(headers, "x-frame-options");
  const xfoOk = isValidXFrameOptions(xfo);
  if (xfoOk || csp.frameAncestorsProtected) {
    findings.push({
      id: "web.headers.clickjacking",
      title: "Protection contre le clickjacking active",
      category: ["web_clickjacking", "web_misconfig"],
      status: "pass",
      severity: "info",
      detail: xfoOk
        ? `X-Frame-Options est défini (${sanitizeText(xfo, 40)}).`
        : "La directive CSP frame-ancestors protège contre l'intégration en iframe.",
      recommendation: "Aucune action requise.",
    });
  } else {
    findings.push({
      id: "web.headers.clickjacking",
      title: "Protection clickjacking absente",
      category: ["web_clickjacking", "web_misconfig"],
      status: "warn",
      severity: "medium",
      detail: "Ni X-Frame-Options valide (DENY/SAMEORIGIN) ni CSP frame-ancestors ne protègent la page contre l'intégration en iframe.",
      recommendation: "Ajoutez « X-Frame-Options: DENY » (ou SAMEORIGIN) et/ou la directive CSP « frame-ancestors 'none' ».",
    });
  }

  // X-Content-Type-Options
  const xcto = (headerString(headers, "x-content-type-options") ?? "").toLowerCase();
  if (xcto.includes("nosniff")) {
    findings.push({
      id: "web.headers.nosniff",
      title: "X-Content-Type-Options: nosniff actif",
      category: ["web_misconfig", "web_integrity"],
      status: "pass",
      severity: "info",
      detail: "Le navigateur ne devinera pas le type MIME des ressources.",
      recommendation: "Aucune action requise.",
    });
  } else {
    findings.push({
      id: "web.headers.nosniff",
      title: "X-Content-Type-Options manquant",
      category: ["web_misconfig", "web_integrity"],
      status: "warn",
      severity: "low",
      detail: "Sans nosniff, certains navigateurs peuvent interpréter un fichier comme un autre type (MIME sniffing).",
      recommendation: "Ajoutez l'en-tête « X-Content-Type-Options: nosniff ».",
    });
  }

  // Referrer-Policy
  const referrer = analyzeReferrerPolicy(headerString(headers, "referrer-policy"));
  if (!referrer.present) {
    findings.push({
      id: "web.headers.referrer",
      title: "Referrer-Policy absente",
      category: ["web_misconfig"],
      status: "warn",
      severity: "low",
      detail: "Aucune politique de référent n'est définie ; les URL complètes peuvent fuiter vers des sites tiers.",
      recommendation: "Ajoutez « Referrer-Policy: strict-origin-when-cross-origin » (ou no-referrer).",
    });
  } else if (referrer.weak) {
    findings.push({
      id: "web.headers.referrer",
      title: "Referrer-Policy trop permissive",
      category: ["web_misconfig"],
      status: "warn",
      severity: "medium",
      detail: "La politique contient unsafe-url : l'URL complète (parfois avec des jetons) peut être envoyée à des sites tiers.",
      recommendation: "Remplacez-la par strict-origin-when-cross-origin ou no-referrer.",
    });
  } else {
    findings.push({
      id: "web.headers.referrer",
      title: "Referrer-Policy présente",
      category: ["web_misconfig"],
      status: "pass",
      severity: "info",
      detail: "Une politique de référent est configurée.",
      recommendation: "Aucune action requise.",
    });
  }

  // Permissions-Policy
  const permissions = headerString(headers, "permissions-policy");
  if (permissions) {
    findings.push({
      id: "web.headers.permissions",
      title: "Permissions-Policy présente",
      category: ["web_misconfig"],
      status: "pass",
      severity: "info",
      detail: "Permissions-Policy restreint certaines API navigateur.",
      recommendation: "Aucune action requise.",
    });
  } else {
    findings.push({
      id: "web.headers.permissions",
      title: "Permissions-Policy absente",
      category: ["web_misconfig"],
      status: "warn",
      severity: "low",
      detail: "Aucune Permissions-Policy n'est définie pour restreindre caméra, micro, géolocalisation, etc.",
      recommendation: "Ajoutez une Permissions-Policy minimale (par exemple camera=(), microphone=(), geolocation=()).",
    });
  }

  // Banners
  const banners = hasInfoLeakBanner(headers);
  if (banners.leaked) {
    findings.push({
      id: "web.headers.banners",
      title: "Bannières logicielles détaillées",
      category: ["web_misconfig", "web_outdated"],
      status: "warn",
      severity: "low",
      detail: "Les en-têtes HTTP révèlent des versions ou technologies serveur, ce qui aide un attaquant à cibler des CVE.",
      recommendation: "Masquez les versions (ServerTokens Prod, server_tokens off, expose_php Off, suppression de X-Powered-By).",
      evidence: evidence(banners.fields.join(" | "), 300),
    });
  } else {
    findings.push({
      id: "web.headers.banners",
      title: "Pas de bannière logicielle détaillée",
      category: ["web_misconfig", "web_outdated"],
      status: "pass",
      severity: "info",
      detail: "Aucun en-tête serveur détaillé évident n'expose de version.",
      recommendation: "Aucune action requise.",
    });
  }

  // Cookies
  const cookies = parseSetCookieHeaders(res.setCookies);
  const cookieIssues: string[] = [];
  const cookieSeverities: Severity[] = [];
  for (const cookie of cookies) {
    const missing: string[] = [];
    if (isHttpsPage && !cookie.secure) missing.push("Secure");
    if (!cookie.httpOnly) missing.push("HttpOnly");
    if (!cookie.sameSite) missing.push("SameSite");
    else if (!["strict", "lax", "none"].includes(cookie.sameSite)) missing.push("SameSite invalide");
    if (missing.length > 0) {
      cookieIssues.push(`${cookie.name} (${missing.join(", ")})`);
      let sev: Severity = "low";
      if (missing.includes("Secure") && isSessionCookie(cookie.name)) sev = "high";
      else if (missing.includes("Secure")) sev = "medium";
      else if (missing.includes("HttpOnly") && isSessionCookie(cookie.name)) sev = "medium";
      cookieSeverities.push(sev);
    }
  }
  const worstCookie = cookieSeverities.sort((a, b) => severityRank(b) - severityRank(a))[0];
  if (cookies.length === 0) {
    findings.push({
      id: "web.headers.cookies",
      title: "Aucun cookie émis sur la page d'accueil",
      category: ["web_crypto"],
      status: "pass",
      severity: "info",
      detail: "La réponse principale ne pose aucun cookie (ou aucun cookie détecté).",
      recommendation: "Aucune action requise.",
    });
  } else if (cookieIssues.length > 0) {
    findings.push({
      id: "web.headers.cookies",
      title: "Attributs de cookies incomplets",
      category: ["web_crypto"],
      status: "warn",
      severity: worstCookie ?? "low",
      detail: `Cookies émis avec des attributs de sécurité manquants : ${cookieIssues.join(" ; ")}.`,
      recommendation:
        "Définissez Secure, HttpOnly et SameSite (Lax ou Strict) sur tous les cookies de session, et jamais SameSite=None sans Secure.",
      evidence: evidence(cookieIssues.join(" ; "), 300),
    });
  } else {
    findings.push({
      id: "web.headers.cookies",
      title: "Attributs des cookies conformes",
      category: ["web_crypto"],
      status: "pass",
      severity: "info",
      detail: `${cookies.length} cookie(s) émis avec Secure, HttpOnly et SameSite.`,
      recommendation: "Aucune action requise.",
      evidence: evidence(cookies.map((c) => c.name).join(", "), 200),
    });
  }

  const headerFacts = {
    hsts: headerString(headers, "strict-transport-security") ? evidence(headerString(headers, "strict-transport-security"), 160) : null,
    csp: csp.present ? evidence(csp.value, 260) : null,
    cspUnsafeInline: csp.unsafeInline,
    cspUnsafeEval: csp.unsafeEval,
    xFrameOptions: xfo ? evidence(xfo, 80) : null,
    frameAncestorsProtected: csp.frameAncestorsProtected,
    xContentTypeOptions: headerString(headers, "x-content-type-options") ? evidence(headerString(headers, "x-content-type-options"), 80) : null,
    referrerPolicy: headerString(headers, "referrer-policy") ? evidence(headerString(headers, "referrer-policy"), 120) : null,
    permissionsPolicy: permissions ? evidence(permissions, 160) : null,
    bannersLeaked: banners.leaked,
  };
  const cookieFacts = {
    count: cookies.length,
    names: cookies.map((c) => c.name).slice(0, 20),
    issues: cookieIssues.slice(0, 20),
  };

  return { findings, headerFacts, cookieFacts };
}

function buildHtmlFindings(
  html: HtmlAnalysis,
  isHttpsPage: boolean,
  techComponents: HtmlAnalysis["components"],
): { findings: Finding[]; htmlFacts: Record<string, unknown> } {
  const findings: Finding[] = [];

  if (isHttpsPage) {
    if (html.activeMixedUrls.length > 0) {
      findings.push({
        id: "web.mixed_content",
        title: "Contenu actif mixte (HTTP sur page HTTPS)",
        category: ["web_crypto", "web_integrity"],
        status: "fail",
        severity: "high",
        detail: `${html.activeMixedUrls.length} ressource(s) active(s) (script, iframe, feuille de style) sont chargées en HTTP sur une page HTTPS ; elles peuvent être interceptées ou altérées.`,
        recommendation: "Chargez toutes les ressources actives en HTTPS et ajoutez éventuellement « upgrade-insecure-requests » dans la CSP.",
        evidence: evidence(html.activeMixedUrls.map(sanitizeUrlForFacts).join(" | "), 300),
      });
    } else if (html.passiveMixedUrls.length > 0) {
      findings.push({
        id: "web.mixed_content",
        title: "Ressources passives en HTTP",
        category: ["web_crypto", "web_integrity"],
        status: "warn",
        severity: "low",
        detail: `${html.passiveMixedUrls.length} image/média(s) sont chargés en HTTP sur une page HTTPS (risque de contenu altéré ou de pistage).`,
        recommendation: "Passez ces ressources en HTTPS.",
        evidence: evidence(html.passiveMixedUrls.map(sanitizeUrlForFacts).join(" | "), 300),
      });
    } else {
      findings.push({
        id: "web.mixed_content",
        title: "Aucun contenu mixte détecté",
        category: ["web_crypto", "web_integrity"],
        status: "pass",
        severity: "info",
        detail: "Aucune ressource HTTP active ou passive n'a été trouvée dans le HTML analysé.",
        recommendation: "Aucune action requise.",
      });
    }
  }

  // Forms
  const httpPasswordForms = isHttpsPage
    ? html.forms.filter((f) => f.hasPassword && /^http:\/\//i.test(f.action.trim()))
    : [];
  const getPasswordForms = html.forms.filter((f) => f.hasPassword && f.method === "get");
  if (httpPasswordForms.length > 0) {
    findings.push({
      id: "web.forms",
      title: "Formulaire de mot de passe envoyé en HTTP",
      category: ["web_crypto", "web_integrity"],
      status: "fail",
      severity: "high",
      detail: `${httpPasswordForms.length} formulaire(s) contenant un champ mot de passe ciblent une URL http:// en clair.`,
      recommendation: "Faites pointer l'action du formulaire vers HTTPS et redirigez tout le site en HTTPS.",
      evidence: evidence(httpPasswordForms.map((f) => sanitizeUrlForFacts(f.action)).join(" | "), 240),
    });
  } else if (getPasswordForms.length > 0) {
    findings.push({
      id: "web.forms",
      title: "Formulaire de mot de passe en méthode GET",
      category: ["web_crypto", "web_integrity"],
      status: "warn",
      severity: "medium",
      detail: `${getPasswordForms.length} formulaire(s) à mot de passe utilisent la méthode GET : le mot de passe peut apparaître dans l'URL, les journaux et l'historique.`,
      recommendation: "Utilisez la méthode POST pour tout formulaire d'authentification ou contenant un mot de passe.",
    });
  } else {
    findings.push({
      id: "web.forms",
      title: "Aucun formulaire à mot de passe en HTTP/GET détecté",
      category: ["web_crypto", "web_integrity"],
      status: "pass",
      severity: "info",
      detail: `${html.forms.length} formulaire(s) analysé(s), aucun formulaire de mot de passe en clair ou en GET.`,
      recommendation: "Aucune action requise.",
    });
  }

  // SRI
  const assets = [...html.externalScripts, ...html.externalStylesheets];
  const missingSri = assets.filter((a) => !a.integrity);
  if (missingSri.length > 0) {
    findings.push({
      id: "web.sri",
      title: "Ressources tierces sans Subresource Integrity",
      category: ["web_integrity"],
      status: "warn",
      severity: "low",
      detail: `${missingSri.length} ressource(s) tierce(s) sur ${assets.length} sont chargées sans attribut integrity (SRI) : une compromission du CDN peut injecter du code.`,
      recommendation: "Ajoutez Subresource Integrity (integrity + crossorigin) sur les scripts/styles tiers, ou hébergez-les localement.",
      evidence: evidence(unique(missingSri.map((a) => a.host)).join(", "), 240),
    });
  } else if (assets.length > 0) {
    findings.push({
      id: "web.sri",
      title: "Ressources tierces protégées par SRI",
      category: ["web_integrity"],
      status: "pass",
      severity: "info",
      detail: `${assets.length} ressource(s) tierce(s) chargée(s) avec intégrité vérifiée (SRI).`,
      recommendation: "Aucune action requise.",
    });
  } else {
    findings.push({
      id: "web.sri",
      title: "Aucune ressource tierce détectée",
      category: ["web_integrity"],
      status: "pass",
      severity: "info",
      detail: "Le HTML ne charge aucun script ou feuille de style externe.",
      recommendation: "Aucune action requise.",
    });
  }

  // Secrets in HTML
  if (html.secrets.length > 0) {
    findings.push({
      id: "web.html.secrets",
      title: "Secret potentiel exposé dans le HTML",
      category: ["web_data_exposure", "web_integrity"],
      status: "fail",
      severity: "critical",
      detail: `${html.secrets.length} secret(s) potentiel(s) ont été détectés dans le code HTML/JS de la page : ${html.secrets.map((s) => s.type).join(", ")}.`,
      recommendation:
        "Révoquez et régénérez immédiatement les clés concernées, retirez-les du code front-end et faites passer les appels sensibles par le serveur.",
      evidence: evidence(html.secrets.map((s) => `${s.type}: ${s.redacted}`).join(" | "), 300),
    });
  }

  // Components
  const allComponents = new Map<string, (typeof html.components)[number]>();
  for (const c of [...html.components, ...techComponents]) {
    allComponents.set(`${c.name}@${c.version}`, c);
  }
  const componentList = [...allComponents.values()];
  const outdated = componentList.filter((c) => c.outdated);
  if (outdated.length > 0) {
    findings.push({
      id: "web.outdated.components",
      title: "Composants obsolètes détectés",
      category: ["web_outdated"],
      status: "warn",
      severity: "medium",
      detail: outdated.map((c) => `${c.name} ${c.version}${c.reason ? ` (${c.reason})` : ""}`).join(" ; ") + ".",
      recommendation: "Mettez à jour ces composants vers une version maintenue et vérifiez les avis de sécurité (CVE) de l'éditeur.",
      evidence: evidence(outdated.map((c) => `${c.name} ${c.version}`).join(", "), 200),
    });
  } else {
    findings.push({
      id: "web.outdated.components",
      title: "Aucune version obsolète évidente détectée",
      category: ["web_outdated"],
      status: "pass",
      severity: "info",
      detail:
        componentList.length > 0
          ? `Composants détectés sans obsolescence évidente : ${componentList.map((c) => `${c.name} ${c.version}`).join(", ")}.`
          : "Aucune bibliothèque versionnée n'a été identifiée dans le HTML ou les en-têtes.",
      recommendation: "Vérifiez tout de même régulièrement les versions côté serveur et les CVE des dépendances.",
    });
  }

  const htmlFacts = {
    generator: html.generator ?? null,
    scriptCount: html.scriptCount,
    inlineScriptCount: html.inlineScriptCount,
    externalScriptsCount: html.externalScripts.length,
    externalScriptHosts: unique(html.externalScripts.map((s) => s.host)).slice(0, 10),
    externalStylesheetsCount: html.externalStylesheets.length,
    scriptsWithoutSri: missingSri.length,
    formsCount: html.forms.length,
    passwordFormsCount: html.forms.filter((f) => f.hasPassword).length,
    activeMixedCount: html.activeMixedUrls.length,
    passiveMixedCount: html.passiveMixedUrls.length,
    secrets: html.secrets,
    components: componentList.map((c) => ({ name: c.name, version: c.version, outdated: c.outdated })),
  };

  return { findings, htmlFacts };
}

async function probeRobotsAndSecurityTxt(
  origin: string,
  rejectUnauthorized: boolean,
  timeoutMs: number,
): Promise<{ findings: Finding[]; facts: Record<string, unknown> }> {
  const findings: Finding[] = [];
  const facts: Record<string, unknown> = { robotsSensitivePaths: [] as string[] };

  const request = (path: string, maxBytes: number) =>
    requestUrl(new URL(path, origin).toString(), {
      method: "GET",
      followRedirects: true,
      maxRedirects: 3,
      readBody: true,
      maxBytes,
      timeoutMs: Math.min(timeoutMs, 6000),
      rejectUnauthorized,
      headers: { accept: "text/plain,*/*" },
    }).catch(() => null);

  const [robotsRes, secRes] = await Promise.all([
    request("/robots.txt", 32 * 1024),
    request("/.well-known/security.txt", 16 * 1024),
  ]);

  if (robotsRes && robotsRes.status === 200 && !looksLikeHtml(robotsRes)) {
    const lines = robotsRes.text.split(/\r?\n/).map((l) => l.trim());
    const sensitivePaths: string[] = [];
    for (const line of lines) {
      const m = /^Disallow:\s*(\S+)/i.exec(line);
      if (!m) continue;
      const p = m[1];
      if (/(admin|backup|private|config|\.git|secret|internal|staging|dev|sql|db|test|old)/i.test(p)) {
        sensitivePaths.push(truncate(sanitizeText(p, 100), 100));
      }
    }
    const uniquePaths = unique(sensitivePaths).slice(0, 12);
    facts.robotsSensitivePaths = uniquePaths;
    if (uniquePaths.length > 0) {
      findings.push({
        id: "web.robots",
        title: "robots.txt révèle des chemins sensibles",
        category: ["web_data_exposure", "web_misconfig"],
        status: "warn",
        severity: "low",
        detail: `robots.txt contient des directives Disallow vers des chemins potentiellement sensibles (${uniquePaths.length}). robots.txt n'empêche pas l'accès : il indique seulement aux moteurs de ne pas indexer.`,
        recommendation: "Ne comptez pas sur robots.txt pour protéger ces chemins : supprimez-les ou protégez-les par authentification/pare-feu.",
        evidence: evidence(uniquePaths.join(", "), 240),
      });
    }
  }

  const hasSecurityTxt = Boolean(secRes && secRes.status === 200 && /^Contact:/im.test(secRes.text));
  facts.hasSecurityTxt = hasSecurityTxt;
  findings.push({
    id: "web.security_txt",
    title: hasSecurityTxt ? "Fichier security.txt présent" : "Pas de fichier security.txt",
    category: [],
    status: "info",
    severity: "info",
    detail: hasSecurityTxt
      ? "Un fichier /.well-known/security.txt fournit un contact pour signaler les vulnérabilités."
      : "Aucun fichier /.well-known/security.txt valide n'a été trouvé (optionnel, mais recommandé).",
    recommendation: hasSecurityTxt
      ? "Aucune action requise."
      : "Publiez /.well-known/security.txt avec au moins un champ Contact pour faciliter le signalement responsable.",
  });

  return { findings, facts };
}

export async function scanWebsite(input: string, opts: WebsiteScanOptions = {}): Promise<ScanResult> {
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const progress = opts.onProgress ?? (() => {});
  const timeoutMs = opts.timeoutMs ?? 12_000;
  const normalized = normalizeWebsiteTarget(input);
  const parsed = normalized.url;
  const hostname = normalized.hostname;
  const targetLabel = parsed.origin;
  const findings: Finding[] = [];
  const facts: Record<string, unknown> = {
    requestedUrl: targetLabel,
    limitations: [
      "Audit non intrusif : aucune exploitation active (injection SQL/XSS, SSRF, IDOR, logique métier non testés).",
      "Les ports sont testés par simple connexion TCP ; un pare-feu peut filtrer sans répondre.",
      "Un bon score ne garantit jamais l'absence totale de vulnérabilité.",
    ],
  };

  progress("Analyse DNS (SPF, DMARC, DKIM)…");
  const dnsAnalysis = await analyzeDns(hostname);
  findings.push(...dnsFindings(dnsAnalysis));
  facts.dns = dnsSummaryForFacts(dnsAnalysis);

  const httpsUrl = new URL(parsed.toString());
  httpsUrl.protocol = "https:";
  httpsUrl.pathname = "/";
  const httpUrl = new URL(parsed.toString());
  httpUrl.protocol = "http:";
  httpUrl.pathname = "/";
  const httpsPort = httpsUrl.port ? Number(httpsUrl.port) : 443;

  progress("Analyse HTTPS, certificat et protocoles TLS…");
  const tlsDetails = await inspectTls(hostname, httpsPort, Math.min(timeoutMs, 9000));
  findings.push(...buildTlsFindings(tlsDetails, hostname, httpsPort));
  facts.tls = {
    connected: tlsDetails.connected,
    protocol: tlsDetails.protocol ?? null,
    cipher: tlsDetails.cipher ?? null,
    legacyTls10: tlsDetails.legacyTls10,
    legacyTls11: tlsDetails.legacyTls11,
    certificate: tlsDetails.cert
      ? {
          subject: evidence(tlsDetails.cert.subject, 120) || null,
          issuer: evidence(tlsDetails.cert.issuer, 120) || null,
          validTo: tlsDetails.cert.validTo ?? null,
          daysRemaining: tlsDetails.cert.daysRemaining ?? null,
          authorized: tlsDetails.cert.authorized ?? null,
          selfSigned: tlsDetails.cert.selfSigned ?? null,
          hostnameValid: tlsDetails.cert.hostnameValid ?? null,
          expired: tlsDetails.cert.expired ?? null,
          authorizationError: evidence(tlsDetails.cert.authorizationError, 120) || null,
        }
      : null,
  };

  progress("Test de la redirection HTTP vers HTTPS…");
  const redirectFinding = await checkHttpRedirect(parsed, parsed.protocol === "http:", timeoutMs);
  findings.push(redirectFinding);

  progress("Récupération de la page d'accueil et des en-têtes…");
  let mainUrl = tlsDetails.connected ? httpsUrl : parsed.protocol === "http:" ? httpUrl : httpsUrl;
  let mainRes: RawResponse | null = null;
  let mainErr: unknown = null;
  let insecureFetch = false;
  let fallbackHttp = false;

  const fetchOpts = {
    method: "GET" as const,
    followRedirects: true,
    maxRedirects: 5,
    readBody: true,
    maxBytes: 1_000_000,
    timeoutMs,
  };

  try {
    mainRes = await requestUrl(mainUrl.toString(), { ...fetchOpts, rejectUnauthorized: true });
  } catch (err) {
    if (mainUrl.protocol === "https:" && isTlsCertificateError(err)) {
      try {
        mainRes = await requestUrl(mainUrl.toString(), { ...fetchOpts, rejectUnauthorized: false });
        insecureFetch = true;
      } catch (err2) {
        mainErr = err2;
      }
    } else if (mainUrl.protocol === "https:" && normalized.explicitScheme && parsed.protocol === "http:") {
      mainErr = err;
    } else if (mainUrl.protocol === "https:") {
      try {
        mainRes = await requestUrl(httpUrl.toString(), { ...fetchOpts, rejectUnauthorized: true });
        fallbackHttp = true;
        mainUrl = httpUrl;
      } catch {
        mainErr = err;
      }
    } else {
      mainErr = err;
    }
  }

  if (!mainRes) {
    findings.push({
      id: "web.reachable",
      title: "Site inaccessible",
      category: [],
      status: "fail",
      severity: "critical",
      detail: `Impossible de récupérer la page d'accueil de ${targetLabel} : ${sanitizeText(errorMessage(mainErr), 200)}.`,
      recommendation:
        "Vérifiez l'adresse, l'enregistrement DNS, le pare-feu et que le serveur web répond sur les ports 80/443. Le rapport ne peut pas évaluer les en-têtes ni le contenu.",
    });
    facts.reachable = false;
    facts.error = sanitizeText(errorMessage(mainErr), 200);
    facts.http = { requestedUrl: mainUrl.toString() };
    const result = finalizeResult({
      targetType: "website",
      target: targetLabel,
      startedAt,
      durationMs: Date.now() - startedMs,
      findings,
      facts,
    });
    result.score = 0;
    result.grade = "?";
    result.riskLabel = "Indéterminé";
    return result;
  }

  facts.reachable = true;
  const effectiveUrl = new URL(mainRes.finalUrl);
  const effectiveOrigin = effectiveUrl.origin;
  const effectiveHttps = effectiveUrl.protocol === "https:";
  const tlsInvalid = Boolean(tlsDetails.connected && tlsDetails.cert && tlsDetails.cert.authorized === false);
  const allowInsecure = insecureFetch || tlsInvalid;

  const status = mainRes.status;
  if (status >= 500) {
    findings.push({
      id: "web.reachable",
      title: `Le serveur répond avec une erreur ${status}`,
      category: [],
      status: "warn",
      severity: "medium",
      detail: `La page d'accueil renvoie le code HTTP ${status}. Certaines pages peuvent être indisponibles.`,
      recommendation: "Corrigez l'erreur serveur et vérifiez les journaux applicatifs.",
    });
  } else if (status === 401 || status === 403) {
    findings.push({
      id: "web.reachable",
      title: `Accès restreint (HTTP ${status})`,
      category: [],
      status: "info",
      severity: "info",
      detail: `La page d'accueil renvoie ${status} : le contenu n'est pas accessible sans authentification ou depuis cette adresse.`,
      recommendation: "L'analyse se limite aux en-têtes, au TLS et au DNS.",
    });
  } else if (status >= 400) {
    findings.push({
      id: "web.reachable",
      title: `Réponse HTTP ${status} sur la page d'accueil`,
      category: [],
      status: "warn",
      severity: "low",
      detail: `La page d'accueil renvoie le code HTTP ${status}.`,
      recommendation: "Vérifiez que la racine du site est bien configurée.",
    });
  } else {
    findings.push({
      id: "web.reachable",
      title: "Site joignable",
      category: [],
      status: "pass",
      severity: "info",
      detail: `Page d'accueil récupérée (HTTP ${status}, ${effectiveUrl.protocol.replace(":", "").toUpperCase()}).`,
      recommendation: "Aucune action requise.",
    });
  }

  // Redirect chain facts + HTTPS -> HTTP downgrade check
  let downgradeLocation: string | null = null;
  for (const hop of mainRes.chain) {
    if (hop.location && hop.url.startsWith("https://")) {
      try {
        const next = new URL(hop.location, hop.url);
        if (next.protocol === "http:") downgradeLocation = sanitizeUrlForFacts(next.toString());
      } catch {
        // ignore malformed redirect
      }
    }
  }
  if (downgradeLocation) {
    findings.push({
      id: "web.redirect.downgrade",
      title: "Redirection HTTPS vers HTTP",
      category: ["web_crypto"],
      status: "fail",
      severity: "high",
      detail: "Une URL HTTPS redirige vers une URL HTTP en clair, exposant la session à une interception.",
      recommendation: "Supprimez toute redirection vers HTTP et servez uniquement en HTTPS.",
      evidence: downgradeLocation,
    });
  }

  const headers = mainRes.headers;
  const html: HtmlAnalysis | undefined = looksLikeHtml(mainRes) ? analyzeHtml(mainRes.text, mainRes.finalUrl) : undefined;
  const tech = analyzeHeadersTech(headers, html?.generator);

  const { findings: headerFindings, headerFacts, cookieFacts } = buildHeaderFindings(mainRes, html, effectiveHttps);
  findings.push(...headerFindings);

  progress("Analyse du HTML, des formulaires et des bibliothèques…");
  let htmlFacts: Record<string, unknown> = { analyzed: false };
  if (html) {
    const result = buildHtmlFindings(html, effectiveHttps, tech.components);
    findings.push(...result.findings);
    htmlFacts = { analyzed: true, ...result.htmlFacts };
  }

  progress("Test CORS et recherche de security.txt / robots.txt…");
  const cors = await checkCors(mainRes.finalUrl, !allowInsecure, timeoutMs);
  findings.push(cors.finding);

  const rob = await probeRobotsAndSecurityTxt(effectiveOrigin, !allowInsecure, timeoutMs);
  findings.push(...rob.findings);

  facts.http = {
    status,
    requestedUrl: sanitizeUrlForFacts(mainUrl.toString()),
    finalUrl: sanitizeUrlForFacts(mainRes.finalUrl),
    effectiveProtocol: effectiveUrl.protocol.replace(":", ""),
    insecureTlsFetchUsed: insecureFetch,
    fallbackToHttp: fallbackHttp,
    redirects: mainRes.chain.slice(0, 6).map((hop) => ({
      url: sanitizeUrlForFacts(hop.url),
      status: hop.status,
      location: hop.location
        ? sanitizeUrlForFacts(new URL(hop.location, hop.url).toString())
        : null,
    })),
  };
  facts.cors = cors.facts;
  facts.headers = headerFacts;
  facts.cookies = cookieFacts;
  facts.robots = rob.facts;
  facts.html = htmlFacts;
  facts.tech = {
    server: tech.server ?? null,
    poweredBy: tech.poweredBy ?? null,
    generator: tech.generator ?? null,
    aspNetVersion: tech.aspNetVersion ?? null,
    via: tech.via ?? null,
    cdn: tech.cdn ?? null,
    components: tech.components.map((c) => ({ name: c.name, version: c.version, outdated: c.outdated })),
  };

  if (opts.deep) {
    const deep = await runDeepWebScan(new URL(effectiveOrigin + "/"), {
      timeoutMs: Math.min(timeoutMs, 7000),
      rejectUnauthorized: !allowInsecure,
      onProgress: progress,
    });
    findings.push(...deep.findings);
    facts.deep = deep.facts.deep;
  } else {
    facts.deep = { ran: false };
    findings.push({
      id: "web.deep.skipped",
      title: "Analyse approfondie non exécutée",
      category: ["web_data_exposure", "web_access_control"],
      status: "unknown",
      severity: "low",
      detail:
        "Le mode par défaut est non intrusif et limité : les fichiers sensibles (.env, .git, sauvegardes), listings d'annuaires, XML-RPC et ports courants n'ont pas été testés.",
      recommendation: "Relancez avec l'option --deep (après confirmation d'autorisation) pour compléter ces contrôles.",
    });
  }

  return finalizeResult({
    targetType: "website",
    target: targetLabel,
    startedAt,
    durationMs: Date.now() - startedMs,
    findings,
    facts,
  });
}
