import type http from "node:http";
import type { DetectedComponent } from "./html.ts";
import { sanitizeText, truncate } from "../util.ts";

export interface CspAnalysis {
  present: boolean;
  value?: string;
  unsafeInline: boolean;
  unsafeEval: boolean;
  hasNonceOrHash: boolean;
  frameAncestorsProtected: boolean;
}

export interface HstsAnalysis {
  present: boolean;
  maxAge?: number;
  includeSubDomains: boolean;
  preload: boolean;
}

export interface HeaderTech {
  server?: string;
  poweredBy?: string;
  generator?: string;
  aspNetVersion?: string;
  via?: string;
  cdn?: string;
  components: DetectedComponent[];
}

function header(headers: http.IncomingHttpHeaders, name: string): string | undefined {
  const v = headers[name.toLowerCase()];
  if (Array.isArray(v)) return v.join(", ");
  return typeof v === "string" ? v : undefined;
}

export function analyzeCsp(value: string | undefined): CspAnalysis {
  if (!value || !value.trim()) {
    return { present: false, unsafeInline: false, unsafeEval: false, hasNonceOrHash: false, frameAncestorsProtected: false };
  }
  const directives = new Map<string, string>();
  for (const part of value.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...rest] = trimmed.split(/\s+/);
    if (name) directives.set(name.toLowerCase(), rest.join(" "));
  }
  const scriptPolicy = directives.get("script-src") ?? directives.get("default-src") ?? "";
  const nonceOrHash = /'(?:nonce-|sha(?:256|384|512)-)/i.test(scriptPolicy);
  const unsafeInline = /'unsafe-inline'/i.test(scriptPolicy) && !nonceOrHash;
  const unsafeEval = /'unsafe-eval'/i.test(scriptPolicy);
  const frameAncestors = directives.get("frame-ancestors");
  const frameAncestorsProtected =
    frameAncestors !== undefined && frameAncestors.trim() !== "" && frameAncestors.trim() !== "*";
  return {
    present: true,
    value: truncate(value, 500),
    unsafeInline,
    unsafeEval,
    hasNonceOrHash: nonceOrHash,
    frameAncestorsProtected,
  };
}

export function analyzeHsts(value: string | undefined): HstsAnalysis {
  if (!value) return { present: false, includeSubDomains: false, preload: false };
  const maxAgeMatch = /(?:^|;)\s*max-age\s*=\s*(\d+)/i.exec(value);
  const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : undefined;
  return {
    present: true,
    maxAge,
    includeSubDomains: /(?:^|;)\s*includeSubDomains\b/i.test(value),
    preload: /(?:^|;)\s*preload\b/i.test(value),
  };
}

export function isValidXFrameOptions(value: string | undefined): boolean {
  if (!value) return false;
  const v = value.trim().toLowerCase();
  return v === "deny" || v === "sameorigin";
}

export function analyzeReferrerPolicy(value: string | undefined): { present: boolean; weak: boolean } {
  if (!value || !value.trim()) return { present: false, weak: false };
  const weak = /unsafe-url/i.test(value);
  return { present: true, weak };
}

export function detectCdn(headers: http.IncomingHttpHeaders): string | undefined {
  const server = (header(headers, "server") ?? "").toLowerCase();
  const via = header(headers, "via") ?? "";
  if (headers["cf-ray"] || server.includes("cloudflare")) return "Cloudflare";
  if (headers["x-amz-cf-id"] || via.toLowerCase().includes("cloudfront")) return "Amazon CloudFront";
  if (headers["x-akamai-transformed"] || server.includes("akamaighost") || /akamai/i.test(via)) return "Akamai";
  if (headers["x-served-by"]?.toString().includes("cache-") || headers["x-fastly-request-id"] || server.includes("fastly")) return "Fastly";
  if (headers["x-sucuri-id"] || server.includes("sucuri")) return "Sucuri";
  if (headers["x-iinfo"] || /imperva|incapsula/i.test(server)) return "Imperva";
  if (headers["x-vercel-id"] || server.includes("vercel")) return "Vercel";
  if (headers["x-nf-request-id"] || server.includes("netlify")) return "Netlify";
  return undefined;
}

function detectHeaderComponents(headers: http.IncomingHttpHeaders): DetectedComponent[] {
  const components: DetectedComponent[] = [];
  const server = header(headers, "server") ?? "";
  const powered = header(headers, "x-powered-by") ?? "";
  const aspNet = header(headers, "x-aspnet-version") ?? "";

  const php = /php\/(\d+\.\d+(?:\.\d+)?)/i.exec(`${powered} ${server}`);
  if (php) {
    const v = php[1];
    const [major, minor] = v.split(".").map((n) => Number.parseInt(n, 10) || 0);
    const outdated = major < 8 || (major === 8 && minor < 2);
    components.push({
      name: "PHP",
      version: v,
      outdated,
      reason: outdated ? "PHP < 8.2 n'est plus maintenu en sécurité" : undefined,
    });
  }

  const wp = /wordpress\/(\d+\.\d+(?:\.\d+)?)/i.exec(`${powered} ${server}`);
  if (wp) {
    const v = wp[1];
    const [major] = v.split(".").map((n) => Number.parseInt(n, 10) || 0);
    const outdated = major < 6;
    components.push({
      name: "WordPress",
      version: v,
      outdated,
      reason: outdated ? "WordPress < 6.0 est ancien : vérifier les CVE et mettre à jour" : undefined,
    });
  }

  if (/^ASP\.NET/i.test(aspNet) || aspNet) {
    components.push({ name: "ASP.NET", version: sanitizeText(aspNet, 30), outdated: false });
  }

  return components;
}

export function analyzeHeadersTech(headers: http.IncomingHttpHeaders, generator?: string): HeaderTech {
  const components = detectHeaderComponents(headers);
  if (generator) {
    // HTML generator is reported separately by analyzeHtml; avoid duplicate WordPress entries.
    const wp = /wordpress\s+([\d.]+)/i.exec(generator);
    if (wp && !components.some((c) => c.name === "WordPress")) {
      const v = wp[1];
      const [major] = v.split(".").map((n) => Number.parseInt(n, 10) || 0);
      components.push({
        name: "WordPress",
        version: v,
        outdated: major < 6,
        reason: major < 6 ? "WordPress < 6.0 est ancien : vérifier les CVE et mettre à jour" : undefined,
      });
    }
  }
  return {
    server: header(headers, "server") ? sanitizeText(header(headers, "server"), 160) : undefined,
    poweredBy: header(headers, "x-powered-by") ? sanitizeText(header(headers, "x-powered-by"), 160) : undefined,
    generator: generator ? sanitizeText(generator, 160) : undefined,
    aspNetVersion: header(headers, "x-aspnet-version") ? sanitizeText(header(headers, "x-aspnet-version"), 60) : undefined,
    via: header(headers, "via") ? sanitizeText(header(headers, "via"), 160) : undefined,
    cdn: detectCdn(headers),
    components,
  };
}

export function hasInfoLeakBanner(headers: http.IncomingHttpHeaders): { leaked: boolean; fields: string[] } {
  const fields: string[] = [];
  const server = header(headers, "server");
  if (server && /\d+\.\d+|php\/|apache|nginx|iis|openresty|tomcat|jetty/i.test(server)) fields.push(`Server: ${sanitizeText(server, 100)}`);
  const powered = header(headers, "x-powered-by");
  if (powered) fields.push(`X-Powered-By: ${sanitizeText(powered, 100)}`);
  const aspNet = header(headers, "x-aspnet-version");
  if (aspNet) fields.push(`X-AspNet-Version: ${sanitizeText(aspNet, 60)}`);
  const aspMvc = header(headers, "x-aspnetmvc-version");
  if (aspMvc) fields.push(`X-AspNetMvc-Version: ${sanitizeText(aspMvc, 60)}`);
  const via = header(headers, "via");
  if (via) fields.push(`Via: ${sanitizeText(via, 100)}`);
  return { leaked: fields.length > 0, fields };
}
