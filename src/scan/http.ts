import http from "node:http";
import https from "node:https";
import { isIpAddress, stripBrackets, truncate } from "../util.ts";

export const USER_AGENT = "CyberCheck/1.0 (security audit; authorized)";

export interface RawRequestOptions {
  method?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxBytes?: number;
  readBody?: boolean;
  rejectUnauthorized?: boolean;
  followRedirects?: boolean;
  maxRedirects?: number;
}

export interface RedirectHop {
  url: string;
  status: number;
  location?: string;
}

export interface RawResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: Uint8Array;
  text: string;
  truncated: boolean;
  finalUrl: string;
  /** URL that produced the final response (differs from finalUrl only if redirects occurred). */
  requestUrl: string;
  setCookies: string[];
  chain: RedirectHop[];
}

function singleRequest(url: URL, opts: RawRequestOptions): Promise<Omit<RawResponse, "finalUrl" | "setCookies" | "chain">> {
  return new Promise((resolve, reject) => {
    const lib = url.protocol === "https:" ? https : http;
    const hostname = stripBrackets(url.hostname);
    const headers: Record<string, string> = {
      "user-agent": USER_AGENT,
      accept: "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
      "accept-language": "fr-FR,fr;q=0.9,en;q=0.6",
      connection: "close",
      ...(opts.headers ?? {}),
    };
    const req = lib.request(
      {
        protocol: url.protocol,
        hostname,
        port: url.port ? Number(url.port) : undefined,
        path: url.pathname + url.search,
        method: opts.method ?? "GET",
        headers,
        rejectUnauthorized: opts.rejectUnauthorized ?? true,
        servername: url.protocol === "https:" && !isIpAddress(hostname) ? hostname : undefined,
        timeout: opts.timeoutMs ?? 12_000,
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const responseHeaders = res.headers;
        const maxBytes = opts.maxBytes ?? 1_000_000;
        const chunks: Uint8Array[] = [];
        let total = 0;
        let truncated = false;
        let settled = false;

        const finish = () => {
          if (settled) return;
          settled = true;
          const merged = new Uint8Array(total);
          let offset = 0;
          for (const chunk of chunks) {
            merged.set(chunk, offset);
            offset += chunk.length;
          }
          resolve({
            status,
            headers: responseHeaders,
            body: merged,
            text: new TextDecoder("utf-8", { fatal: false }).decode(merged),
            truncated,
            requestUrl: url.toString(),
          });
        };

        if (opts.readBody === false) {
          res.resume();
          finish();
          return;
        }

        res.on("data", (chunk: Buffer) => {
          if (settled) return;
          const remaining = maxBytes - total;
          if (remaining <= 0) {
            truncated = true;
            res.destroy();
            return;
          }
          const part = chunk.length > remaining ? chunk.subarray(0, remaining) : chunk;
          const copy = new Uint8Array(part.length);
          copy.set(part);
          chunks.push(copy);
          total += copy.length;
          if (chunk.length > remaining) {
            truncated = true;
            res.destroy();
          }
        });
        res.on("end", finish);
        res.on("close", finish);
        res.on("error", (err) => {
          if (truncated && !settled) finish();
          else if (!settled) {
            settled = true;
            reject(err);
          }
        });
      },
    );
    req.on("timeout", () => {
      const err = Object.assign(new Error("Délai de requête dépassé"), { code: "ETIMEDOUT" });
      req.destroy(err);
    });
    req.on("error", (err) => reject(err));
    req.end();
  });
}

/** Low-level HTTP(S) request with capped body, optional redirects and full redirect/cookie tracking. */
export async function requestUrl(url: string, opts: RawRequestOptions = {}): Promise<RawResponse> {
  let current = new URL(url);
  const follow = opts.followRedirects ?? false;
  const maxRedirects = Math.min(opts.maxRedirects ?? 5, 10);
  const chain: RedirectHop[] = [];
  const setCookies: string[] = [];

  let last: Omit<RawResponse, "finalUrl" | "setCookies" | "chain"> | null = null;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const res = await singleRequest(current, opts);
    last = res;
    const sc = res.headers["set-cookie"];
    if (Array.isArray(sc)) setCookies.push(...sc);
    else if (typeof sc === "string") setCookies.push(sc);
    const location = typeof res.headers.location === "string" ? res.headers.location : undefined;
    chain.push({ url: current.toString(), status: res.status, location });

    if (follow && location && [301, 302, 303, 307, 308].includes(res.status)) {
      if (hop === maxRedirects) {
        return { ...res, finalUrl: current.toString(), setCookies, chain };
      }
      let next: URL;
      try {
        next = new URL(location, current);
      } catch {
        return { ...res, finalUrl: current.toString(), setCookies, chain };
      }
      if (next.protocol !== "http:" && next.protocol !== "https:") {
        return { ...res, finalUrl: current.toString(), setCookies, chain };
      }
      current = next;
      continue;
    }
    return { ...res, finalUrl: current.toString(), setCookies, chain };
  }

  if (!last) throw new Error("Aucune réponse HTTP");
  return { ...last, finalUrl: current.toString(), setCookies, chain };
}

export function headerString(headers: http.IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name.toLowerCase()];
  if (Array.isArray(value)) return value.join(", ");
  if (typeof value === "string") return value;
  return undefined;
}

export interface ParsedCookie {
  name: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite?: string;
}

export function parseSetCookieHeaders(setCookies: string[]): ParsedCookie[] {
  const cookies: ParsedCookie[] = [];
  for (const raw of setCookies) {
    const parts = raw.split(";").map((p) => p.trim());
    const first = parts.shift() ?? "";
    const eq = first.indexOf("=");
    const name = (eq >= 0 ? first.slice(0, eq) : first).trim();
    if (!name || /[\s<>]/.test(name)) continue;
    const attrs = parts.map((p) => p.toLowerCase());
    const sameSiteAttr = attrs.find((a) => a.startsWith("samesite="));
    const sameSite = sameSiteAttr ? sameSiteAttr.slice("samesite=".length).trim() : undefined;
    cookies.push({
      name: truncate(name, 64),
      secure: attrs.includes("secure"),
      httpOnly: attrs.includes("httponly"),
      sameSite,
    });
  }
  return cookies;
}

export function errorCode(err: unknown): string | undefined {
  if (!err || typeof err !== "object") return undefined;
  const e = err as { code?: unknown; cause?: { code?: unknown }; errno?: unknown };
  if (typeof e.code === "string") return e.code;
  if (e.cause && typeof e.cause === "object" && typeof e.cause.code === "string") return e.cause.code;
  return undefined;
}

export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

export function isTlsCertificateError(err: unknown): boolean {
  const code = errorCode(err);
  if (code && /CERT|SELF_SIGNED|UNABLE_TO_VERIFY|HOSTNAME|ALTNAME|DEPTH_ZERO/i.test(code)) return true;
  return /certificate|self-signed|self signed|altname|hostname/i.test(errorMessage(err));
}

export function isRedirectStatus(status: number): boolean {
  return [301, 302, 303, 307, 308].includes(status);
}
