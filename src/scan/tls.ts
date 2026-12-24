import { checkServerIdentity, connect as tlsConnect, type PeerCertificate, type TLSSocket } from "node:tls";
import { errorCode, errorMessage } from "./http.ts";

export type LegacyTlsResult = "supported" | "not-supported" | "unknown";

export interface TlsCertificateInfo {
  subject?: string;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
  daysRemaining?: number;
  expired?: boolean;
  notYetValid?: boolean;
  selfSigned?: boolean;
  hostnameValid?: boolean;
  hostnameError?: string;
  authorized?: boolean;
  authorizationError?: string;
  subjectAltName?: string;
}

export interface TlsDetails {
  connected: boolean;
  error?: string;
  protocol?: string;
  cipher?: string;
  cert?: TlsCertificateInfo;
  legacyTls10: LegacyTlsResult;
  legacyTls11: LegacyTlsResult;
}

function cleanHost(host: string): string {
  return host.replace(/^\[/, "").replace(/\]$/, "");
}

function handshake(
  host: string,
  port: number,
  timeoutMs: number,
  opts: { minVersion?: "TLSv1" | "TLSv1.1" | "TLSv1.2"; maxVersion?: "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3"; ciphers?: string } = {},
): Promise<TLSSocket> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const hostname = cleanHost(host);
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(":");
    let socket: TLSSocket;
    try {
      socket = tlsConnect({
        host: hostname,
        port,
        servername: isIp ? undefined : hostname,
        rejectUnauthorized: false,
        minVersion: opts.minVersion,
        maxVersion: opts.maxVersion,
        ciphers: opts.ciphers,
        timeout: timeoutMs,
      });
    } catch (err) {
      reject(err);
      return;
    }
    socket.once("secureConnect", () => {
      if (settled) return;
      settled = true;
      resolve(socket);
    });
    socket.once("error", (err) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    });
    socket.once("timeout", () => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(Object.assign(new Error("Délai TLS dépassé"), { code: "ETIMEDOUT" }));
    });
  });
}

function certName(part: Record<string, unknown> | undefined): string | undefined {
  if (!part) return undefined;
  const cn = part.CN;
  const o = part.O;
  if (typeof cn === "string" && cn) return cn;
  if (typeof o === "string" && o) return o;
  if (Array.isArray(cn) && typeof cn[0] === "string") return cn[0];
  if (Array.isArray(o) && typeof o[0] === "string") return o[0];
  return undefined;
}

function parseCertDate(value: string | undefined): Date | undefined {
  if (!value) return undefined;
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? undefined : d;
}

export function describeCertificate(cert: PeerCertificate, hostname: string): TlsCertificateInfo {
  const now = Date.now();
  const validFrom = parseCertDate(cert.valid_from);
  const validTo = parseCertDate(cert.valid_to);
  const expired = validTo ? now > validTo.getTime() : undefined;
  const notYetValid = validFrom ? now < validFrom.getTime() : undefined;
  const daysRemaining = validTo ? Math.floor((validTo.getTime() - now) / 86_400_000) : undefined;
  const subjectStr = certName(cert.subject as Record<string, unknown>);
  const issuerStr = certName(cert.issuer as Record<string, unknown>);
  const selfSigned =
    cert.subject && cert.issuer ? JSON.stringify(cert.subject) === JSON.stringify(cert.issuer) : undefined;

  let hostnameValid: boolean | undefined;
  let hostnameError: string | undefined;
  try {
    if (cert && (cert.subject || cert.subjectaltname)) {
      const err = checkServerIdentity(cleanHost(hostname), cert);
      hostnameValid = !err;
      if (err) hostnameError = err.message;
    }
  } catch (err) {
    hostnameValid = false;
    hostnameError = errorMessage(err);
  }

  return {
    subject: subjectStr,
    issuer: issuerStr,
    validFrom: validFrom?.toISOString(),
    validTo: validTo?.toISOString(),
    daysRemaining,
    expired,
    notYetValid,
    selfSigned,
    hostnameValid,
    hostnameError,
    authorized: undefined,
    authorizationError: undefined,
    subjectAltName: cert.subjectaltname ? cert.subjectaltname.slice(0, 500) : undefined,
  };
}

async function probeLegacy(host: string, port: number, version: "TLSv1" | "TLSv1.1", timeoutMs: number): Promise<LegacyTlsResult> {
  try {
    const socket = await handshake(host, port, Math.min(timeoutMs, 6000), {
      minVersion: version,
      maxVersion: version,
      ciphers: "DEFAULT:@SECLEVEL=0",
    });
    socket.destroy();
    return "supported";
  } catch (err) {
    const code = errorCode(err) ?? "";
    const msg = errorMessage(err);
    if (/NO_PROTOCOLS_AVAILABLE|NO_CIPHERS_AVAILABLE|invalid ciphers|failed to set ciphers|not supported by openssl|unknown cipher/i.test(`${code} ${msg}`)) {
      return "unknown";
    }
    if (/ETIMEDOUT|ECONNREFUSED|ENOTFOUND|EAI_AGAIN|EHOSTUNREACH|ENETUNREACH/i.test(code)) {
      return "unknown";
    }
    // The server rejected the legacy handshake (protocol version alert, handshake failure, reset).
    return "not-supported";
  }
}

export async function inspectTls(host: string, port: number, timeoutMs = 8000): Promise<TlsDetails> {
  let socket: TLSSocket;
  try {
    socket = await handshake(host, port, timeoutMs, {
      minVersion: "TLSv1.2",
      maxVersion: "TLSv1.3",
    });
  } catch (err) {
    return {
      connected: false,
      error: errorMessage(err),
      legacyTls10: "unknown",
      legacyTls11: "unknown",
    };
  }

  try {
    const protocol = socket.getProtocol() ?? undefined;
    const cipher = socket.getCipher()?.name;
    let certInfo: TlsCertificateInfo | undefined;
    try {
      const peer = socket.getPeerCertificate(true);
      if (peer && (peer.subject || peer.raw)) {
        certInfo = describeCertificate(peer, host);
        certInfo.authorized = socket.authorized;
        certInfo.authorizationError = socket.authorizationError ? String(socket.authorizationError) : undefined;
      }
    } catch {
      // No peer certificate (unusual for HTTPS).
    }

    const [legacyTls10, legacyTls11] = await Promise.all([
      probeLegacy(host, port, "TLSv1", timeoutMs),
      probeLegacy(host, port, "TLSv1.1", timeoutMs),
    ]);

    return {
      connected: true,
      protocol,
      cipher,
      cert: certInfo,
      legacyTls10,
      legacyTls11,
    };
  } finally {
    socket.destroy();
  }
}
