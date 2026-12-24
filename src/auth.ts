import { spawn } from "node:child_process";
import { randomBytes, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DEFAULT_BASE_URL } from "./ai.ts";

type Env = Record<string, string | undefined>;

const KEY_RE = /^\S{20,300}$/;

export interface AuthorizeReady {
  url: string;
  callbackUrl: string;
  state: string;
}

export interface AuthorizeOptions {
  baseUrl?: string;
  timeoutMs?: number;
  openBrowser?: (url: string) => void;
  onReady?: (info: AuthorizeReady) => void;
  env?: Env;
}

/** True when the value looks like an API key (non-empty, no whitespace, sane length). */
export function isValidApiKey(key: string | undefined | null): boolean {
  return typeof key === "string" && KEY_RE.test(key.trim());
}

/** Folder holding the remembered key: $CHEAPLLM_CONFIG_DIR, else XDG/APPDATA ~/.config/cheapllm. */
export function configDir(env: Env = process.env): string {
  const override = env.CHEAPLLM_CONFIG_DIR?.trim();
  if (override) return override;
  if (process.platform === "win32" && !env.XDG_CONFIG_HOME?.trim()) {
    const base = env.APPDATA?.trim() || path.join(os.homedir(), "AppData", "Roaming");
    return path.join(base, "cheapllm");
  }
  const base = env.XDG_CONFIG_HOME?.trim() || path.join(os.homedir(), ".config");
  return path.join(base, "cheapllm");
}

export function storedKeyPath(env: Env = process.env): string {
  return path.join(configDir(env), "env");
}

/** Reads CHEAPLLM_API_KEY from an env-style file (quotes and an optional `export` are accepted). */
export function parseEnvKey(content: string): string | null {
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(?:export\s+)?CHEAPLLM_API_KEY\s*=\s*(.*)$/.exec(line);
    if (!m) continue;
    let value = m[1].trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    value = value.trim();
    return isValidApiKey(value) ? value : null;
  }
  return null;
}

/** The key saved by a previous authorization, without reading the environment. */
export function loadStoredApiKey(env: Env = process.env): string | null {
  try {
    return parseEnvKey(fs.readFileSync(storedKeyPath(env), "utf8"));
  } catch {
    return null;
  }
}

/** Environment first, then the key remembered by a previous authorization. Sets process.env when found. */
export function resolveApiKey(env: Env = process.env): string {
  const fromEnv = (env.CHEAPLLM_API_KEY ?? "").trim();
  if (isValidApiKey(fromEnv)) return fromEnv;
  const stored = loadStoredApiKey(env);
  if (stored) {
    env.CHEAPLLM_API_KEY = stored;
    return stored;
  }
  return "";
}

/** Saves the key in the private env file (mode 0600) and sets CHEAPLLM_API_KEY for this process. */
export function saveApiKey(key: string, env: Env = process.env): string {
  const value = key.trim();
  if (!isValidApiKey(value)) throw new Error("La clé reçue est invalide.");
  const dir = configDir(env);
  const file = storedKeyPath(env);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  let lines: string[] = [];
  try {
    lines = fs.readFileSync(file, "utf8").split(/\r?\n/).filter((line) => !/^(?:export\s+)?CHEAPLLM_API_KEY\s*=/.test(line.trim()));
  } catch {
    // first authorization
  }
  while (lines.length && lines[lines.length - 1] === "") lines.pop();
  lines.push(`CHEAPLLM_API_KEY=${value}`);
  fs.writeFileSync(file, `${lines.join("\n")}\n`, { encoding: "utf8", mode: 0o600 });
  try {
    fs.chmodSync(file, 0o600);
  } catch {
    // best effort on filesystems without POSIX modes
  }
  env.CHEAPLLM_API_KEY = value;
  return file;
}

/** The cheapllm.shop authorization page for this API base, with the local callback and anti-CSRF state. */
export function buildAuthorizeUrl(baseUrl: string, callbackUrl: string, state: string): string {
  let origin: string;
  try {
    origin = new URL(baseUrl).origin;
  } catch {
    origin = new URL(DEFAULT_BASE_URL).origin;
  }
  const url = new URL("/authorize", `${origin}/`);
  url.searchParams.set("callback", callbackUrl);
  url.searchParams.set("state", state);
  return url.href;
}

/** Opens the system browser; the URL is also printed by the caller for headless machines. */
export function openInBrowser(url: string): void {
  let command: string;
  let args: string[];
  if (process.platform === "darwin") {
    command = "open";
    args = [url];
  } else if (process.platform === "win32") {
    command = "explorer.exe";
    args = [url];
  } else {
    command = "xdg-open";
    args = [url];
  }
  try {
    const child = spawn(command, args, { detached: true, stdio: "ignore" });
    child.on("error", () => {
      // The CLI prints the URL, so the person can still open it by hand.
    });
    child.unref();
  } catch {
    // same fallback
  }
}

const PAGE = (title: string, message: string) =>
  `<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">` +
  `<title>${title}</title><body style="font-family:system-ui,sans-serif;max-width:560px;margin:18vh auto;padding:0 18px;line-height:1.55">` +
  `<h1 style="font-size:22px">${title}</h1><p>${message}</p></body></html>`;

/**
 * Starts a loopback HTTP listener, opens cheapllm.shop's one-button authorization page, and resolves with
 * the API key the page redirects back with. The state parameter prevents another local page from injecting a key.
 */
export async function authorizeCyberCheck(options: AuthorizeOptions = {}): Promise<string> {
  const timeoutMs = options.timeoutMs ?? 5 * 60_000;
  const state = randomBytes(16).toString("hex");
  let resolveKey!: (key: string) => void;
  let rejectKey!: (err: Error) => void;
  const result = new Promise<string>((resolve, reject) => {
    resolveKey = resolve;
    rejectKey = reject;
  });
  let settled = false;
  let timer: ReturnType<typeof setTimeout> | undefined;

  let server!: http.Server;
  const finish = (action: () => void) => {
    if (settled) return;
    settled = true;
    if (timer) clearTimeout(timer);
    try {
      server.close();
      server.closeAllConnections?.();
    } catch {
      // already closed
    }
    action();
  };

  server = http.createServer((req, res) => {
    let url: URL;
    try {
      url = new URL(req.url || "/", "http://127.0.0.1");
    } catch {
      res.writeHead(400, { "content-type": "text/html; charset=utf-8" });
      return res.end(PAGE("Requête invalide", "Adresse de retour illisible."));
    }
    if (req.method !== "GET" || url.pathname !== "/callback") {
      res.writeHead(404, { "content-type": "text/html; charset=utf-8" });
      return res.end(PAGE("Introuvable", "Cette adresse n'est pas utilisée par CyberCheck."));
    }
    const gotState = url.searchParams.get("state") || "";
    const sameState =
      gotState.length === state.length &&
      timingSafeEqual(Buffer.from(gotState, "utf8"), Buffer.from(state, "utf8"));
    if (!sameState) {
      res.writeHead(400, { "content-type": "text/html; charset=utf-8" });
      return res.end(PAGE("Autorisation refusée", "L'état d'autorisation ne correspond pas. Relancez CyberCheck."));
    }
    const key = (url.searchParams.get("key") || "").trim();
    if (!isValidApiKey(key)) {
      res.writeHead(400, { "content-type": "text/html; charset=utf-8" });
      return res.end(PAGE("Autorisation refusée", "La clé reçue est absente ou invalide."));
    }
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(PAGE("Autorisation réussie", "Vous pouvez fermer cet onglet et revenir au terminal : CyberCheck poursuit l'audit."));
    finish(() => resolveKey(key));
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });

  let callbackUrl: string;
  try {
    const address = server.address();
    if (!address || typeof address === "string") throw new Error("Écouteur local indisponible.");
    callbackUrl = `http://127.0.0.1:${address.port}/callback`;
    const url = buildAuthorizeUrl(options.baseUrl || DEFAULT_BASE_URL, callbackUrl, state);
    timer = setTimeout(() => {
      finish(() => rejectKey(new Error("Délai d'autorisation dépassé (5 minutes). Relancez CyberCheck pour réessayer.")));
    }, timeoutMs);
    options.onReady?.({ url, callbackUrl, state });
    (options.openBrowser ?? openInBrowser)(url);
  } catch (err) {
    finish(() => rejectKey(err instanceof Error ? err : new Error(String(err))));
  }
  return result;
}

