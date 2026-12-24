import { describe, expect, test } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  authorizeCyberCheck,
  buildAuthorizeUrl,
  isValidApiKey,
  loadStoredApiKey,
  parseEnvKey,
  resolveApiKey,
  saveApiKey,
  storedKeyPath,
} from "../src/auth.ts";
import { DEFAULT_MODEL } from "../src/ai.ts";

const KEY = `sk-cheap-${"a".repeat(43)}`;

function tempEnv(): { dir: string; env: Record<string, string | undefined> } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cybercheck-auth-"));
  return { dir, env: { CHEAPLLM_CONFIG_DIR: dir } };
}

describe("clé API et autorisation", () => {
  test("le modèle TEE 1214 est le défaut", () => {
    expect(DEFAULT_MODEL).toBe("deepseek-v4.1-flash-1214-tee");
  });

  test("lit CHEAPLLM_API_KEY depuis un fichier env", () => {
    expect(parseEnvKey(`# comment\nexport CHEAPLLM_API_KEY="${KEY}"\n`)).toBe(KEY);
    expect(parseEnvKey(`CHEAPLLM_API_KEY='${KEY}'\r\n`)).toBe(KEY);
    expect(parseEnvKey("CHEAPLLM_API_KEY=\n")).toBeNull();
    expect(parseEnvKey("OTHER=1\n")).toBeNull();
    expect(isValidApiKey("short")).toBe(false);
    expect(isValidApiKey(KEY)).toBe(true);
  });

  test("enregistre la clé en privé, la relit et définit l'environnement", () => {
    const { env } = tempEnv();
    const file = saveApiKey(KEY, env);
    expect(file).toBe(storedKeyPath(env));
    expect(env.CHEAPLLM_API_KEY).toBe(KEY);
    expect(loadStoredApiKey(env)).toBe(KEY);
    if (process.platform !== "win32") {
      expect(fs.statSync(file).mode & 0o777).toBe(0o600);
    }

    const fresh: Record<string, string | undefined> = { CHEAPLLM_CONFIG_DIR: env.CHEAPLLM_CONFIG_DIR };
    expect(resolveApiKey(fresh)).toBe(KEY);
    expect(fresh.CHEAPLLM_API_KEY).toBe(KEY);

    const other = `sk-cheap-${"b".repeat(43)}`;
    expect(resolveApiKey({ ...fresh, CHEAPLLM_API_KEY: other })).toBe(other);
    expect(() => saveApiKey("trop-court", env)).toThrow();
  });

  test("construit l'URL d'autorisation depuis l'origine de l'API", () => {
    const url = new URL(
      buildAuthorizeUrl("https://cheapllm.shop/v1", "http://127.0.0.1:43210/callback", "abcdef123456"),
    );
    expect(url.origin).toBe("https://cheapllm.shop");
    expect(url.pathname).toBe("/authorize");
    expect(url.searchParams.get("callback")).toBe("http://127.0.0.1:43210/callback");
    expect(url.searchParams.get("state")).toBe("abcdef123456");
    const local = new URL(buildAuthorizeUrl("http://localhost:8080/v1", "http://127.0.0.1:1/callback", "state1234"));
    expect(local.origin).toBe("http://localhost:8080");
  });

  test("attend le retour sur 127.0.0.1 et vérifie l'état", async () => {
    let sawAuthorize = "";
    const key = `sk-cheap-${"c".repeat(43)}`;
    const result = authorizeCyberCheck({
      baseUrl: "https://cheapllm.shop/v1",
      timeoutMs: 5000,
      openBrowser: (url) => {
        sawAuthorize = url;
        const u = new URL(url);
        const callback = u.searchParams.get("callback")!;
        const state = u.searchParams.get("state")!;
        void (async () => {
          const bad = await fetch(`${callback}?key=${encodeURIComponent(key)}&state=wrong-state-000`);
          expect(bad.status).toBe(400);
          const good = await fetch(
            `${callback}?key=${encodeURIComponent(key)}&state=${encodeURIComponent(state)}`,
          );
          expect(good.status).toBe(200);
          expect(await good.text()).toContain("Autorisation réussie");
        })();
      },
    });
    await expect(result).resolves.toBe(key);
    expect(new URL(sawAuthorize).pathname).toBe("/authorize");
  });

  test("échoue proprement quand l'autorisation expire", async () => {
    const result = authorizeCyberCheck({
      baseUrl: "https://cheapllm.shop/v1",
      timeoutMs: 80,
      openBrowser: () => {},
    });
    await expect(result).rejects.toThrow(/Délai d'autorisation/);
  });
});
