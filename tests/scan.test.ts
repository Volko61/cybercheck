import { describe, expect, test } from "bun:test";
import os from "node:os";
import { scanComputer } from "../src/scan/computer.ts";
import { normalizeWebsiteTarget } from "../src/scan/website.ts";
import { analyzeHtml } from "../src/scan/html.ts";

describe("cible web", () => {
  test("normalise une URL ou un domaine", () => {
    const a = normalizeWebsiteTarget("exemple.fr");
    expect(a.url.toString()).toBe("https://exemple.fr/");
    expect(a.hostname).toBe("exemple.fr");
    const b = normalizeWebsiteTarget("http://Exemple.fr/path?x=1#frag");
    expect(b.url.toString()).toBe("http://exemple.fr/");
    const c = normalizeWebsiteTarget("https://user:pass@exemple.fr:8443/a");
    expect(c.url.toString()).toBe("https://exemple.fr:8443/");
  });

  test("rejette les schémas interdits et les entrées invalides", () => {
    expect(() => normalizeWebsiteTarget("")).toThrow();
    expect(() => normalizeWebsiteTarget("file:///etc/passwd")).toThrow();
    expect(() => normalizeWebsiteTarget("javascript:alert(1)")).toThrow();
  });
});

describe("analyse HTML", () => {
  test("détecte formulaires, scripts mixtes et secrets sans exposer la valeur", () => {
    const html = `<!doctype html><html><body>
      <form action="http://example.test/login" method="get"><input type="password" name="p"></form>
      <script src="http://cdn.example.test/lib.js"></script>
      <script>const key = "sk-abcdefghijklmnopqrstuvwxyz123456";</script>
    </body></html>`;
    const res = analyzeHtml(html, "https://example.test/");
    expect(res.forms.length).toBe(1);
    expect(res.forms[0].hasPassword).toBe(true);
    expect(res.forms[0].method).toBe("get");
    expect(res.activeMixedUrls.length).toBeGreaterThan(0);
    expect(res.secrets.length).toBeGreaterThan(0);
    expect(JSON.stringify(res.secrets)).not.toContain("abcdefghijklmnop");
  });
});

describe("audit local", () => {
  test("produit un résultat structuré sans nom de machine ni utilisateur", async () => {
    const result = await scanComputer();
    expect(result.targetType).toBe("computer");
    expect(result.score).toBeGreaterThanOrEqual(0);
    expect(result.score).toBeLessThanOrEqual(100);
    expect(result.coverage.length).toBe(10);
    expect(result.findings.some((f) => f.id.startsWith("computer."))).toBe(true);
    const factsJson = JSON.stringify(result.facts);
    const host = os.hostname();
    if (host && host.length >= 4) {
      expect(factsJson).not.toContain(host);
    }
    const user = process.env.USER || process.env.LOGNAME;
    if (user && user.length >= 3 && user !== "root") {
      expect(factsJson).not.toContain(`"${user}"`);
    }
    expect(result.aiSkipped).toBeUndefined();
  });
});
