import { describe, expect, test } from "bun:test";
import {
  buildAiPayload,
  normalizeAiAnalysis,
  normalizeBaseUrl,
  runAiAnalysis,
} from "../src/ai.ts";
import type { AiConfig, ScanResult } from "../src/types.ts";
import { finalizeResult } from "../src/scoring.ts";

function sampleResult(extraFacts: Record<string, unknown> = {}): ScanResult {
  return finalizeResult({
    targetType: "website",
    target: "https://exemple.test",
    startedAt: new Date().toISOString(),
    durationMs: 12,
    findings: [
      {
        id: "web.headers.csp",
        title: "Content-Security-Policy absente",
        category: ["web_injection", "web_misconfig"],
        status: "warn",
        severity: "medium",
        detail: "Aucune CSP. Password=SuperSecret123; user alice@example.com",
        recommendation: "Ajoutez une CSP.",
        evidence: "sk-abcdefghijklmnopqrstuvwxyz",
      },
    ],
    facts: {
      http: { status: 200 },
      html: {
        secrets: [{ type: "Clé API", redacted: "[secret masqué, 20 caractères]" }],
      },
      hostname: "machine-secrete",
      username: "alice",
      ...extraFacts,
    },
  });
}

describe("normalizeBaseUrl", () => {
  test("accepte l'URL par défaut et ajoute /v1 si absent", () => {
    expect(normalizeBaseUrl("https://cheapllm.shop/v1")).toBe("https://cheapllm.shop/v1");
    expect(normalizeBaseUrl("https://cheapllm.shop/v1/")).toBe("https://cheapllm.shop/v1");
    expect(normalizeBaseUrl("https://cheapllm.shop")).toBe("https://cheapllm.shop/v1");
    expect(normalizeBaseUrl("http://localhost:8080/custom")).toBe("http://localhost:8080/custom");
  });

  test("rejette les protocoles non HTTP", () => {
    expect(() => normalizeBaseUrl("ftp://example.com")).toThrow();
  });
});

describe("buildAiPayload", () => {
  test("masque secrets, e-mails et clés sensibles avant envoi à l'IA", () => {
    const result = sampleResult();
    const text = JSON.stringify(buildAiPayload(result));
    expect(text).not.toContain("SuperSecret123");
    expect(text).not.toContain("sk-abcdefghijklmnopqrstuvwxyz");
    expect(text).not.toContain("alice@example.com");
    expect(text).not.toContain("machine-secrete");
    expect(text).not.toContain('"alice"');
    expect(text).toContain("secret masqué");
  });
});

describe("normalizeAiAnalysis", () => {
  test("nettoie et complète une réponse valide", () => {
    const analysis = normalizeAiAnalysis(
      {
        resume: "  Bonjour <script>alert(1)</script> ",
        niveau_risque: "Inventé",
        analyse_par_attaque: [
          { attaque: "XSS", constat: "CSP absente", risque: "Vol de session", recommandation: "Déployer CSP" },
        ],
        scenarios: [{ nom: "Scénario", deroulement: "Étape", impact: "Fort" }],
        actions_prioritaires: ["Corriger CSP", 42],
        verifications_manuelles: [],
        limites: [],
      },
      { model: "deepseek-v4.1-flash-1214", provider: "cheapllm.shop", fallbackRisk: "Élevé" },
    );
    expect(analysis).not.toBeNull();
    expect(analysis!.niveau_risque).toBe("Élevé");
    expect(analysis!.analyse_par_attaque).toHaveLength(1);
    expect(analysis!.actions_prioritaires).toEqual(["Corriger CSP", "42"]);
    expect(analysis!.limites.length).toBe(1);
  });

  test("retourne null si la réponse ne contient rien d'exploitable", () => {
    expect(
      normalizeAiAnalysis({}, { model: "m", provider: "p", fallbackRisk: "Faible" }),
    ).toBeNull();
  });
});

describe("runAiAnalysis", () => {
  test("refuse proprement sans clé API", async () => {
    const res = await runAiAnalysis(sampleResult(), {
      apiKey: "",
      baseUrl: "https://cheapllm.shop/v1",
      model: "deepseek-v4.1-flash-1214",
      effort: "medium",
      timeoutMs: 5000,
    });
    expect(res.ai).toBeUndefined();
    expect(res.error).toContain("CHEAPLLM_API_KEY");
  });

  test("repli response_format (json_schema → json_object) et parse la réponse", async () => {
    const received: Record<string, unknown>[] = [];
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as Record<string, unknown>;
        received.push(body);
        if (received.length === 1) {
          return new Response(
            JSON.stringify({ error: { message: "response_format json_schema is not supported" } }),
            { status: 400, headers: { "content-type": "application/json" } },
          );
        }
        const content = JSON.stringify({
          resume: "Résumé de test.",
          niveau_risque: "Élevé",
          analyse_par_attaque: [
            { attaque: "XSS", constat: "CSP absente", risque: "Moyen", recommandation: "Ajouter une CSP" },
          ],
          scenarios: [],
          actions_prioritaires: ["Ajouter une CSP"],
          verifications_manuelles: ["Tester les formulaires"],
          limites: ["Audit non intrusif"],
        });
        return new Response(
          JSON.stringify({ choices: [{ message: { role: "assistant", content } }] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
    });
    const config: AiConfig = {
      apiKey: "test-key-123456",
      baseUrl: `http://127.0.0.1:${server.port}/v1`,
      model: "deepseek-v4.1-flash-1214",
      effort: "low",
      timeoutMs: 5000,
    };
    try {
      const result = await runAiAnalysis(sampleResult(), config, () => {});
      expect(result.error).toBeUndefined();
      expect(result.ai?.resume).toBe("Résumé de test.");
      expect(result.ai?.actions_prioritaires).toEqual(["Ajouter une CSP"]);
      expect(result.warnings.some((w) => /json_schema/.test(w))).toBe(true);
      expect(received).toHaveLength(2);
      expect((received[0].response_format as { type: string }).type).toBe("json_schema");
      expect(received[0].reasoning_effort).toBe("low");
      expect(received[0].model).toBe("deepseek-v4.1-flash-1214");
      expect((received[1].response_format as { type: string }).type).toBe("json_object");
      const sent = JSON.stringify(received[1]);
      expect(sent).not.toContain("SuperSecret123");
      expect(sent).not.toContain("alice@example.com");
      expect(sent).not.toContain("sk-abcdefghijklmnopqrstuvwxyz");
      expect(sent).not.toContain("machine-secrete");
      // L'en-tête Authorization ne doit jamais être inclus dans le prompt.
      expect(sent).not.toContain("test-key-123456");
    } finally {
      server.stop(true);
    }
  });

  test("renvoie un message clair sur clé refusée sans divulguer la clé", async () => {
    const server = Bun.serve({
      port: 0,
      fetch() {
        return new Response(JSON.stringify({ error: { message: "invalid api key" } }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      },
    });
    try {
      const res = await runAiAnalysis(sampleResult(), {
        apiKey: "sk-supersecret-123456789",
        baseUrl: `http://127.0.0.1:${server.port}/v1`,
        model: "deepseek-v4.1-flash-1214",
        effort: "medium",
        timeoutMs: 5000,
      });
      expect(res.error).toContain("HTTP 401");
      expect(res.error).not.toContain("sk-supersecret-123456789");
    } finally {
      server.stop(true);
    }
  });
});
