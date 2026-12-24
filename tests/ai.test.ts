import { describe, expect, test } from "bun:test";
import {
  buildAiPayload,
  normalizeAiAnalysis,
  normalizeBaseUrl,
  runAiAnalysis,
} from "../src/ai.ts";
import { applyAiInvestigation, normalizeAiFindings } from "../src/ai-findings.ts";
import { ProbeRunner, getProbeToolDefinitions, type ExecutedProbe } from "../src/ai-probes.ts";
import type { AiConfig, ScanResult } from "../src/types.ts";
import { finalizeResult } from "../src/scoring.ts";

function sampleResult(extraFacts: Record<string, unknown> = {}, target = "https://exemple.test"): ScanResult {
  return finalizeResult({
    targetType: "website",
    target,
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

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function chatMessage(message: Record<string, unknown>): Response {
  return jsonResponse({ choices: [{ message }] });
}

function synthesisJson(extra: Record<string, unknown> = {}): string {
  return JSON.stringify({
    resume: "Résumé de test.",
    niveau_risque: "Élevé",
    analyse_par_attaque: [
      { attaque: "XSS", constat: "CSP absente", risque: "Moyen", recommandation: "Ajouter une CSP" },
    ],
    scenarios: [],
    actions_prioritaires: ["Ajouter une CSP"],
    verifications_manuelles: ["Tester les formulaires"],
    limites: ["Audit non intrusif"],
    constats_decouverts: [],
    ...extra,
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

describe("normalizeAiFindings", () => {
  const probe: ExecutedProbe = {
    id: "S1",
    outil: "web_fetch",
    cible: "/.env",
    parametres: { chemin: "/.env" },
    ok: true,
    resume: "GET /.env → HTTP 200 (120 octets lus) — fichier d'environnement possible",
    donnees: {},
  };
  const failedProbe: ExecutedProbe = { ...probe, id: "S2", ok: false, resume: "échec" };
  const rawFinding = {
    titre: "Fichier .env exposé",
    categories: ["web_data_exposure"],
    statut: "fail",
    severite: "high",
    detail: "Le fichier .env est accessible publiquement.",
    recommandation: "Supprimer le fichier.",
    preuve: "GET /.env renvoie HTTP 200.",
    sonde: "S1",
    confiance: "high",
  };

  test("accepte un constat prouvé par une sonde réussie", () => {
    const result = sampleResult();
    const out = normalizeAiFindings([rawFinding], { result, probes: [probe, failedProbe] });
    expect(out.rejected).toHaveLength(0);
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0].origin).toBe("ai");
    expect(out.findings[0].id.startsWith("ai.")).toBe(true);
    expect(out.findings[0].source).toBe("S1");
    expect(out.findings[0].evidence).toContain("S1");
    expect(out.findings[0].confidence).toBe("high");
  });

  test("refuse une preuve absente, une sonde inconnue ou en échec", () => {
    const result = sampleResult();
    const out = normalizeAiFindings(
      [
        { ...rawFinding, preuve: "" },
        { ...rawFinding, sonde: "S9" },
        { ...rawFinding, sonde: "S2" },
        { ...rawFinding, statut: "pass" },
      ],
      { result, probes: [probe, failedProbe] },
    );
    expect(out.findings).toHaveLength(0);
    expect(out.rejected.length).toBe(4);
  });

  test("borne statut/sévérité, remplace une catégorie invalide et déduplique", () => {
    const result = sampleResult();
    const out = normalizeAiFindings(
      [
        { ...rawFinding, statut: "n'importe quoi", severite: "catastrophique", categories: ["inconnue"] },
        { ...rawFinding, titre: "Content-Security-Policy absente", categories: ["web_misconfig"], sonde: "S1" },
        rawFinding,
        rawFinding,
      ],
      { result, probes: [probe] },
    );
    expect(out.findings).toHaveLength(1);
    expect(out.findings[0].status).toBe("unknown");
    expect(out.findings[0].severity).toBe("low");
    expect(out.findings[0].category).toEqual(["web_misconfig"]);
    expect(out.rejected.some((r) => /doublon/.test(r))).toBe(true);
  });
});

describe("applyAiInvestigation", () => {
  test("intègre les constats IA et recalcule score/grade/couverture", () => {
    const result = sampleResult();
    const before = result.score;
    const probe: ExecutedProbe = {
      id: "S1",
      outil: "web_fetch",
      cible: "/.env",
      parametres: {},
      ok: true,
      resume: "GET /.env → HTTP 200",
      donnees: {},
    };
    const { findings } = normalizeAiFindings(
      [
        {
          titre: "Fichier .env exposé",
          categories: ["web_data_exposure"],
          statut: "fail",
          severite: "high",
          detail: "Le fichier .env est accessible publiquement.",
          recommandation: "Supprimer le fichier.",
          preuve: "HTTP 200",
          sonde: "S1",
          confiance: "high",
        },
      ],
      { result, probes: [probe] },
    );
    const ai = normalizeAiAnalysis(
      JSON.parse(synthesisJson()),
      { model: "m", provider: "p", fallbackRisk: result.riskLabel },
    );
    ai!.enquete = { mode: "tools", sondes_executees: 1, outils: ["web_fetch"], nouveaux_constats: 1 };
    const merged = applyAiInvestigation(result, findings, [probe], ai!);
    expect(merged.score).toBeLessThan(before);
    expect(merged.findings.some((f) => f.origin === "ai" && f.source === "S1")).toBe(true);
    const cov = merged.coverage.find((c) => c.id === "web_data_exposure");
    expect(cov?.status).toBe("issues");
    expect(merged.ai?.enquete?.nouveaux_constats).toBe(1);
    const facts = merged.facts.aiInvestigation as { sondes: unknown[] };
    expect(facts.sondes).toHaveLength(1);
  });
});

describe("ProbeRunner", () => {
  test("refuse une origine hors périmètre et masque les secrets des réponses", async () => {
    const site = Bun.serve({
      port: 0,
      fetch(req) {
        const url = new URL(req.url);
        if (url.pathname === "/.env") {
          return new Response("DB_PASSWORD=TopSecret12345\nAPI_KEY=sk-abcdefghijklmnopqrstuvwxyz", {
            status: 200,
            headers: { "content-type": "text/plain" },
          });
        }
        return new Response("ok", { status: 200 });
      },
    });
    try {
      const result = sampleResult({}, `http://127.0.0.1:${site.port}`);
      const runner = new ProbeRunner({
        result,
        timeoutMs: 3000,
        deep: false,
        maxProbes: 3,
        deadlineAt: Date.now() + 10_000,
      });
      const outside = await runner.execute("web_fetch", { chemin: "https://example.com/" });
      expect(outside.ok).toBe(false);
      expect(outside.resume).toContain("Hors périmètre");
      const unknown = await runner.execute("shell_exec", { cmd: "id" });
      expect(unknown.ok).toBe(false);
      const inside = await runner.execute("web_fetch", { chemin: "/.env" });
      expect(inside.ok).toBe(true);
      expect(inside.id).toBe("S2");
      expect(inside.resume).toContain("HTTP 200");
      const serialized = JSON.stringify(inside);
      expect(serialized).not.toContain("TopSecret12345");
      expect(serialized).not.toContain("sk-abcdefghijklmnopqrstuvwxyz");
      expect(inside.donnees.contenuMasque).toBeTruthy();
      // Disallowed tool names are rejected before execution; out-of-scope
      // attempts are recorded and still count toward the quota.
      expect(runner.used).toBe(2);
      expect(runner.results).toHaveLength(2);
      expect(runner.results[0].ok).toBe(false);
    } finally {
      site.stop(true);
    }
  });

  test("expose uniquement des outils locaux en lecture seule, sans shell", () => {
    const names = getProbeToolDefinitions("computer", false).map((d) => d.function.name);
    expect(names).toEqual([
      "local_sensitive_files",
      "local_critical_permissions",
      "local_remote_access_tools",
      "local_listening_processes",
    ]);
    expect(names.some((n) => /shell|exec|command/i.test(n))).toBe(false);
  });
});

describe("runAiAnalysis", () => {
  const baseConfig = (serverPort: number | undefined): AiConfig => ({
    apiKey: "test-key-123456",
    baseUrl: `http://127.0.0.1:${serverPort}/v1`,
    model: "deepseek-v4.1-flash-1214",
    effort: "low",
    timeoutMs: 5000,
  });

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

  test("recherche active : exécute une sonde, intègre le constat IA et ne divulgue aucun secret", async () => {
    let siteHits = 0;
    const site = Bun.serve({
      port: 0,
      fetch(req) {
        siteHits++;
        const url = new URL(req.url);
        if (url.pathname === "/.env") {
          return new Response("DB_PASSWORD=TopSecret12345\nAPI_KEY=sk-abcdefghijklmnopqrstuvwxyz", {
            status: 200,
            headers: { "content-type": "text/plain" },
          });
        }
        return new Response("ok", { status: 200 });
      },
    });
    const received: Record<string, unknown>[] = [];
    let researchCalls = 0;
    const aiServer = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as Record<string, unknown>;
        received.push(body);
        if (Array.isArray(body.tools)) {
          researchCalls++;
          if (researchCalls === 1) {
            return chatMessage({
              role: "assistant",
              content: null,
              tool_calls: [
                {
                  id: "call_1",
                  type: "function",
                  function: { name: "web_fetch", arguments: JSON.stringify({ chemin: "/.env" }) },
                },
              ],
            });
          }
          return chatMessage({ role: "assistant", content: "Enquête terminée." });
        }
        return chatMessage({
          role: "assistant",
          content: synthesisJson({
            constats_decouverts: [
              {
                titre: "Fichier .env exposé",
                categories: ["web_data_exposure"],
                statut: "fail",
                severite: "high",
                detail: "Le fichier .env est accessible publiquement.",
                recommandation: "Supprimer le fichier et faire tourner les secrets.",
                preuve: "GET /.env renvoie HTTP 200 avec des variables d'environnement.",
                sonde: "S1",
                confiance: "high",
              },
            ],
          }),
        });
      },
    });
    try {
      const result = sampleResult({}, `http://127.0.0.1:${site.port}`);
      const run = await runAiAnalysis(result, baseConfig(aiServer.port), () => {});
      expect(run.error).toBeUndefined();
      expect(run.ai?.resume).toBe("Résumé de test.");
      expect(run.ai?.enquete).toEqual({
        mode: "tools",
        sondes_executees: 1,
        outils: ["web_fetch"],
        nouveaux_constats: 1,
      });
      expect(run.probes).toHaveLength(1);
      expect(run.probes![0].id).toBe("S1");
      expect(run.findings).toHaveLength(1);
      expect(run.findings![0].origin).toBe("ai");
      expect(siteHits).toBe(1);

      // First two requests are tool research; the third is the JSON synthesis.
      expect(Array.isArray(received[0].tools)).toBe(true);
      expect(received[0].reasoning_effort).toBe("low");
      expect(received[0].model).toBe("deepseek-v4.1-flash-1214");
      expect(Array.isArray(received[2].tools)).toBe(false);
      const sent = JSON.stringify(received);
      expect(sent).not.toContain("TopSecret12345");
      expect(sent).not.toContain("sk-abcdefghijklmnopqrstuvwxyz");
      expect(sent).not.toContain("SuperSecret123");
      expect(sent).not.toContain("alice@example.com");
      expect(sent).not.toContain("machine-secrete");
      expect(sent).not.toContain("test-key-123456");

      const merged = applyAiInvestigation(result, run.findings ?? [], run.probes ?? [], run.ai);
      expect(merged.score).toBeLessThan(result.score);
      expect(merged.findings.some((f) => f.origin === "ai")).toBe(true);
    } finally {
      aiServer.stop(true);
      site.stop(true);
    }
  });

  test("repli sans outils puis response_format (json_schema → json_object)", async () => {
    const received: Record<string, unknown>[] = [];
    const server = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as Record<string, unknown>;
        received.push(body);
        if (Array.isArray(body.tools)) {
          return jsonResponse({ error: { message: "tools are not supported by this endpoint" } }, 400);
        }
        const rf = body.response_format as { type?: string } | undefined;
        if (rf?.type === "json_schema") {
          return jsonResponse({ error: { message: "response_format json_schema is not supported" } }, 400);
        }
        return chatMessage({ role: "assistant", content: synthesisJson() });
      },
    });
    try {
      const result = await runAiAnalysis(sampleResult(), baseConfig(server.port), () => {});
      expect(result.error).toBeUndefined();
      expect(result.ai?.resume).toBe("Résumé de test.");
      expect(result.ai?.actions_prioritaires).toEqual(["Ajouter une CSP"]);
      expect(result.ai?.enquete?.mode).toBe("plan");
      expect(result.ai?.enquete?.sondes_executees).toBe(0);
      expect(result.findings).toEqual([]);
      expect(result.warnings.some((w) => /recherche active/i.test(w))).toBe(true);
      expect(result.warnings.some((w) => /json_schema/.test(w))).toBe(true);
      expect(received).toHaveLength(3);
      expect(Array.isArray(received[0].tools)).toBe(true);
      expect((received[1].response_format as { type: string }).type).toBe("json_schema");
      expect((received[2].response_format as { type: string }).type).toBe("json_object");
      const sent = JSON.stringify(received);
      expect(sent).not.toContain("SuperSecret123");
      expect(sent).not.toContain("alice@example.com");
      expect(sent).not.toContain("sk-abcdefghijklmnopqrstuvwxyz");
      expect(sent).not.toContain("machine-secrete");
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
