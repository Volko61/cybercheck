import { describe, expect, test } from "bun:test";
import { computeScore, finalizeResult, meetsFailThreshold } from "../src/scoring.ts";
import { buildCoverage } from "../src/attack-catalog.ts";
import type { Finding } from "../src/types.ts";
import { extractJsonObject, redactSecret, sanitizeText } from "../src/util.ts";

const finding = (over: Partial<Finding>): Finding => ({
  id: "test",
  title: "Test",
  category: [],
  status: "pass",
  severity: "info",
  detail: "",
  recommendation: "",
  ...over,
});

describe("score déterministe", () => {
  test("score 100 sans problème et déductions stables", () => {
    expect(computeScore([finding({ status: "pass" })]).score).toBe(100);
    const critical = computeScore([finding({ status: "fail", severity: "critical" })]);
    expect(critical.score).toBe(70);
    expect(critical.grade).toBe("C");
    const warning = computeScore([finding({ status: "warn", severity: "medium" })]);
    // 7 * 0.6 = 4.2 -> 100 - 4.2 = 95.8 -> arrondi 96
    expect(warning.score).toBe(96);
  });

  test("seuil --fail-on", () => {
    const findings = [finding({ status: "warn", severity: "medium" })];
    expect(meetsFailThreshold(findings, "medium")).toBe(true);
    expect(meetsFailThreshold(findings, "high")).toBe(false);
    const pass = [finding({ status: "pass", severity: "critical" })];
    expect(meetsFailThreshold(pass, "low")).toBe(false);
  });
});

describe("couverture des attaques", () => {
  test("mappe correctement les statuts", () => {
    const findings = [
      finding({ id: "web.a", status: "fail", severity: "high", category: ["web_crypto"] }),
      finding({ id: "web.b", status: "pass", category: ["web_auth"] }),
      finding({ id: "web.c", status: "unknown", category: ["web_ddos"] }),
    ];
    const coverage = buildCoverage("website", findings);
    const crypto = coverage.find((c) => c.id === "web_crypto")!;
    const auth = coverage.find((c) => c.id === "web_auth")!;
    const ddos = coverage.find((c) => c.id === "web_ddos")!;
    expect(crypto.status).toBe("issues");
    expect(crypto.worstSeverity).toBe("high");
    expect(auth.status).toBe("protected");
    expect(ddos.status).toBe("manual");
  });
});

describe("utilitaires", () => {
  test("redactSecret ne laisse aucun préfixe du secret", () => {
    const redacted = redactSecret("sk-abcdefghijklmnopqrstuvwxyz");
    expect(redacted).not.toContain("sk-a");
    expect(redacted).toContain("masqué");
  });

  test("extractJsonObject tolère les fences et le texte autour", () => {
    expect(extractJsonObject('```json\n{"a":1}\n```')).toEqual({ a: 1 });
    expect(extractJsonObject('Voici le résultat : {"a":{"b":"x}"}} merci')).toEqual({ a: { b: "x}" } });
    expect(extractJsonObject("pas de json")).toBeNull();
  });

  test("sanitizeText retire les caractères de contrôle", () => {
    expect(sanitizeText("a\u0000b\u001bc", 100)).toBe("a b c");
  });
});

describe("finalizeResult", () => {
  test("trie les constats et calcule la couverture", () => {
    const res = finalizeResult({
      targetType: "computer",
      target: "Ordinateur local (Linux)",
      startedAt: "2026-12-24T00:00:00.000Z",
      durationMs: 5,
      findings: [
        finding({ id: "a", status: "pass" }),
        finding({ id: "b", status: "fail", severity: "critical", category: ["malware_ransomware"] }),
      ],
      facts: {},
    });
    expect(res.findings[0].status).toBe("fail");
    expect(res.coverage).toHaveLength(10);
  });
});
