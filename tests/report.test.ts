import { describe, expect, test } from "bun:test";
import { renderHtml, renderJson, renderMarkdown, defaultReportFilename } from "../src/report.ts";
import { finalizeResult } from "../src/scoring.ts";

function sample() {
  return finalizeResult({
    targetType: "website",
    target: "https://exemple.test",
    startedAt: "2026-12-24T10:00:00.000Z",
    durationMs: 1234,
    findings: [
      {
        id: "web.test.xss",
        title: 'Titre <script>alert("x")</script>',
        category: ["web_injection"],
        status: "fail",
        severity: "high",
        detail: "Détail <b>non échappé</b> & données",
        recommendation: "Corriger & vérifier",
        evidence: "preuve <img src=x>",
      },
      {
        id: "web.test.pass",
        title: "Contrôle conforme",
        category: [],
        status: "pass",
        severity: "info",
        detail: "Tout va bien",
        recommendation: "Rien",
      },
    ],
    facts: { http: { status: 200 }, note: "<script>" },
  });
}

describe("rapports", () => {
  test("Markdown contient les sections clés et le score", () => {
    const md = renderMarkdown(sample());
    expect(md).toContain("# Rapport d'audit CyberCheck — https://exemple.test");
    expect(md).toContain("Score déterministe");
    expect(md).toContain("Couverture des cyberattaques classiques");
    expect(md).toContain("Titre <script>");
    expect(md).toContain("```json");
  });

  test("HTML échappe les contenus non fiables et n'inclut pas de scripts exécutables", () => {
    const html = renderHtml(sample());
    expect(html).toContain("<!DOCTYPE html>");
    expect(html).toContain("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");
    expect(html).not.toContain('<script>alert("x")</script>');
    expect(html).toContain("Content-Security-Policy");
    expect(html).toContain("Détail &lt;b&gt;non échappé&lt;/b&gt; &amp; données");
    expect(html).toContain("preuve &lt;img src=x&gt;");
  });

  test("JSON est valide et complet", () => {
    const parsed = JSON.parse(renderJson(sample()));
    expect(parsed.target).toBe("https://exemple.test");
    expect(parsed.findings).toHaveLength(2);
    expect(parsed.coverage.length).toBe(12);
  });

  test("nom de fichier par défaut sans caractères dangereux", () => {
    const name = defaultReportFilename(sample(), "html");
    expect(name).toMatch(/^cybercheck-[a-z0-9-]+-\d{8}-\d{6}\.html$/);
  });
});
