import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";
import type { AiAnalysis, Finding, ScanResult } from "./types.ts";
import {
  SEVERITY_LABEL,
  STATUS_LABEL,
  escapeHtml,
  escapeMarkdownCell,
  escapeMarkdownText,
  formatDateFr,
  formatDuration,
  sanitizeText,
  slugify,
  timestampForFile,
} from "./util.ts";
import { countByStatus, countIssuesBySeverity } from "./scoring.ts";
import { coverageStatusLabel } from "./attack-catalog.ts";

export type ReportFormat = "markdown" | "html" | "json";

export function parseReportFormat(value: string): ReportFormat | null {
  const v = value.trim().toLowerCase();
  if (v === "md" || v === "markdown" || v === "marque" || v === "markdown-fr") return "markdown";
  if (v === "html" || v === "htm") return "html";
  if (v === "json") return "json";
  return null;
}

export function formatExtension(format: ReportFormat): string {
  return format === "markdown" ? "md" : format;
}

export function defaultReportFilename(result: ScanResult, format: ReportFormat): string {
  const slug = slugify(result.target);
  return `cybercheck-${slug}-${timestampForFile()}.${formatExtension(format)}`;
}

export function findingStatusMarker(status: Finding["status"]): string {
  switch (status) {
    case "fail":
      return "✖";
    case "warn":
      return "▲";
    case "pass":
      return "✔";
    case "unknown":
      return "?";
    case "info":
      return "ℹ";
  }
}

function aiProbesFromFacts(result: ScanResult): Record<string, unknown>[] {
  const info = result.facts.aiInvestigation as { sondes?: unknown } | undefined;
  if (!info || !Array.isArray(info.sondes)) return [];
  return info.sondes.filter((p): p is Record<string, unknown> => Boolean(p) && typeof p === "object");
}

function markdownLines(text: string): string {
  return escapeMarkdownText(text || "")
    .split(/\r?\n/)
    .map((l) => l.trimEnd())
    .join("\n");
}

function renderMarkdownFinding(f: Finding): string {
  const lines: string[] = [];
  lines.push(`### ${findingStatusMarker(f.status)} ${escapeMarkdownText(f.title)}`);
  lines.push("");
  lines.push(`- **Statut** : ${STATUS_LABEL[f.status]}`);
  lines.push(`- **Sévérité** : ${SEVERITY_LABEL[f.severity]}`);
  lines.push(`- **Identifiant** : \`${f.id}\``);
  if (f.category.length > 0) lines.push(`- **Catégories** : ${f.category.map((c) => `\`${c}\``).join(", ")}`);
  if (f.origin === "ai") {
    lines.push(
      `- **Origine** : constat découvert par l'IA${f.source ? ` (sonde \`${f.source}\`)` : ""}${f.confidence ? ` · confiance ${f.confidence === "high" ? "élevée" : "moyenne"}` : ""}`,
    );
  }
  lines.push("");
  lines.push(markdownLines(f.detail));
  lines.push("");
  if (f.recommendation) {
    lines.push(`**Recommandation :** ${markdownLines(f.recommendation)}`);
    lines.push("");
  }
  if (f.evidence) {
    lines.push("**Preuve / observation :**");
    lines.push("");
    lines.push("```");
    lines.push(sanitizeText(f.evidence, 600));
    lines.push("```");
    lines.push("");
  }
  return lines.join("\n");
}

function renderAiMarkdown(ai: AiAnalysis, probes: Record<string, unknown>[]): string {
  const lines: string[] = [];
  lines.push("## Synthèse de l'analyse IA");
  lines.push("");
  lines.push(`> Générée par \`${escapeMarkdownText(ai.model)}\` via ${escapeMarkdownText(ai.provider)}. Le score et le niveau de risque de l'outil restent déterministes ; l'IA ajoute une lecture, des scénarios et des priorités.`);
  lines.push("");
  if (ai.resume) {
    lines.push("### Résumé");
    lines.push("");
    lines.push(markdownLines(ai.resume));
    lines.push("");
  }
  if (ai.enquete) {
    lines.push("### Enquête active");
    lines.push("");
    lines.push(`- **Mode** : ${ai.enquete.mode === "tools" ? "sondes guidées par l'IA" : "synthèse sans sonde (outils indisponibles)"}`);
    lines.push(`- **Sondes exécutées** : ${ai.enquete.sondes_executees}`);
    lines.push(`- **Nouveaux constats validés** : ${ai.enquete.nouveaux_constats}`);
    if (ai.enquete.outils.length > 0) {
      lines.push(`- **Outils utilisés** : ${ai.enquete.outils.map((o) => `\`${sanitizeText(o, 60)}\``).join(", ")}`);
    }
    lines.push("");
    if (probes.length > 0) {
      lines.push("| Sonde | Outil | Cible | Résultat |");
      lines.push("| --- | --- | --- | --- |");
      for (const p of probes.slice(0, 40)) {
        const ok = p.ok === true ? "OK" : "Échec";
        lines.push(
          `| ${escapeMarkdownCell(p.id ?? "—")} | ${escapeMarkdownCell(p.outil ?? "—")} | ${escapeMarkdownCell(p.cible ?? "—")} | ${ok} — ${escapeMarkdownCell(p.resume ?? "")} |`,
        );
      }
      lines.push("");
    }
  }
  if (ai.analyse_par_attaque.length > 0) {
    lines.push("### Analyse par type d'attaque");
    lines.push("");
    for (const item of ai.analyse_par_attaque) {
      lines.push(`#### ${escapeMarkdownText(item.attaque)}`);
      lines.push("");
      if (item.constat) lines.push(`**Constat :** ${markdownLines(item.constat)}`);
      if (item.risque) lines.push(`**Risque :** ${markdownLines(item.risque)}`);
      if (item.recommandation) lines.push(`**Recommandation :** ${markdownLines(item.recommandation)}`);
      lines.push("");
    }
  }
  if (ai.scenarios.length > 0) {
    lines.push("### Scénarios d'attaque plausibles");
    lines.push("");
    for (const sc of ai.scenarios) {
      lines.push(`- **${escapeMarkdownText(sc.nom)}**`);
      if (sc.deroulement) lines.push(`  - Déroulement : ${markdownLines(sc.deroulement)}`);
      if (sc.impact) lines.push(`  - Impact : ${markdownLines(sc.impact)}`);
    }
    lines.push("");
  }
  if (ai.actions_prioritaires.length > 0) {
    lines.push("### Actions prioritaires");
    lines.push("");
    ai.actions_prioritaires.forEach((a, i) => lines.push(`${i + 1}. ${markdownLines(a)}`));
    lines.push("");
  }
  if (ai.verifications_manuelles.length > 0) {
    lines.push("### Vérifications manuelles recommandées");
    lines.push("");
    for (const v of ai.verifications_manuelles) lines.push(`- ${markdownLines(v)}`);
    lines.push("");
  }
  if (ai.limites.length > 0) {
    lines.push("### Limites de l'analyse");
    lines.push("");
    for (const l of ai.limites) lines.push(`- ${markdownLines(l)}`);
    lines.push("");
  }
  return lines.join("\n");
}

export function renderMarkdown(result: ScanResult): string {
  const lines: string[] = [];
  const statusCounts = countByStatus(result.findings);
  const sevCounts = countIssuesBySeverity(result.findings);
  const targetTypeLabel = result.targetType === "computer" ? "Ordinateur local" : "Site web";

  lines.push(`# Rapport d'audit CyberCheck — ${escapeMarkdownText(result.target)}`);
  lines.push("");
  lines.push(`- **Cible** : ${escapeMarkdownText(result.target)}`);
  lines.push(`- **Type** : ${targetTypeLabel}`);
  lines.push(`- **Date** : ${formatDateFr(result.startedAt)}`);
  lines.push(`- **Durée** : ${formatDuration(result.durationMs)}`);
  lines.push(`- **Outil** : ${result.tool.name} ${result.tool.version}`);
  lines.push(`- **Score déterministe** : **${result.score}/100** (note ${result.grade}) — risque **${result.riskLabel}**`);
  lines.push("");
  lines.push("> Audit non intrusif : aucun exploit n'est exécuté. Un score élevé ne garantit pas l'absence de vulnérabilité. Les résultats automatiques doivent être complétés par des vérifications manuelles.");
  lines.push("");

  lines.push("## Résumé");
  lines.push("");
  lines.push(`- Problèmes bloquants ou à corriger : **${statusCounts.fail}**`);
  lines.push(`- Points à surveiller : **${statusCounts.warn}**`);
  lines.push(`- Contrôles non vérifiés : **${statusCounts.unknown}**`);
  lines.push(`- Contrôles conformes : **${statusCounts.pass}**`);
  lines.push(`- Informations : **${statusCounts.info}**`);
  lines.push("");
  lines.push(
    `Sévérités des problèmes : critique ${sevCounts.critical}, élevée ${sevCounts.high}, moyenne ${sevCounts.medium}, faible ${sevCounts.low}.`,
  );
  lines.push("");

  if (result.ai) {
    lines.push(renderAiMarkdown(result.ai, aiProbesFromFacts(result)));
  } else if (result.aiSkipped) {
    lines.push("## Analyse IA");
    lines.push("");
    lines.push(
      result.aiError
        ? `Analyse IA non effectuée : ${markdownLines(result.aiError)}`
        : "Analyse IA désactivée (option `--no-ai` ou absence de clé configurée).",
    );
    lines.push("");
  } else if (result.aiError) {
    lines.push("## Analyse IA");
    lines.push("");
    lines.push(`Analyse IA indisponible : ${markdownLines(result.aiError)}`);
    lines.push("");
  }

  const issues = result.findings.filter((f) => f.status === "fail" || f.status === "warn");
  const otherChecks = result.findings.filter((f) => f.status === "unknown");
  const passed = result.findings.filter((f) => f.status === "pass" || f.status === "info");

  lines.push("## Constats détaillés");
  lines.push("");
  if (issues.length === 0) {
    lines.push("Aucun problème détecté par les contrôles automatiques.");
    lines.push("");
  } else {
    for (const f of issues) {
      lines.push(renderMarkdownFinding(f));
    }
  }

  if (otherChecks.length > 0) {
    lines.push("## Points non vérifiés automatiquement");
    lines.push("");
    for (const f of otherChecks) lines.push(renderMarkdownFinding(f));
  }

  if (passed.length > 0) {
    lines.push("## Contrôles conformes et informations");
    lines.push("");
    lines.push("| Statut | Sévérité | Contrôle |");
    lines.push("| --- | --- | --- |");
    for (const f of passed) {
      lines.push(`| ${escapeMarkdownCell(STATUS_LABEL[f.status])} | ${escapeMarkdownCell(SEVERITY_LABEL[f.severity])} | ${escapeMarkdownCell(f.title)} |`);
    }
    lines.push("");
  }

  lines.push("## Couverture des cyberattaques classiques");
  lines.push("");
  lines.push("| Catégorie | Statut | Gravité | Contrôles |");
  lines.push("| --- | --- | --- | --- |");
  for (const c of result.coverage) {
    lines.push(
      `| ${escapeMarkdownCell(c.name)} | ${escapeMarkdownCell(coverageStatusLabel(c.status))} | ${c.worstSeverity ? SEVERITY_LABEL[c.worstSeverity] : "—"} | ${c.checkIds.length > 0 ? escapeMarkdownCell(c.checkIds.join(", ")) : "—"} |`,
    );
  }
  lines.push("");
  const manual = result.coverage.filter((c) => c.status === "manual" || c.status === "partial");
  if (manual.length > 0) {
    lines.push("### Vérifications manuelles par catégorie");
    lines.push("");
    for (const c of manual) {
      lines.push(`- **${escapeMarkdownText(c.name)}** : ${markdownLines(c.manualGuidance)}`);
    }
    lines.push("");
  }

  lines.push("## Détails techniques (faits structurés)");
  lines.push("");
  lines.push("```json");
  lines.push(JSON.stringify(result.facts, null, 2));
  lines.push("```");
  lines.push("");
  lines.push("---");
  lines.push("");
  lines.push(`Rapport généré par ${result.tool.name} ${result.tool.version}. Ne contient aucun mot de passe, clé API ou nom d'utilisateur.`);
  lines.push("");
  return lines.join("\n");
}

function htmlList(items: string[], className = ""): string {
  if (items.length === 0) return "";
  return `<ul${className ? ` class="${className}"` : ""}>${items.map((i) => `<li>${escapeHtml(i)}</li>`).join("")}</ul>`;
}

function renderAiHtml(ai: AiAnalysis, probes: Record<string, unknown>[]): string {
  const parts: string[] = [];
  parts.push('<section class="card ai">');
  parts.push('<h2>Synthèse de l’analyse IA</h2>');
  parts.push(
    `<p class="muted">Générée par <code>${escapeHtml(ai.model)}</code> via ${escapeHtml(ai.provider)}. Le score et le niveau de risque de l’outil restent déterministes ; l’IA ajoute une lecture, des scénarios et des priorités.</p>`,
  );
  if (ai.resume) {
    parts.push('<h3>Résumé</h3>');
    parts.push(`<p class="preline">${escapeHtml(ai.resume)}</p>`);
  }
  if (ai.enquete) {
    parts.push('<h3>Enquête active</h3>');
    parts.push('<ul>');
    parts.push(
      `<li><strong>Mode :</strong> ${ai.enquete.mode === "tools" ? "sondes guidées par l’IA" : "synthèse sans sonde (outils indisponibles)"}</li>`,
    );
    parts.push(`<li><strong>Sondes exécutées :</strong> ${ai.enquete.sondes_executees}</li>`);
    parts.push(`<li><strong>Nouveaux constats validés :</strong> ${ai.enquete.nouveaux_constats}</li>`);
    if (ai.enquete.outils.length > 0) {
      parts.push(`<li><strong>Outils utilisés :</strong> ${ai.enquete.outils.map((o) => `<code>${escapeHtml(sanitizeText(o, 60))}</code>`).join(", ")}</li>`);
    }
    parts.push("</ul>");
    if (probes.length > 0) {
      parts.push("<table><thead><tr><th>Sonde</th><th>Outil</th><th>Cible</th><th>Résultat</th></tr></thead><tbody>");
      for (const p of probes.slice(0, 40)) {
        const ok = p.ok === true ? "OK" : "Échec";
        parts.push(
          `<tr><td><code>${escapeHtml(p.id ?? "—")}</code></td><td><code>${escapeHtml(p.outil ?? "—")}</code></td><td>${escapeHtml(p.cible ?? "—")}</td><td>${ok} — ${escapeHtml(p.resume ?? "")}</td></tr>`,
        );
      }
      parts.push("</tbody></table>");
    }
  }
  if (ai.analyse_par_attaque.length > 0) {
    parts.push('<h3>Analyse par type d’attaque</h3>');
    for (const item of ai.analyse_par_attaque) {
      parts.push('<div class="ai-attack">');
      parts.push(`<h4>${escapeHtml(item.attaque)}</h4>`);
      if (item.constat) parts.push(`<p><strong>Constat :</strong> <span class="preline">${escapeHtml(item.constat)}</span></p>`);
      if (item.risque) parts.push(`<p><strong>Risque :</strong> <span class="preline">${escapeHtml(item.risque)}</span></p>`);
      if (item.recommandation) parts.push(`<p><strong>Recommandation :</strong> <span class="preline">${escapeHtml(item.recommandation)}</span></p>`);
      parts.push("</div>");
    }
  }
  if (ai.scenarios.length > 0) {
    parts.push('<h3>Scénarios d’attaque plausibles</h3>');
    for (const sc of ai.scenarios) {
      parts.push('<div class="scenario">');
      parts.push(`<h4>${escapeHtml(sc.nom)}</h4>`);
      if (sc.deroulement) parts.push(`<p><strong>Déroulement :</strong> ${escapeHtml(sc.deroulement)}</p>`);
      if (sc.impact) parts.push(`<p><strong>Impact :</strong> ${escapeHtml(sc.impact)}</p>`);
      parts.push("</div>");
    }
  }
  if (ai.actions_prioritaires.length > 0) {
    parts.push("<h3>Actions prioritaires</h3>");
    parts.push(`<ol>${ai.actions_prioritaires.map((a) => `<li>${escapeHtml(a)}</li>`).join("")}</ol>`);
  }
  if (ai.verifications_manuelles.length > 0) {
    parts.push("<h3>Vérifications manuelles recommandées</h3>");
    parts.push(htmlList(ai.verifications_manuelles));
  }
  if (ai.limites.length > 0) {
    parts.push("<h3>Limites de l’analyse</h3>");
    parts.push(htmlList(ai.limites));
  }
  parts.push("</section>");
  return parts.join("\n");
}

function renderFindingHtml(f: Finding): string {
  const parts: string[] = [];
  parts.push(`<article class="finding ${f.status} sev-${f.severity}">`);
  parts.push(
    `<h3><span class="badge ${f.status}">${escapeHtml(STATUS_LABEL[f.status])}</span> <span class="badge sev-${f.severity}">${escapeHtml(SEVERITY_LABEL[f.severity])}</span> ${escapeHtml(f.title)}</h3>`,
  );
  const originMeta =
    f.origin === "ai"
      ? ` · Découvert par l’IA${f.source ? ` (sonde <code>${escapeHtml(f.source)}</code>)` : ""}${f.confidence ? ` · confiance ${f.confidence === "high" ? "élevée" : "moyenne"}` : ""}`
      : "";
  parts.push(`<p class="meta">Identifiant : <code>${escapeHtml(f.id)}</code>${f.category.length ? ` · Catégories : ${f.category.map((c) => `<code>${escapeHtml(c)}</code>`).join(", ")}` : ""}${originMeta}</p>`);
  parts.push(`<p class="preline">${escapeHtml(f.detail)}</p>`);
  if (f.recommendation) parts.push(`<p><strong>Recommandation :</strong> <span class="preline">${escapeHtml(f.recommendation)}</span></p>`);
  if (f.evidence) parts.push(`<details><summary>Preuve / observation</summary><pre>${escapeHtml(f.evidence)}</pre></details>`);
  parts.push("</article>");
  return parts.join("\n");
}

export function renderHtml(result: ScanResult): string {
  const statusCounts = countByStatus(result.findings);
  const sevCounts = countIssuesBySeverity(result.findings);
  const issues = result.findings.filter((f) => f.status === "fail" || f.status === "warn");
  const unknowns = result.findings.filter((f) => f.status === "unknown");
  const passed = result.findings.filter((f) => f.status === "pass" || f.status === "info");
  const targetTypeLabel = result.targetType === "computer" ? "Ordinateur local" : "Site web";
  const manualCoverage = result.coverage.filter((c) => c.status === "manual" || c.status === "partial");

  let aiBlock = "";
  if (result.ai) {
    aiBlock = renderAiHtml(result.ai, aiProbesFromFacts(result));
  } else if (result.aiSkipped) {
    aiBlock = `<section class="card"><h2>Analyse IA</h2><p class="muted">${
      result.aiError
        ? `Analyse IA non effectuée : ${escapeHtml(result.aiError)}`
        : "Analyse IA désactivée (option --no-ai ou absence de clé configurée)."
    }</p></section>`;
  } else if (result.aiError) {
    aiBlock = `<section class="card"><h2>Analyse IA</h2><p class="warn-text">Analyse IA indisponible : ${escapeHtml(result.aiError)}</p></section>`;
  }

  return `<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>Rapport CyberCheck — ${escapeHtml(result.target)}</title>
<style>
:root { color-scheme: light; --bg:#f4f6fa; --card:#fff; --text:#1c2433; --muted:#5b6678; --border:#dfe5ee; --accent:#1f5f99; --good:#1c7c4a; --warn:#a16207; --bad:#b42318; --crit:#7a1a12; }
* { box-sizing: border-box; }
body { margin:0; padding:24px; background:var(--bg); color:var(--text); font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif; line-height:1.55; }
main { max-width: 980px; margin: 0 auto; }
header.hero { background: linear-gradient(135deg, #16324f, #1f5f99); color:#fff; border-radius:14px; padding:28px 30px; margin-bottom:20px; }
header.hero h1 { margin:0 0 8px; font-size:1.6rem; overflow-wrap:anywhere; }
header.hero p { margin:4px 0; color:#dce8f5; }
.score-row { display:flex; flex-wrap:wrap; gap:16px; align-items:center; margin-top:16px; }
.score { font-size:2.4rem; font-weight:800; padding:10px 20px; border-radius:12px; background:#ffffff22; border:1px solid #ffffff55; }
.grade { font-size:1.1rem; font-weight:700; }
.card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:20px 24px; margin-bottom:18px; }
h2 { margin:0 0 12px; font-size:1.25rem; color:#14304d; }
h3 { margin:18px 0 8px; font-size:1.05rem; }
h4 { margin:12px 0 4px; font-size:0.98rem; }
.muted { color:var(--muted); font-size:0.92rem; }
.preline { white-space: pre-line; }
code { background:#eef2f7; padding:1px 5px; border-radius:4px; font-size:0.88em; overflow-wrap:anywhere; }
pre { background:#0f172a; color:#e6edf7; padding:12px; border-radius:8px; overflow:auto; white-space:pre-wrap; overflow-wrap:anywhere; font-size:0.82rem; }
table { width:100%; border-collapse:collapse; font-size:0.92rem; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
th { background:#f0f4f9; }
.grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(150px,1fr)); gap:12px; }
.stat { background:#f7f9fc; border:1px solid var(--border); border-radius:10px; padding:12px; text-align:center; }
.stat strong { display:block; font-size:1.5rem; }
.finding { border:1px solid var(--border); border-left:5px solid var(--muted); border-radius:8px; padding:12px 16px; margin:10px 0; background:#fbfcfe; }
.finding.fail { border-left-color: var(--bad); }
.finding.warn { border-left-color: var(--warn); }
.finding.unknown { border-left-color: #4b5563; }
.finding.sev-critical { border-left-color: var(--crit); }
.badge { display:inline-block; font-size:0.75rem; font-weight:700; padding:2px 8px; border-radius:999px; background:#e5e7eb; color:#111827; vertical-align:middle; }
.badge.fail { background:#fee4e2; color:var(--bad); }
.badge.warn { background:#fef3c7; color:var(--warn); }
.badge.pass { background:#dcfce7; color:var(--good); }
.badge.unknown { background:#e5e7eb; color:#374151; }
.badge.info { background:#e0f2fe; color:#075985; }
.badge.sev-critical { background:#7a1a12; color:#fff; }
.badge.sev-high { background:#fee4e2; color:#b42318; }
.badge.sev-medium { background:#fef3c7; color:#92400e; }
.badge.sev-low { background:#e0f2fe; color:#075985; }
.badge.sev-info { background:#f1f5f9; color:#475569; }
.ai { border-left:5px solid var(--accent); }
.ai-attack, .scenario { border:1px solid var(--border); border-radius:8px; padding:8px 14px; margin:10px 0; background:#fafcff; }
.notice { background:#fff8e6; border:1px solid #f3d68a; border-radius:10px; padding:12px 16px; margin-bottom:18px; font-size:0.92rem; }
.warn-text { color:var(--warn); }
details { margin-top:8px; }
footer { color:var(--muted); font-size:0.85rem; text-align:center; margin:24px 0 8px; }
@media print { body { background:#fff; padding:0; } .card, header.hero { break-inside: avoid; } details { display:block; } }
</style>
</head>
<body>
<main>
<header class="hero">
  <h1>Rapport d’audit CyberCheck — ${escapeHtml(result.target)}</h1>
  <p>${escapeHtml(targetTypeLabel)} · ${escapeHtml(formatDateFr(result.startedAt))} · durée ${escapeHtml(formatDuration(result.durationMs))}</p>
  <p>${escapeHtml(result.tool.name)} ${escapeHtml(result.tool.version)}</p>
  <div class="score-row">
    <div class="score">${result.score}/100</div>
    <div>
      <div class="grade">Note ${escapeHtml(result.grade)} — Risque ${escapeHtml(result.riskLabel)}</div>
      <div class="muted" style="color:#dce8f5">Score déterministe calculé par l’outil</div>
    </div>
  </div>
</header>
<div class="notice">Audit non intrusif : aucun exploit n’est exécuté. Un score élevé ne garantit pas l’absence de vulnérabilité. Complétez par des vérifications manuelles.</div>
<section class="card">
  <h2>Résumé</h2>
  <div class="grid">
    <div class="stat"><strong>${statusCounts.fail}</strong>À corriger</div>
    <div class="stat"><strong>${statusCounts.warn}</strong>À surveiller</div>
    <div class="stat"><strong>${statusCounts.unknown}</strong>Non vérifiés</div>
    <div class="stat"><strong>${statusCounts.pass}</strong>Conformes</div>
    <div class="stat"><strong>${statusCounts.info}</strong>Informations</div>
  </div>
  <p class="muted">Sévérités des problèmes : critique ${sevCounts.critical}, élevée ${sevCounts.high}, moyenne ${sevCounts.medium}, faible ${sevCounts.low}.</p>
</section>
${aiBlock}
<section class="card">
  <h2>Constats détaillés</h2>
  ${issues.length === 0 ? "<p>Aucun problème détecté par les contrôles automatiques.</p>" : issues.map(renderFindingHtml).join("\n")}
</section>
${unknowns.length > 0 ? `<section class="card"><h2>Points non vérifiés automatiquement</h2>${unknowns.map(renderFindingHtml).join("\n")}</section>` : ""}
<section class="card">
  <h2>Contrôles conformes et informations</h2>
  <table><thead><tr><th>Statut</th><th>Sévérité</th><th>Contrôle</th></tr></thead><tbody>
  ${passed.map((f) => `<tr><td>${escapeHtml(STATUS_LABEL[f.status])}</td><td>${escapeHtml(SEVERITY_LABEL[f.severity])}</td><td>${escapeHtml(f.title)}</td></tr>`).join("\n")}
  </tbody></table>
</section>
<section class="card">
  <h2>Couverture des cyberattaques classiques</h2>
  <table><thead><tr><th>Catégorie</th><th>Statut</th><th>Gravité</th><th>Contrôles</th></tr></thead><tbody>
  ${result.coverage
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.name)}</td><td>${escapeHtml(coverageStatusLabel(c.status))}</td><td>${c.worstSeverity ? escapeHtml(SEVERITY_LABEL[c.worstSeverity]) : "—"}</td><td>${escapeHtml(c.checkIds.join(", ") || "—")}</td></tr>`,
    )
    .join("\n")}
  </tbody></table>
  ${manualCoverage.length > 0 ? `<h3>Vérifications manuelles par catégorie</h3><ul>${manualCoverage.map((c) => `<li><strong>${escapeHtml(c.name)}</strong> : ${escapeHtml(c.manualGuidance)}</li>`).join("")}</ul>` : ""}
</section>
<section class="card">
  <h2>Détails techniques (faits structurés)</h2>
  <details><summary>Afficher les faits structurés JSON</summary><pre>${escapeHtml(JSON.stringify(result.facts, null, 2))}</pre></details>
</section>
<footer>Rapport généré par ${escapeHtml(result.tool.name)} ${escapeHtml(result.tool.version)}. Ne contient aucun mot de passe, clé API ou nom d’utilisateur.</footer>
</main>
</body>
</html>
`;
}

export function renderJson(result: ScanResult): string {
  return JSON.stringify(result, null, 2) + "\n";
}

export function renderReport(result: ScanResult, format: ReportFormat): string {
  if (format === "json") return renderJson(result);
  if (format === "html") return renderHtml(result);
  return renderMarkdown(result);
}

export async function writeReport(outputPath: string, content: string): Promise<void> {
  const resolved = path.resolve(outputPath);
  await mkdir(path.dirname(resolved), { recursive: true });
  await writeFile(resolved, content, "utf8");
}
