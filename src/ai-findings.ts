import type { ExecutedProbe } from "./ai-probes.ts";
import { COMPUTER_ATTACKS, WEBSITE_ATTACKS } from "./attack-catalog.ts";
import { finalizeResult } from "./scoring.ts";
import type { AiAnalysis, Finding, FindingStatus, ScanResult, Severity, TargetType } from "./types.ts";
import { redactSensitiveText, sanitizeText, slugify, truncate, unique } from "./util.ts";

export const MAX_AI_FINDINGS = 8;

const CATEGORY_IDS: Record<TargetType, Set<string>> = {
  computer: new Set(COMPUTER_ATTACKS.map((a) => a.id)),
  website: new Set(WEBSITE_ATTACKS.map((a) => a.id)),
};

const VALID_STATUSES = new Set<FindingStatus>(["fail", "warn", "unknown"]);
const VALID_SEVERITIES = new Set<Severity>(["critical", "high", "medium", "low"]);

const STOP_WORDS = new Set([
  "les", "des", "une", "pour", "sur", "dans", "avec", "sans", "par", "est", "sont", "pas", "aucun",
  "aucune", "absence", "present", "presente", "detecte", "detectee", "detecter", "trouve", "trouvee",
  "site", "web", "page", "http", "https", "serveur", "service", "fichier", "fichiers", "config",
  "configuration", "expose", "exposee", "exposes", "exposees", "public", "publique", "the", "and",
  "fort", "faible", "moyen", "eleve", "critique",
]);

function clean(value: unknown, max: number): string {
  if (value === null || value === undefined) return "";
  if (typeof value !== "string" && typeof value !== "number" && typeof value !== "boolean") return "";
  return truncate(redactSensitiveText(sanitizeText(value, max)), max);
}

function normalizeText(value: string): string {
  return value
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "");
}

function tokens(value: string): Set<string> {
  const out = new Set<string>();
  for (const token of normalizeText(value).split(/[^a-z0-9]+/)) {
    if (token.length >= 3 && !STOP_WORDS.has(token)) out.add(token);
  }
  return out;
}

function titleSimilarity(a: string, b: string): number {
  const ta = tokens(a);
  const tb = tokens(b);
  if (ta.size === 0 || tb.size === 0) return 0;
  let inter = 0;
  for (const t of ta) if (tb.has(t)) inter++;
  return inter / Math.min(ta.size, tb.size);
}

function isDuplicateTitle(a: string, b: string): boolean {
  const na = normalizeText(a).trim();
  const nb = normalizeText(b).trim();
  if (na && nb && (na === nb || na.includes(nb) || nb.includes(na))) return true;
  return titleSimilarity(a, b) >= 0.75;
}

function isDuplicateOfExisting(candidate: { title: string; category: string[] }, existing: Finding[]): boolean {
  const candidateNorm = normalizeText(candidate.title).trim();
  for (const f of existing) {
    if (f.status === "pass" || f.status === "info") continue;
    const existingNorm = normalizeText(f.title).trim();
    if (candidateNorm && existingNorm && candidateNorm === existingNorm) return true;
    const sharesCategory =
      candidate.category.length === 0 ||
      f.category.some((c) => candidate.category.includes(c));
    if (sharesCategory && isDuplicateTitle(candidate.title, f.title)) return true;
  }
  return false;
}

export interface NormalizeAiFindingsOptions {
  result: ScanResult;
  probes: ExecutedProbe[];
}

export interface NormalizeAiFindingsResult {
  findings: Finding[];
  rejected: string[];
}

/**
 * Validates and normalizes findings proposed by the AI against the real probes
 * that were executed. Untrusted fields are bounded, evidence must reference a
 * successful recorded probe, categories are restricted to the attack catalog,
 * and duplicates of deterministic findings or of each other are dropped.
 */
export function normalizeAiFindings(
  raw: unknown,
  opts: NormalizeAiFindingsOptions,
): NormalizeAiFindingsResult {
  const rejected: string[] = [];
  if (!Array.isArray(raw) || raw.length === 0) return { findings: [], rejected };

  const allowedCategories = CATEGORY_IDS[opts.result.targetType];
  const successfulProbes = new Map<string, ExecutedProbe>();
  for (const p of opts.probes) {
    if (!p.ok || !/^S\d+$/.test(p.id)) continue;
    successfulProbes.set(p.id.toUpperCase(), p);
  }

  const accepted: Finding[] = [];
  const usedIds = new Set(opts.result.findings.map((f) => f.id));

  for (const item of raw.slice(0, 20)) {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      rejected.push("entrée non objet");
      continue;
    }
    const rec = item as Record<string, unknown>;

    const title = clean(rec.titre ?? rec.title, 160);
    if (!title) {
      rejected.push("titre manquant");
      continue;
    }

    const rawCats = Array.isArray(rec.categories) ? rec.categories : Array.isArray(rec.categorie) ? rec.categorie : [];
    const categories = unique(
      rawCats
        .map((c) => clean(c, 80).toLowerCase())
        .filter((c): c is string => Boolean(c) && allowedCategories.has(c)),
    );
    if (categories.length === 0) {
      // Keep the finding but attach it to a neutral catalog category for coverage.
      categories.push(opts.result.targetType === "website" ? "web_misconfig" : "unpatched");
    }

    const rawStatus = clean(rec.statut ?? rec.status, 20).toLowerCase();
    if (rawStatus === "pass" || rawStatus === "info" || rawStatus === "conforme" || rawStatus === "information") {
      rejected.push(`statut non problématique (${rawStatus})`);
      continue;
    }
    const status: FindingStatus = VALID_STATUSES.has(rawStatus as FindingStatus)
      ? (rawStatus as FindingStatus)
      : "unknown";

    const rawSeverity = clean(rec.severite ?? rec.severity, 20).toLowerCase();
    const severity: Severity = VALID_SEVERITIES.has(rawSeverity as Severity)
      ? (rawSeverity as Severity)
      : "low";

    const detail = clean(rec.detail, 1000);
    if (!detail) {
      rejected.push(`constat sans détail (${title})`);
      continue;
    }

    const recommendation =
      clean(rec.recommandation ?? rec.recommendation, 600) ||
      "Vérifier et corriger le point signalé, puis confirmer manuellement le correctif.";

    const evidence = clean(rec.preuve ?? rec.evidence, 400);
    if (!evidence) {
      rejected.push(`constat sans preuve (${title})`);
      continue;
    }

    const rawProbe = clean(rec.sonde ?? rec.source, 40).replace(/^\[|\]$/g, "").trim().toUpperCase();
    const probe = successfulProbes.get(rawProbe);
    if (!probe) {
      rejected.push(`sonde absente, non réussie ou inconnue (${rawProbe || "vide"}) pour « ${truncate(title, 60)} »`);
      continue;
    }

    const confidence: "high" | "medium" =
      /^(high|eleve|élevé|elevee|élevée)$/i.test(clean(rec.confiance ?? rec.confidence, 20))
        ? "high"
        : "medium";

    const candidate = { title, category: categories };
    if (isDuplicateOfExisting(candidate, opts.result.findings) || isDuplicateOfExisting(candidate, accepted)) {
      rejected.push(`doublon écarté (${truncate(title, 60)})`);
      continue;
    }

    if (accepted.length >= MAX_AI_FINDINGS) {
      rejected.push("limite du nombre de constats IA atteinte");
      break;
    }

    const baseSlug = slugify(title).slice(0, 40) || "constat";
    let id = `ai.${baseSlug}`;
    let suffix = 2;
    while (usedIds.has(id)) {
      id = `ai.${baseSlug}-${suffix++}`;
    }
    usedIds.add(id);

    const evidenceText = truncate(
      redactSensitiveText(
        sanitizeText(`${probe.id} (${probe.outil}) — ${probe.resume} — ${evidence}`, 600),
      ),
      600,
    );

    accepted.push({
      id,
      title,
      category: categories,
      status,
      severity,
      detail,
      recommendation,
      evidence: evidenceText,
      origin: "ai",
      confidence,
      source: probe.id,
    });
  }

  return { findings: accepted, rejected };
}

/** Compact, redacted probe list stored in facts for reports and JSON exports. */
export function probesForFacts(probes: ExecutedProbe[]): Record<string, unknown>[] {
  return probes.map((p) => ({
    id: p.id,
    outil: p.outil,
    cible: p.cible,
    ok: p.ok,
    resume: p.resume,
    ...(p.erreur ? { erreur: p.erreur } : {}),
  }));
}

/**
 * Adds validated AI findings and probe metadata to a scan result, then
 * recalculates the deterministic score, grade, risk label and coverage.
 */
export function applyAiInvestigation(
  result: ScanResult,
  aiFindings: Finding[],
  probes: ExecutedProbe[],
  ai?: AiAnalysis,
): ScanResult {
  const facts: Record<string, unknown> = { ...result.facts };
  if (probes.length > 0 || ai?.enquete) {
    facts.aiInvestigation = {
      mode: ai?.enquete?.mode ?? "aucun",
      sondes_executees: ai?.enquete?.sondes_executees ?? probes.length,
      nouveaux_constats: aiFindings.length,
      sondes: probesForFacts(probes),
    };
  }
  const finalized = finalizeResult({
    targetType: result.targetType,
    target: result.target,
    startedAt: result.startedAt,
    durationMs: result.durationMs,
    findings: [...result.findings, ...aiFindings],
    facts,
  });
  const aiValue = ai ?? result.ai;
  if (aiValue) finalized.ai = { ...aiValue, niveau_risque: finalized.riskLabel };
  if (result.aiError) finalized.aiError = result.aiError;
  if (result.aiSkipped) finalized.aiSkipped = result.aiSkipped;
  return finalized;
}
