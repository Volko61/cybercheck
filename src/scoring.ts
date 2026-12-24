import type { Finding, FindingStatus, ScanResult, Severity } from "./types.ts";
import {
  SEVERITY_LABEL,
  STATUS_WEIGHT_FACTOR,
  TOOL_NAME,
  TOOL_VERSION,
  SEVERITY_WEIGHT,
  isIssue,
  severityRank,
  sortFindings,
} from "./util.ts";
import { buildCoverage } from "./attack-catalog.ts";

export interface ScoreInfo {
  score: number;
  grade: string;
  riskLabel: string;
}

export function computeScore(findings: Finding[]): ScoreInfo {
  let deduction = 0;
  for (const f of findings) {
    if (f.status !== "fail" && f.status !== "warn") continue;
    const weight = SEVERITY_WEIGHT[f.severity];
    const factor = STATUS_WEIGHT_FACTOR[f.status];
    deduction += weight * factor;
  }
  const score = Math.max(0, Math.min(100, Math.round(100 - deduction)));
  return { score, ...gradeForScore(score) };
}

export function gradeForScore(score: number): Pick<ScoreInfo, "grade" | "riskLabel"> {
  if (score >= 90) return { grade: "A", riskLabel: "Faible" };
  if (score >= 75) return { grade: "B", riskLabel: "Modéré" };
  if (score >= 60) return { grade: "C", riskLabel: "Élevé" };
  if (score >= 40) return { grade: "D", riskLabel: "Très élevé" };
  return { grade: "E", riskLabel: "Critique" };
}

export function finalizeResult(input: {
  targetType: ScanResult["targetType"];
  target: string;
  startedAt: string;
  durationMs: number;
  findings: Finding[];
  facts: Record<string, unknown>;
}): ScanResult {
  const findings = sortFindings(input.findings);
  const { score, grade, riskLabel } = computeScore(findings);
  return {
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    targetType: input.targetType,
    target: input.target,
    startedAt: input.startedAt,
    durationMs: input.durationMs,
    score,
    grade,
    riskLabel,
    findings,
    facts: input.facts,
    coverage: buildCoverage(input.targetType, findings),
  };
}

export function countByStatus(findings: Finding[]): Record<FindingStatus, number> {
  const counts: Record<FindingStatus, number> = {
    fail: 0,
    warn: 0,
    pass: 0,
    unknown: 0,
    info: 0,
  };
  for (const f of findings) counts[f.status]++;
  return counts;
}

export function countIssuesBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  for (const f of findings) {
    if (isIssue(f)) counts[f.severity]++;
  }
  return counts;
}

export function meetsFailThreshold(findings: Finding[], threshold: Severity): boolean {
  const minRank = severityRank(threshold);
  return findings.some((f) => isIssue(f) && severityRank(f.severity) >= minRank);
}

export function severityLabelFr(severity: Severity): string {
  return SEVERITY_LABEL[severity];
}
