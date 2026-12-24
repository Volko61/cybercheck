export type TargetType = "computer" | "website";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type FindingStatus = "pass" | "warn" | "fail" | "unknown" | "info";

export interface Finding {
  id: string;
  title: string;
  /** IDs of the classic attacks (see src/attack-catalog.ts) this check relates to. */
  category: string[];
  status: FindingStatus;
  /** Severity of the issue if the check fails or warns. */
  severity: Severity;
  detail: string;
  recommendation: string;
  evidence?: string;
}

export interface AttackCatalogEntry {
  id: string;
  name: string;
  description: string;
  /** What the user can still verify manually for this attack category. */
  manualGuidance: string;
}

export type CoverageStatus = "protected" | "issues" | "partial" | "manual" | "none";

export interface AttackCoverage extends AttackCatalogEntry {
  status: CoverageStatus;
  worstSeverity?: Severity;
  checkIds: string[];
}

export interface AiAttackAnalysis {
  attaque: string;
  constat: string;
  risque: string;
  recommandation: string;
}

export interface AiScenario {
  nom: string;
  deroulement: string;
  impact: string;
}

export interface AiAnalysis {
  resume: string;
  niveau_risque: string;
  analyse_par_attaque: AiAttackAnalysis[];
  scenarios: AiScenario[];
  actions_prioritaires: string[];
  verifications_manuelles: string[];
  limites: string[];
  model: string;
  provider: string;
}

export interface ScanResult {
  tool: {
    name: string;
    version: string;
  };
  targetType: TargetType;
  target: string;
  startedAt: string;
  durationMs: number;
  score: number;
  grade: string;
  riskLabel: string;
  findings: Finding[];
  facts: Record<string, unknown>;
  coverage: AttackCoverage[];
  ai?: AiAnalysis;
  aiError?: string;
  aiSkipped?: boolean;
}

export interface AiConfig {
  apiKey: string;
  baseUrl: string;
  model: string;
  effort: "low" | "medium" | "high";
  timeoutMs: number;
}
