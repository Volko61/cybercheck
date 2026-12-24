#!/usr/bin/env bun
import { createInterface, type Interface } from "node:readline/promises";
import path from "node:path";
import type { AiConfig, ScanResult, Severity, TargetType } from "./types.ts";
import { DEFAULT_BASE_URL, DEFAULT_EFFORT, DEFAULT_MODEL, DEFAULT_TIMEOUT_MS, runAiAnalysis } from "./ai.ts";
import { applyAiInvestigation } from "./ai-findings.ts";
import { TOOL_NAME, TOOL_VERSION, sanitizeText } from "./util.ts";
import { authorizeCyberCheck, openInBrowser, resolveApiKey, saveApiKey } from "./auth.ts";
import { scanComputer } from "./scan/computer.ts";
import { normalizeWebsiteTarget, scanWebsite } from "./scan/website.ts";
import { meetsFailThreshold } from "./scoring.ts";
import {
  defaultReportFilename,
  parseReportFormat,
  renderReport,
  writeReport,
  type ReportFormat,
} from "./report.ts";
import {
  banner,
  colorEnabled,
  formatErrorLine,
  formatProgressLine,
  formatSuccessLine,
  formatWarnLine,
  renderTerminal,
} from "./ui.ts";

interface CliOptions {
  action: "scan" | "help" | "version";
  local: boolean;
  web?: string;
  deep: boolean;
  authorized: boolean;
  noAi: boolean;
  baseUrl: string;
  model: string;
  effort: AiConfig["effort"];
  scanTimeoutMs: number;
  aiTimeoutMs: number;
  format?: ReportFormat;
  output?: string;
  failOn?: Severity;
  color?: boolean;
}

const DEFAULT_SCAN_TIMEOUT_MS = 12_000;
const DEFAULT_AI_TIMEOUT_MS = DEFAULT_TIMEOUT_MS;

const HELP_TEXT = `${TOOL_NAME} ${TOOL_VERSION} — Audit de sécurité local et web, non intrusif, assisté par IA

USAGE
  cybercheck [options] [url]
  cybercheck --local [options]
  cybercheck --web <url> [options]

TYPES D'AUDIT
  --local, --computer        Auditer cet ordinateur (Linux, macOS ou Windows)
  --web <url>, --site <url>  Auditer un site web (ou passer l'URL en argument)
  --deep                     Analyses web approfondies non destructives (fichiers
                             sensibles courants, listings, XML-RPC, WordPress, ports)
  --authorized               Confirme l'autorisation du propriétaire du site
                             (sans ce drapeau, une question est posée en interactif ;
                             en mode non interactif, ce drapeau est obligatoire)
  --scan-timeout <sec>       Délai des requêtes réseau du scan (défaut : 12)

ANALYSE IA ACTIVE (cheapllm.shop)
  --no-ai                    Désactiver l'analyse IA et toute sonde guidée par l'IA
  --base-url <url>           URL de base API OpenAI-compatible
                             (défaut : ${DEFAULT_BASE_URL})
  --model <nom>              Modèle (défaut : ${DEFAULT_MODEL})
  --effort <niveau>          reasoning_effort : low | medium | high (défaut : medium)
  --ai-timeout <sec>         Délai de l'appel IA (défaut : 120)
  La clé API est lue dans CHEAPLLM_API_KEY, ou demandée dans le navigateur
  (page d'autorisation cheapllm.shop à un bouton) puis enregistrée dans
  ~/.config/cheapllm/env pour les prochaines fois.
  Variables optionnelles : CHEAPLLM_BASE_URL, CHEAPLLM_MODEL.
  Quand l'IA est activée, elle recherche activement des faiblesses via des
  sondes non destructives bornées (GET/HEAD/OPTIONS même origine, chemins
  sensibles courants, scripts, en-têtes/CORS/cookies ; ports courants
  uniquement avec --deep ; lecture seule locale sinon) puis propose des
  constats que l'outil valide avant de recalculer score et couverture.

RAPPORTS ET SORTIE
  -f, --format <format>      markdown (md), html ou json
  -o, --output <fichier>     Fichier de sortie ; « - » écrit le rapport sur stdout
                             (stdout ne contient alors que le rapport)
                             Sans --output, un nom de fichier est généré
  --fail-on <sévérité>       Code retour 1 si un problème atteint au moins ce seuil :
                             critical, high, medium, low (ou critique/élevé/moyen/faible)
  --no-color                 Désactiver les couleurs ANSI (--color pour forcer)

DIVERS
  -h, --help                 Afficher cette aide
  -V, --version              Afficher la version

EXEMPLES
  cybercheck
  cybercheck --local
  cybercheck --web https://exemple.fr --authorized
  cybercheck --web exemple.fr --deep --authorized --format html --output rapport.html
  cybercheck --web https://exemple.fr --authorized --no-ai --format json -o rapport.json
  cybercheck --local --fail-on high --format markdown --output audit.md

SÉCURITÉ
  L'outil n'exploite aucune vulnérabilité et n'écrit rien sur la cible. Les sondes IA
  restent dans le périmètre autorisé (même origine, lecture seule locale), avec
  quotas, délais et réponses expurgées. Aucun secret, nom d'utilisateur ou nom de
  machine n'est envoyé à l'IA. Le score reste déterministe : l'outil valide les
  constats IA (preuve issue d'une sonde enregistrée, déduplication) puis recalcule
  score et couverture.
`;

function parseFailOn(value: string): Severity | null {
  const v = value.trim().toLowerCase();
  if (["critical", "critique"].includes(v)) return "critical";
  if (["high", "eleve", "élevé", "elevee", "élevée"].includes(v)) return "high";
  if (["medium", "moyen", "moyenne"].includes(v)) return "medium";
  if (["low", "faible"].includes(v)) return "low";
  return null;
}

function parseSeconds(value: string, name: string): number {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0 || n > 600) {
    throw new Error(`Valeur invalide pour ${name} : « ${value} » (attendu : nombre de secondes entre 1 et 600).`);
  }
  return Math.round(n * 1000);
}

function parseArgs(argv: string[]): CliOptions {
  const envBase = process.env.CHEAPLLM_BASE_URL?.trim();
  const envModel = process.env.CHEAPLLM_MODEL?.trim();
  const opts: CliOptions = {
    action: "scan",
    local: false,
    deep: false,
    authorized: false,
    noAi: false,
    baseUrl: envBase || DEFAULT_BASE_URL,
    model: envModel || DEFAULT_MODEL,
    effort: DEFAULT_EFFORT,
    scanTimeoutMs: DEFAULT_SCAN_TIMEOUT_MS,
    aiTimeoutMs: DEFAULT_AI_TIMEOUT_MS,
  };

  const args: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--") && a.includes("=")) {
      const idx = a.indexOf("=");
      args.push(a.slice(0, idx), a.slice(idx + 1));
    } else {
      args.push(a);
    }
  }

  const takeValue = (i: number, flag: string): string => {
    const v = args[i + 1];
    if (v === undefined || v.startsWith("--")) {
      throw new Error(`Valeur manquante pour ${flag}.`);
    }
    return v;
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    switch (arg) {
      case "-h":
      case "--help":
        opts.action = "help";
        break;
      case "-V":
      case "--version":
        opts.action = "version";
        break;
      case "--local":
      case "--computer":
      case "--ordinateur":
        opts.local = true;
        break;
      case "--web":
      case "--website":
      case "--site":
        opts.web = takeValue(i, arg);
        i++;
        break;
      case "--deep":
        opts.deep = true;
        break;
      case "--authorized":
      case "--autorise":
      case "--autorisé":
        opts.authorized = true;
        break;
      case "--no-ai":
      case "--sans-ia":
        opts.noAi = true;
        break;
      case "--base-url":
      case "--api-url":
        opts.baseUrl = takeValue(i, arg);
        i++;
        break;
      case "--model":
      case "--modele":
      case "--modèle":
        opts.model = takeValue(i, arg);
        i++;
        break;
      case "--effort": {
        const raw = takeValue(i, arg).toLowerCase();
        i++;
        if (!["low", "medium", "high"].includes(raw)) {
          throw new Error(`Valeur invalide pour --effort : « ${raw} » (attendu : low, medium ou high).`);
        }
        opts.effort = raw as AiConfig["effort"];
        break;
      }
      case "--scan-timeout":
      case "--timeout":
        opts.scanTimeoutMs = parseSeconds(takeValue(i, arg), arg);
        i++;
        break;
      case "--ai-timeout":
        opts.aiTimeoutMs = parseSeconds(takeValue(i, arg), arg);
        i++;
        break;
      case "-f":
      case "--format": {
        const raw = takeValue(i, arg);
        i++;
        const fmt = parseReportFormat(raw);
        if (!fmt) throw new Error(`Format inconnu : « ${raw} » (attendu : markdown, html ou json).`);
        opts.format = fmt;
        break;
      }
      case "-o":
      case "--output":
        opts.output = takeValue(i, arg);
        i++;
        break;
      case "--fail-on": {
        const raw = takeValue(i, arg);
        i++;
        if (["none", "never", "jamais", "aucun"].includes(raw.toLowerCase())) {
          opts.failOn = undefined;
          break;
        }
        const sev = parseFailOn(raw);
        if (!sev) throw new Error(`Sévérité invalide pour --fail-on : « ${raw} » (critical, high, medium, low).`);
        opts.failOn = sev;
        break;
      }
      case "--no-color":
        opts.color = false;
        break;
      case "--color":
        opts.color = true;
        break;
      default:
        if (arg.startsWith("-")) {
          throw new Error(`Option inconnue : ${arg}. Utilisez --help pour l'aide.`);
        }
        if (opts.web) {
          throw new Error(`Cible superflu : « ${arg} » (une seule URL attendue).`);
        }
        opts.web = arg;
        break;
    }
  }

  if (opts.action === "scan") {
    if (opts.local && opts.web) {
      throw new Error("Choisissez soit --local, soit --web <url>, pas les deux.");
    }
    if (opts.deep && opts.local) {
      throw new Error("--deep n'est disponible que pour l'audit d'un site web.");
    }
  }
  return opts;
}

function inferFormatFromPath(outputPath: string | undefined): ReportFormat | undefined {
  if (!outputPath || outputPath === "-") return undefined;
  const ext = path.extname(outputPath).toLowerCase();
  if (ext === ".html" || ext === ".htm") return "html";
  if (ext === ".json") return "json";
  if (ext === ".md" || ext === ".markdown") return "markdown";
  return undefined;
}

interface InteractiveSession {
  ask: (question: string) => Promise<string>;
  close: () => void;
}

function createSession(): InteractiveSession {
  let rl: Interface | null = null;
  return {
    async ask(question: string): Promise<string> {
      if (!rl) {
        rl = createInterface({ input: process.stdin, output: process.stdout });
      }
      const answer = await rl.question(question);
      return answer.trim();
    },
    close(): void {
      rl?.close();
      rl = null;
    },
  };
}

function isYes(value: string): boolean {
  return /^(o|oui|y|yes)$/i.test(value.trim());
}

function isNo(value: string): boolean {
  return /^(n|non|no)$/i.test(value.trim());
}

async function askConfirmation(session: InteractiveSession, question: string): Promise<boolean> {
  for (let i = 0; i < 3; i++) {
    const answer = await session.ask(`${sanitizeText(question, 300)} [oui/non] `);
    if (isYes(answer)) return true;
    if (isNo(answer)) return false;
    console.log("Réponse non reconnue : répondez « oui » ou « non ».");
  }
  return false;
}

async function resolveTargetInteractive(
  opts: CliOptions,
  session: InteractiveSession,
): Promise<{ targetType: TargetType; target: string }> {
  let targetType: TargetType | null = null;
  let target = "";
  if (opts.local) {
    targetType = "computer";
  } else if (opts.web) {
    targetType = "website";
    target = opts.web;
  } else {
    console.log("");
    console.log("  Que souhaitez-vous auditer ?");
    console.log("    1) Cet ordinateur (analyse locale non intrusive)");
    console.log("    2) Un site web (analyse externe autorisée)");
    console.log("");
    for (let i = 0; i < 5 && !targetType; i++) {
      const answer = await session.ask("Votre choix [1/2] : ");
      if (["1", "local", "ordinateur", "computer", "pc"].includes(answer.toLowerCase())) {
        targetType = "computer";
      } else if (["2", "web", "site", "website", "site web", "url"].includes(answer.toLowerCase())) {
        targetType = "website";
      } else {
        console.log("Choix invalide : tapez 1 pour cet ordinateur ou 2 pour un site web.");
      }
    }
    if (!targetType) throw new Error("Aucun choix valide fourni.");
  }

  if (targetType === "website") {
    if (!target) {
      for (let i = 0; i < 3; i++) {
        const answer = await session.ask("Adresse du site à analyser (ex. https://exemple.fr) : ");
        if (!answer) {
          console.log("Adresse vide.");
          continue;
        }
        try {
          const normalized = normalizeWebsiteTarget(answer);
          target = normalized.url.toString();
          break;
        } catch (err) {
          console.log(err instanceof Error ? err.message : String(err));
        }
      }
      if (!target) throw new Error("Adresse de site invalide ou absente.");
    } else {
      const normalized = normalizeWebsiteTarget(target);
      target = normalized.url.toString();
    }

    if (!opts.authorized) {
      if (!process.stdin.isTTY) {
        throw new Error(
          "Confirmation d'autorisation requise pour analyser un site web. Relancez avec --authorized après avoir vérifié que vous êtes autorisé à tester ce site.",
        );
      }
      console.log("");
      console.log(
        opts.deep
          ? "  Ce mode approfondi envoie des requêtes HTTP/TCP non destructives (fichiers sensibles courants, listings, ports)."
          : "  Ce scan envoie des requêtes HTTP passives et non intrusives au site cible.",
      );
      const ok = await askConfirmation(
        session,
        `Confirmez-vous être le propriétaire de ${target} ou disposer d'une autorisation explicite pour l'analyser ?`,
      );
      if (!ok) {
        console.log("Audit annulé : autorisation non confirmée.");
        throw new Error("__CANCELLED__");
      }
    }
  }
  return { targetType: targetType!, target };
}

async function main(): Promise<number> {
  let opts: CliOptions;
  try {
    opts = parseArgs(process.argv.slice(2));
  } catch (err) {
    const colorErr = colorEnabled(process.stderr);
    console.error(formatErrorLine(err instanceof Error ? err.message : String(err), colorErr));
    return 2;
  }

  if (opts.action === "help") {
    process.stdout.write(HELP_TEXT);
    return 0;
  }
  if (opts.action === "version") {
    process.stdout.write(`${TOOL_NAME} ${TOOL_VERSION}\n`);
    return 0;
  }

  const silentStdout = opts.output === "-";
  const colorOut = opts.color ?? colorEnabled(process.stdout);
  const colorErr = opts.color ?? colorEnabled(process.stderr);
  const showProgress = Boolean(process.stderr.isTTY) && !silentStdout;

  if (!silentStdout) {
    console.log(banner(colorOut));
  }

  const interactiveRequested = !opts.local && !opts.web;
  let session: InteractiveSession | null = null;
  if (interactiveRequested && !process.stdin.isTTY) {
    console.error(
      formatErrorLine(
        "Aucune cible indiquée. Utilisez --local, --web <url> ou lancez la commande dans un terminal interactif. Voir --help.",
        colorErr,
      ),
    );
    return 2;
  }
  if (interactiveRequested || process.stdin.isTTY) {
    session = createSession();
  }

  const progress = (message: string) => {
    if (showProgress) process.stderr.write(`${formatProgressLine(message, colorErr)}\n`);
  };
  const warn = (message: string) => {
    process.stderr.write(`${formatWarnLine(message, colorErr)}\n`);
  };

  try {
    let targetType: TargetType;
    let target: string;
    if (session) {
      const resolved = await resolveTargetInteractive(opts, session);
      targetType = resolved.targetType;
      target = resolved.target;
    } else {
      targetType = opts.local ? "computer" : "website";
      target = opts.web ?? "";
      if (targetType === "website") {
        if (!target) throw new Error("Aucune URL fournie pour --web.");
        try {
          target = normalizeWebsiteTarget(target).url.toString();
        } catch (err) {
          throw new Error(err instanceof Error ? err.message : String(err));
        }
        if (!opts.authorized) {
          throw new Error(
            "Confirmation d'autorisation requise pour analyser un site web. Relancez avec --authorized après avoir vérifié que vous êtes autorisé à tester ce site.",
          );
        }
      }
    }

    // AI key handling: environment or remembered key, else the browser authorization flow
    let apiKey = resolveApiKey();
    let noAi = opts.noAi;
    let missingKeyReason: string | null = null;
    if (!noAi && !apiKey) {
      if (process.stdin.isTTY) {
        console.log("");
        console.log("  Aucune clé CHEAPLLM_API_KEY détectée.");
        console.log("  Ouverture de la page d'autorisation cheapllm.shop (un seul bouton)…");
        try {
          apiKey = await authorizeCyberCheck({
            baseUrl: opts.baseUrl,
            openBrowser: (url) => {
              console.log(`  Si le navigateur ne s'ouvre pas, ouvrez cette adresse :\n  ${url}`);
              openInBrowser(url);
            },
          });
          const saved = saveApiKey(apiKey);
          console.log(
            formatSuccessLine(
              `Autorisation reçue : clé définie dans CHEAPLLM_API_KEY et enregistrée dans ${saved}`,
              colorOut,
            ),
          );
          console.log("");
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          warn(`Autorisation impossible : ${msg}`);
          noAi = true;
          missingKeyReason = "Clé API absente (autorisation non terminée).";
        }
      } else {
        missingKeyReason = "Clé API absente (variable CHEAPLLM_API_KEY non définie).";
        warn("CHEAPLLM_API_KEY non définie : l'audit sera réalisé sans analyse IA.");
      }
    }

    progress(
      targetType === "computer"
        ? "Démarrage de l'audit local (lecture seule)…"
        : `Démarrage de l'audit web${opts.deep ? " approfondi" : ""} de ${target}…`,
    );

    let result: ScanResult;
    if (targetType === "computer") {
      result = await scanComputer({ onProgress: progress });
    } else {
      result = await scanWebsite(target, {
        deep: opts.deep,
        timeoutMs: opts.scanTimeoutMs,
        onProgress: progress,
      });
    }

    if (noAi) {
      result.aiSkipped = true;
      if (missingKeyReason) result.aiError = missingKeyReason;
    } else if (apiKey) {
      progress("Recherche active IA non destructive et synthèse…");
      const aiRun = await runAiAnalysis(
        result,
        {
          apiKey,
          baseUrl: opts.baseUrl,
          model: opts.model,
          effort: opts.effort,
          timeoutMs: opts.aiTimeoutMs,
          deep: opts.deep,
        },
        progress,
      );
      for (const w of aiRun.warnings) warn(w);
      if (aiRun.ai) {
        result = applyAiInvestigation(result, aiRun.findings ?? [], aiRun.probes ?? [], aiRun.ai);
      } else {
        if ((aiRun.probes?.length ?? 0) > 0) {
          result = applyAiInvestigation(result, [], aiRun.probes ?? []);
        }
        result.aiError = aiRun.error ?? "Analyse IA indisponible.";
        warn(`Analyse IA indisponible : ${result.aiError}`);
      }
    }

    // Reports
    const format: ReportFormat | undefined = opts.format ?? inferFormatFromPath(opts.output);
    let writtenPath: string | undefined;
    if (format || opts.output) {
      const effectiveFormat: ReportFormat = format ?? "markdown";
      const content = renderReport(result, effectiveFormat);
      if (opts.output === "-") {
        process.stdout.write(content);
      } else {
        const destination = opts.output ?? defaultReportFilename(result, effectiveFormat);
        await writeReport(destination, content);
        writtenPath = path.resolve(destination);
      }
    }

    if (!silentStdout) {
      const width = Math.min(110, Math.max(70, process.stdout.columns ?? 96));
      process.stdout.write(renderTerminal(result, { color: colorOut, width }) + "\n");
      if (writtenPath) {
        console.log(formatSuccessLine(`Rapport écrit : ${writtenPath}`, colorOut));
        console.log("");
      } else if (!format) {
        console.log(
          `  ${colorOut ? "\x1b[2m" : ""}Astuce : générez un rapport avec --format markdown|html|json et --output fichier${colorOut ? "\x1b[0m" : ""}`,
        );
        console.log("");
      }
    }

    if (opts.failOn) {
      const threshold = meetsFailThreshold(result.findings, opts.failOn);
      if (threshold) {
        const count = result.findings.filter(
          (f) => (f.status === "fail" || f.status === "warn") && severityRankForCli(f.severity) >= severityRankForCli(opts.failOn!),
        ).length;
        console.error(
          formatErrorLine(
            `Seuil --fail-on ${opts.failOn} atteint : ${count} constat(s) de gravité suffisante.`,
            colorErr,
          ),
        );
        return 1;
      }
    }
    return 0;
  } catch (err) {
    if (err instanceof Error && err.message === "__CANCELLED__") {
      return 0;
    }
    const message = err instanceof Error ? err.message : String(err);
    console.error(formatErrorLine(message, colorErr));
    return 2;
  } finally {
    session?.close();
  }
}

function severityRankForCli(sev: Severity): number {
  switch (sev) {
    case "critical":
      return 4;
    case "high":
      return 3;
    case "medium":
      return 2;
    case "low":
      return 1;
    case "info":
      return 0;
  }
}

const code = await main();
process.exitCode = code;
