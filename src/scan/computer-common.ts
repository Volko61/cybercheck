import { existsSync } from "node:fs";
import { access, readFile, readdir } from "node:fs/promises";
import type { Finding } from "../types.ts";
import { unique } from "../util.ts";

export interface ComputerScanOptions {
  onProgress?: (message: string) => void;
}

export interface ListeningPort {
  port: number;
  address: string;
  loopback: boolean;
  exposed: boolean;
  /** Service name when known. */
  service?: string;
  process?: string;
}

export const RISKY_EXPOSED_PORTS: Record<number, { name: string; severity: "critical" | "high" | "medium" }> = {
  21: { name: "FTP", severity: "medium" },
  23: { name: "Telnet", severity: "critical" },
  135: { name: "RPC Windows", severity: "medium" },
  139: { name: "NetBIOS", severity: "medium" },
  445: { name: "SMB", severity: "high" },
  1433: { name: "SQL Server", severity: "high" },
  1521: { name: "Oracle", severity: "high" },
  3306: { name: "MySQL", severity: "high" },
  3389: { name: "RDP", severity: "high" },
  5432: { name: "PostgreSQL", severity: "high" },
  5900: { name: "VNC", severity: "high" },
  5985: { name: "WinRM HTTP", severity: "high" },
  5986: { name: "WinRM HTTPS", severity: "medium" },
  6379: { name: "Redis", severity: "high" },
  9200: { name: "Elasticsearch", severity: "high" },
  11211: { name: "Memcached", severity: "high" },
  27017: { name: "MongoDB", severity: "high" },
};

export const REMOTE_ACCESS_PORTS = new Set([22, 3389, 5900, 5985, 5986, 445, 139, 23]);

export async function safeReadText(path: string): Promise<string | null> {
  try {
    return await readFile(path, "utf8");
  } catch {
    return null;
  }
}

export async function pathExists(path: string): Promise<boolean> {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

export async function safeListDir(path: string): Promise<string[]> {
  try {
    return await readdir(path);
  } catch {
    return [];
  }
}

export function isContainerEnvironment(): boolean {
  return (
    process.env.container === "1" ||
    process.env.container === "docker" ||
    existsSync("/.dockerenv") ||
    existsSync("/run/.containerenv")
  );
}

export function parseOsRelease(content: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of content.split(/\r?\n/)) {
    const m = /^([A-Z_]+)=(.*)$/.exec(line.trim());
    if (!m) continue;
    let value = m[2].trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    out[m[1]] = value;
  }
  return out;
}

export function isLoopbackAddress(address: string): boolean {
  const a = address
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/%.*$/, "");
  if (!a) return true;
  if (a === "localhost" || a === "::1" || a === "0:0:0:0:0:0:0:1") return true;
  if (/^127\./.test(a)) return true;
  if (a === "::ffff:127.0.0.1" || /^::ffff:127\./.test(a)) return true;
  return false;
}

/**
 * Builds findings about listening network ports. Only counts/ports/addresses are
 * reported; no process command lines or user names.
 */
export function buildListeningPortFindings(
  ports: ListeningPort[],
  opts: { platform: "linux" | "macos" | "windows"; canInspect: boolean; note?: string },
): { findings: Finding[]; facts: Record<string, unknown> } {
  const findings: Finding[] = [];
  const dedup = new Map<number, ListeningPort>();
  for (const p of ports) {
    const existing = dedup.get(p.port);
    if (!existing || (p.exposed && !existing.exposed)) dedup.set(p.port, p);
  }
  const all = [...dedup.values()].sort((a, b) => a.port - b.port);
  const exposed = all.filter((p) => p.exposed);
  const exposedRisky = exposed.filter((p) => RISKY_EXPOSED_PORTS[p.port]);
  const loopbackRisky = all.filter((p) => !p.exposed && RISKY_EXPOSED_PORTS[p.port]);

  const facts = {
    inspected: opts.canInspect,
    listenPorts: all.map((p) => `${p.address}:${p.port}`).slice(0, 80),
    exposedPorts: exposed.map((p) => p.port),
    exposedRiskyPorts: exposedRisky.map((p) => p.port),
    loopbackOnlyPorts: all.filter((p) => !p.exposed).map((p) => p.port),
    loopbackRisky: [] as string[],
    note: opts.note ?? null,
  };

  if (!opts.canInspect) {
    findings.push({
      id: "computer.ports",
      title: "Ports en écoute non vérifiés",
      category: ["exposed_services"],
      status: "unknown",
      severity: "medium",
      detail:
        "La liste des ports en écoute n'a pas pu être obtenue avec les droits courants." +
        (opts.note ? ` (${opts.note})` : ""),
      recommendation:
        "Exécutez l'outil avec des droits suffisants ou vérifiez manuellement les ports ouverts (ss -tulpn sur Linux, lsof -iTCP -sTCP:LISTEN sur macOS, netstat -ano sur Windows).",
    });
    return { findings, facts };
  }

  if (exposedRisky.length > 0) {
    const worst = exposedRisky.some((p) => RISKY_EXPOSED_PORTS[p.port].severity === "critical")
      ? "critical"
      : exposedRisky.some((p) => RISKY_EXPOSED_PORTS[p.port].severity === "high")
        ? "high"
        : "medium";
    const services = exposedRisky.map((p) => `${RISKY_EXPOSED_PORTS[p.port].name} (port ${p.port})`).join(", ");
    const hasDb = exposedRisky.some((p) =>
      [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017].includes(p.port),
    );
    findings.push({
      id: "computer.ports",
      title: "Services réseau sensibles en écoute sur toutes les interfaces",
      category: ["exposed_services", ...(hasDb ? ["data_theft"] : [])],
      status: "fail",
      severity: worst,
      detail: `Les services suivants écoutent sur une interface non locale et sont donc joignables depuis le réseau : ${services}. Un service de base de données ou d'administration ne devrait jamais être exposé sans filtrage.`,
      recommendation:
        "Désactivez les services inutilisés, limitez leur écoute à 127.0.0.1 ou au réseau de confiance, activez le pare-feu et utilisez un VPN ou un bastion pour l'administration distante.",
      evidence: services,
    });
  } else if (exposed.length > 0) {
    const list = exposed
      .slice(0, 12)
      .map((p) => `${RISKY_EXPOSED_PORTS[p.port]?.name ?? "service"} (${p.port})`)
      .join(", ");
    findings.push({
      id: "computer.ports",
      title: "Des ports sont en écoute sur le réseau local",
      category: ["exposed_services"],
      status: "info",
      severity: "info",
      detail: `Ports en écoute hors boucle locale : ${list}. Aucun service critique courant n'a été identifié, mais vérifiez que chacun est nécessaire et filtré par le pare-feu.`,
      recommendation:
        "Vérifiez avec « ss -tulpn » (Linux), « lsof -iTCP -sTCP:LISTEN » (macOS) ou « Get-NetTCPConnection -State Listen » (Windows) que chaque service exposé est légitime.",
      evidence: list,
    });
  } else {
    findings.push({
      id: "computer.ports",
      title: "Aucun port en écoute sur une interface réseau",
      category: ["exposed_services"],
      status: "pass",
      severity: "info",
      detail:
        all.length > 0
          ? "Seuls des ports en écoute sur la boucle locale (127.0.0.1/::1) ont été trouvés."
          : "Aucun port TCP en écoute n'a été détecté.",
      recommendation: "Aucune action requise.",
    });
  }

  if (loopbackRisky.length > 0 && exposedRisky.length === 0) {
    // Informational only: local services are acceptable but worth noting.
    facts.loopbackRisky = loopbackRisky.map((p) => `${RISKY_EXPOSED_PORTS[p.port].name} (${p.port})`);
  }

  return { findings, facts };
}

export function buildBackupManualFinding(platformLabel: string): Finding {
  return {
    id: "computer.backups",
    title: "Sauvegardes et test de restauration à vérifier manuellement",
    category: ["malware_ransomware"],
    status: "unknown",
    severity: "medium",
    detail: `Aucun contrôle automatique fiable ne permet de confirmer qu'une sauvegarde récente et restaurable existe sur ce système ${platformLabel}.`,
    recommendation:
      "Configurez des sauvegardes automatiques (Time Machine, File History, restic/borg/duplicity, etc.) vers un support hors ligne ou déconnecté, puis testez une restauration complète au moins une fois par an.",
  };
}

export function buildSocialEngineeringFinding(): Finding {
  return {
    id: "computer.phishing_hygiene",
    title: "Sensibilisation à l'hameçonnage et MFA non mesurables automatiquement",
    category: ["phishing_credential", "social_engineering"],
    status: "unknown",
    severity: "medium",
    detail:
      "L'audit local ne peut pas évaluer la vigilance de l'utilisateur, l'usage d'un gestionnaire de mots de passe, la réutilisation des mots de passe ni l'activation de la double authentification (MFA) sur les comptes en ligne.",
    recommendation:
      "Activez la MFA sur la messagerie, la banque et tous les comptes importants, utilisez un gestionnaire de mots de passe avec des mots de passe uniques, et ne communiquez jamais de code MFA ou de mot de passe suite à un appel ou un e-mail urgent.",
  };
}

export function buildSupplyChainManualFinding(platformLabel: string): Finding {
  return {
    id: "computer.supply_chain",
    title: "Origine des logiciels installés à vérifier manuellement",
    category: ["supply_chain"],
    status: "unknown",
    severity: "low",
    detail: `La signature et la provenance de tous les logiciels tiers installés sur ${platformLabel} ne peuvent pas être exhaustivement contrôlées passivement.`,
    recommendation:
      "Installez les logiciels uniquement depuis les sites officiels ou les gestionnaires de paquets de l'éditeur, vérifiez les signatures quand c'est possible et désinstallez les programmes inutilisés ou non reconnus.",
  };
}

export function uniquePorts(ports: ListeningPort[]): number[] {
  return unique(ports.filter((p) => p.exposed).map((p) => p.port)).sort((a, b) => a - b);
}
