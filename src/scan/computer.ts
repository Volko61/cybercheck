import type { ScanResult } from "../types.ts";
import { finalizeResult } from "../scoring.ts";
import { scanComputerLinux } from "./computer-linux.ts";
import { scanComputerMacos } from "./computer-macos.ts";
import { scanComputerWindows } from "./computer-windows.ts";
import type { ComputerScanOptions } from "./computer-common.ts";

export type { ComputerScanOptions } from "./computer-common.ts";

function platformLabel(platform: NodeJS.Platform): string {
  switch (platform) {
    case "linux":
      return "Linux";
    case "darwin":
      return "macOS";
    case "win32":
      return "Windows";
    default:
      return platform;
  }
}

export async function scanComputer(opts: ComputerScanOptions = {}): Promise<ScanResult> {
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const platform = process.platform;
  const label = platformLabel(platform);

  let raw: { findings: ScanResult["findings"]; facts: Record<string, unknown> };
  if (platform === "linux") {
    raw = await scanComputerLinux(opts);
  } else if (platform === "darwin") {
    raw = await scanComputerMacos(opts);
  } else if (platform === "win32") {
    raw = await scanComputerWindows(opts);
  } else {
    throw new Error(`Plateforme non prise en charge pour l'audit local : ${platform}. Utilisez l'audit d'un site web.`);
  }

  const facts: Record<string, unknown> = {
    platform: label,
    limitations: [
      "Audit local en lecture seule : aucune modification du système n'est effectuée.",
      "Certains contrôles nécessitent des droits administrateur et restent marqués « non vérifiés ».",
      "Aucun nom d'utilisateur, nom de machine, adresse IP publique ou secret n'est inclus dans les constats structurés.",
      "Un score élevé ne garantit jamais l'absence de compromission ; vérifiez aussi les points manuels.",
    ],
    ...raw.facts,
  };

  return finalizeResult({
    targetType: "computer",
    target: `Ordinateur local (${label})`,
    startedAt,
    durationMs: Date.now() - startedMs,
    findings: raw.findings,
    facts,
  });
}
