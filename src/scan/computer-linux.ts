import { existsSync } from "node:fs";
import path from "node:path";
import type { Finding, Severity } from "../types.ts";
import { sanitizeText, unique } from "../util.ts";
import { firstLine, runCommand } from "../system.ts";
import {
  buildBackupManualFinding,
  buildListeningPortFindings,
  buildSocialEngineeringFinding,
  buildSupplyChainManualFinding,
  isContainerEnvironment,
  parseOsRelease,
  pathExists,
  safeListDir,
  safeReadText,
  type ComputerScanOptions,
  type ListeningPort,
} from "./computer-common.ts";

const STANDARD_BIN_DIRS = ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/sbin"];

function hasBinary(name: string): boolean {
  const dirs = [...(process.env.PATH ?? "").split(":"), ...STANDARD_BIN_DIRS];
  return dirs.some((dir) => dir && existsSync(path.join(dir, name)));
}

async function systemdActive(units: string[]): Promise<string[]> {
  if (!hasBinary("systemctl")) return [];
  const active: string[] = [];
  for (const unit of units) {
    const res = await runCommand("systemctl", ["is-active", unit], 2500);
    if (firstLine(res.stdout) === "active") active.push(unit);
  }
  return active;
}

function decodeV4(hex: string): string {
  if (!/^[0-9A-Fa-f]{8}$/.test(hex)) return "0.0.0.0";
  const bytes = [6, 4, 2, 0].map((i) => parseInt(hex.slice(i, i + 2), 16));
  return bytes.join(".");
}

function decodeV6(hex: string): string {
  if (!/^[0-9A-Fa-f]{32}$/.test(hex)) return "::";
  let all = "";
  for (let i = 0; i < 4; i++) {
    const word = parseInt(hex.slice(i * 8, i * 8 + 8), 16);
    all += word.toString(16).padStart(8, "0");
  }
  if (/^0{31}1$/.test(all)) return "::1";
  if (/^0{32}$/.test(all)) return "::";
  if (all.startsWith("0000000000000000ffff0000")) {
    const rest = all.slice(24);
    const v4Hex = [6, 4, 2, 0].map((i) => rest.slice(i, i + 2)).join("");
    return `::ffff:${decodeV4(v4Hex)}`;
  }
  const groups: string[] = [];
  for (let i = 0; i < 32; i += 4) {
    groups.push(all.slice(i, i + 4).replace(/^0+(?=.)/, ""));
  }
  return groups.join(":");
}

async function readProcNetTcp(file: string, v6: boolean): Promise<ListeningPort[]> {
  const text = await safeReadText(file);
  if (!text) return [];
  const ports: ListeningPort[] = [];
  for (const line of text.split(/\r?\n/).slice(1)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4 || cols[3] !== "0A") continue;
    const [addrHex, portHex] = cols[1].split(":");
    const port = parseInt(portHex ?? "", 16);
    if (!Number.isFinite(port)) continue;
    const address = v6 ? decodeV6(addrHex) : decodeV4(addrHex);
    const loopback = address.startsWith("127.") || address === "::1" || address.startsWith("::ffff:127.");
    ports.push({ port, address, loopback, exposed: !loopback });
  }
  return ports;
}

async function checkDiskEncryption(container: boolean): Promise<Finding> {
  if (container) {
    return {
      id: "computer.disk_encryption",
      title: "Chiffrement du disque non évaluable dans un conteneur",
      category: ["physical_theft", "data_theft"],
      status: "unknown",
      severity: "medium",
      detail: "L'outil s'exécute dans un conteneur : le chiffrement du disque de la machine hôte ne peut pas être vérifié.",
      recommendation: "Exécutez CyberCheck directement sur le système hôte ou vérifiez le chiffrement (FileVault, BitLocker, LUKS) dans les réglages du système.",
    };
  }
  let encrypted = false;
  const blocks = await safeListDir("/sys/block");
  for (const name of blocks.filter((b) => b.startsWith("dm-"))) {
    const uuid = await safeReadText(`/sys/block/${name}/dm/uuid`);
    if (uuid && uuid.trim().toUpperCase().startsWith("CRYPT-")) {
      encrypted = true;
      break;
    }
  }
  if (!encrypted && hasBinary("lsblk")) {
    const res = await runCommand("lsblk", ["-nr", "-o", "TYPE"], 3500);
    if (res.ok && /\bcrypt\b/.test(res.stdout)) encrypted = true;
  }
  if (encrypted) {
    return {
      id: "computer.disk_encryption",
      title: "Chiffrement du disque actif",
      category: ["physical_theft", "data_theft"],
      status: "pass",
      severity: "info",
      detail: "Un volume chiffré (LUKS/dm-crypt) a été détecté sur ce système.",
      recommendation: "Aucune action requise. Conservez une sauvegarde sécurisée des en-têtes LUKS et de la phrase de récupération.",
    };
  }
  // Distinguish encrypted root on a plain partition: if root is on overlay/tmpfs it's likely a container or live system.
  const mounts = await safeReadText("/proc/mounts");
  const rootLine = mounts?.split(/\r?\n/).find((l) => l.split(/\s+/)[1] === "/") ?? "";
  const rootFs = rootLine.split(/\s+/)[2] ?? "";
  if (["overlay", "aufs", "tmpfs", "squashfs", "nfs"].includes(rootFs)) {
    return {
      id: "computer.disk_encryption",
      title: "Chiffrement du disque non vérifiable (système de fichiers virtuel)",
      category: ["physical_theft", "data_theft"],
      status: "unknown",
      severity: "medium",
      detail: `Le système de fichiers racine est de type « ${rootFs} » : le chiffrement du disque physique ne peut pas être confirmé.`,
      recommendation: "Vérifiez que le disque de la machine est chiffré (LUKS, FileVault, BitLocker) depuis le système hôte.",
    };
  }
  return {
    id: "computer.disk_encryption",
    title: "Chiffrement du disque non détecté",
    category: ["physical_theft", "data_theft"],
    status: "fail",
    severity: "high",
    detail: "Aucun volume LUKS/dm-crypt n'a été détecté sur les périphériques de stockage. En cas de vol ou de perte de l'appareil, les données restent lisibles.",
    recommendation:
      "Sauvegardez vos données puis activez le chiffrement du disque (LUKS lors de l'installation ou via cryptsetup ; vérifiez que le disque racine est bien chiffré).",
  };
}

async function checkFirewall(container: boolean, exposedRisky: boolean): Promise<Finding> {
  const activeUnits = await systemdActive(["ufw", "firewalld", "nftables", "netfilter-persistent", "iptables"]);
  let firewallKnownActive = activeUnits.length > 0;
  let ufwInstalled = hasBinary("ufw");
  let ufwInactive = false;
  if (ufwInstalled) {
    const res = await runCommand("ufw", ["status"], 3500);
    const out = `${res.stdout}\n${res.stderr}`;
    if (/Status:\s*active/i.test(out)) firewallKnownActive = true;
    else if (/Status:\s*inactive/i.test(out)) ufwInactive = true;
    else {
      const conf = await safeReadText("/etc/ufw/ufw.conf");
      if (conf && /^\s*ENABLED\s*=\s*["']?yes/ims.test(conf)) {
        // Config enabled but service not confirmed active: don't claim protected.
        firewallKnownActive = false;
      }
    }
  }
  if (!firewallKnownActive && hasBinary("firewall-cmd")) {
    const res = await runCommand("firewall-cmd", ["--state"], 2500);
    if (firstLine(res.stdout) === "running") firewallKnownActive = true;
  }
  if (firewallKnownActive) {
    return {
      id: "computer.firewall",
      title: "Pare-feu actif",
      category: ["exposed_services"],
      status: "pass",
      severity: "info",
      detail: `Un service de filtrage réseau actif a été détecté (${activeUnits.join(", ") || "ufw/firewalld"}).`,
      recommendation: "Aucune action requise. Vérifiez périodiquement que seuls les services nécessaires sont autorisés.",
    };
  }
  if (container) {
    return {
      id: "computer.firewall",
      title: "Pare-feu de l'hôte non évaluable dans un conteneur",
      category: ["exposed_services"],
      status: "unknown",
      severity: "medium",
      detail: "L'outil s'exécute dans un conteneur : le pare-feu du système hôte n'est pas visible.",
      recommendation: "Vérifiez le pare-feu depuis le système hôte (ufw status, firewall-cmd --state, nft list ruleset).",
    };
  }
  if (ufwInactive) {
    return {
      id: "computer.firewall",
      title: "Pare-feu désactivé (ufw inactif)",
      category: ["exposed_services"],
      status: "fail",
      severity: exposedRisky ? "high" : "medium",
      detail: "Le pare-feu ufw est installé mais inactif. Les services en écoute sur le réseau ne sont pas filtrés par l'hôte.",
      recommendation: "Activez le pare-feu (par exemple « sudo ufw enable » puis autorisez uniquement SSH et les ports nécessaires).",
    };
  }
  return {
    id: "computer.firewall",
    title: "Aucun pare-feu actif détecté",
    category: ["exposed_services"],
    status: "fail",
    severity: exposedRisky ? "high" : "medium",
    detail: "Aucun service de pare-feu actif (ufw, firewalld, nftables) n'a été détecté. Un service réseau exposé ne serait pas filtré localement.",
    recommendation:
      "Installez et activez un pare-feu (ufw, firewalld ou nftables) avec une politique entrante par défaut en refus, en n'autorisant que les services strictement nécessaires.",
  };
}

async function checkUpdates(container: boolean): Promise<Finding[]> {
  const findings: Finding[] = [];
  const osRelease = parseOsRelease((await safeReadText("/etc/os-release")) ?? "");
  const family = `${osRelease.ID ?? ""} ${osRelease.ID_LIKE ?? ""}`.toLowerCase();
  let autoUpdates = false;
  let autoEvidence = "";

  if (family.includes("debian") || family.includes("ubuntu")) {
    const auto = (await safeReadText("/etc/apt/apt.conf.d/20auto-upgrades")) ?? "";
    const unattendedConf = await pathExists("/etc/apt/apt.conf.d/50unattended-upgrades");
    const periodicActive = /APT::Periodic::Unattended-Upgrade\s+"1"/i.test(auto);
    const units = await systemdActive(["unattended-upgrades", "apt-daily-upgrade.timer", "apt-daily.timer"]);
    autoUpdates = periodicActive || (unattendedConf && units.length > 0);
    if (periodicActive) autoEvidence = "unattended-upgrades activé (20auto-upgrades)";
    else if (autoUpdates) autoEvidence = `mises à jour automatiques planifiées (${units.join(", ")})`;
  } else if (family.includes("fedora") || family.includes("rhel") || family.includes("centos")) {
    const units = await systemdActive(["dnf-automatic.timer", "dnf-automatic.service"]);
    const conf = (await safeReadText("/etc/dnf/automatic.conf")) ?? "";
    autoUpdates = units.length > 0 || /apply_updates\s*=\s*yes/i.test(conf);
    if (autoUpdates) autoEvidence = units.length > 0 ? `dnf-automatic planifié (${units.join(", ")})` : "apply_updates=yes dans automatic.conf";
  } else if (family.includes("arch")) {
    const units = await systemdActive(["archlinux-keyring-wkd-sync.timer"]);
    autoUpdates = false;
    autoEvidence = units.length > 0 ? "" : "";
  } else if (family.includes("suse")) {
    const units = await systemdActive(["zypper-autoupdate.timer", "transactional-update.timer"]);
    autoUpdates = units.length > 0;
    if (autoUpdates) autoEvidence = `mises à jour automatiques planifiées (${units.join(", ")})`;
  }

  if (container) {
    findings.push({
      id: "computer.updates.auto",
      title: "Mises à jour automatiques de l'hôte non évaluables dans un conteneur",
      category: ["unpatched"],
      status: "unknown",
      severity: "medium",
      detail: "Les paramètres de mise à jour du système hôte ne sont pas visibles depuis le conteneur.",
      recommendation: "Vérifiez sur l'hôte que les mises à jour automatiques de sécurité sont activées et que les redémarrages planifiés sont permis.",
    });
  } else if (autoUpdates) {
    findings.push({
      id: "computer.updates.auto",
      title: "Mises à jour automatiques détectées",
      category: ["unpatched"],
      status: "pass",
      severity: "info",
      detail: `Configuration de mises à jour automatiques détectée : ${autoEvidence}.`,
      recommendation: "Aucune action requise. Vérifiez que le système redémarre régulièrement pour appliquer les correctifs du noyau.",
    });
  } else if (family.includes("debian") || family.includes("ubuntu") || family.includes("fedora") || family.includes("rhel") || family.includes("suse")) {
    findings.push({
      id: "computer.updates.auto",
      title: "Mises à jour automatiques non détectées",
      category: ["unpatched"],
      status: "warn",
      severity: "medium",
      detail: "Aucune activation claire des mises à jour automatiques n'a été trouvée. Les correctifs de sécurité peuvent rester en attente indéfiniment.",
      recommendation:
        "Activez unattended-upgrades (Debian/Ubuntu) ou dnf-automatic (Fedora/RHEL) et vérifiez que le service/planificateur est actif.",
    });
  } else {
    findings.push({
      id: "computer.updates.auto",
      title: "Mises à jour automatiques à vérifier",
      category: ["unpatched"],
      status: "unknown",
      severity: "medium",
      detail: `Distribution non reconnue (${sanitizeText(osRelease.PRETTY_NAME ?? osRelease.ID ?? "inconnue", 60)}) : l'activation des mises à jour automatiques n'a pas pu être déterminée.`,
      recommendation: "Vérifiez dans les réglages du système que les mises à jour de sécurité automatiques sont activées.",
    });
  }

  // Pending updates / reboot / cache staleness
  if (!container) {
    const issues: string[] = [];
    let sev: Severity = "low";
    const updateNotifier = await safeReadText("/var/lib/update-notifier/updates-available");
    if (updateNotifier) {
      const m = /(\d+)\s+packages? can be updated/i.exec(updateNotifier);
      if (m && Number(m[1]) > 0) {
        issues.push(`${m[1]} paquet(s) en attente de mise à jour`);
        sev = Number(m[1]) >= 20 ? "high" : "medium";
      }
      if (/security/i.test(updateNotifier) && /(\d+)\s+update/i.test(updateNotifier)) {
        issues.push("des mises à jour de sécurité sont en attente");
        sev = "high";
      }
    }
    if (await pathExists("/var/run/reboot-required")) {
      issues.push("un redémarrage est requis pour finaliser des mises à jour");
      if (sev !== "high") sev = "medium";
    }
    if (/(debian|ubuntu)/.test(family)) {
      try {
        const listsDir = "/var/lib/apt/lists";
        const res = await runCommand("stat", ["-c", "%Y", listsDir], 2000);
        const mtime = Number(firstLine(res.stdout));
        if (res.ok && Number.isFinite(mtime) && mtime > 0) {
          const ageDays = Math.floor((Date.now() - mtime * 1000) / 86_400_000);
          if (ageDays > 30) {
            issues.push(`cache des paquets vieux de ${ageDays} jours (mises à jour non vérifiées depuis longtemps)`);
            if (sev === "low") sev = "medium";
          }
        }
      } catch {
        // ignore
      }
    }
    if (issues.length > 0) {
      findings.push({
        id: "computer.updates.pending",
        title: "Mises à jour en attente ou système non redémarré",
        category: ["unpatched"],
        status: sev === "high" ? "fail" : "warn",
        severity: sev,
        detail: `${issues.join(" ; ")}.`,
        recommendation:
          "Installez les mises à jour disponibles, redémarrez si nécessaire et planifiez une vérification hebdomadaire.",
      });
    } else {
      findings.push({
        id: "computer.updates.pending",
        title: "Aucune mise à jour en attente signalée",
        category: ["unpatched"],
        status: "pass",
        severity: "info",
        detail: "Aucun marqueur de redémarrage requis ni de paquets en attente n'a été trouvé. Vérifiez tout de même manuellement les mises à jour disponibles.",
        recommendation: "Aucune action requise.",
      });
    }
  }
  return findings;
}

async function checkEndpointProtection(container: boolean): Promise<Finding[]> {
  const findings: Finding[] = [];
  const avBins: Array<[string, string]> = [
    ["clamscan", "ClamAV"],
    ["clamdscan", "ClamAV"],
    ["falconctl", "CrowdStrike Falcon"],
    ["mdatp", "Microsoft Defender for Endpoint"],
    ["sentinelctl", "SentinelOne"],
    ["sophos", "Sophos"],
    ["sav-protect", "Sophos"],
    ["wazuh-agentd", "Wazuh"],
    ["osqueryd", "osquery"],
  ];
  const avUnits = await systemdActive([
    "clamav-daemon",
    "clamav-freshclam",
    "falcon-sensor",
    "mdatp",
    "sentinelone",
    "wazuh-agent",
    "osqueryd",
  ]);
  const foundBins = unique(avBins.filter(([bin]) => hasBinary(bin)).map(([, name]) => name));
  const foundAv = unique([...foundBins, ...avUnits]);

  if (foundAv.length > 0) {
    findings.push({
      id: "computer.antivirus",
      title: "Protection antimalware/EDR présente",
      category: ["malware_ransomware"],
      status: "pass",
      severity: "info",
      detail: `Solution(s) détectée(s) : ${foundAv.join(", ")}${avUnits.length > 0 ? ` (services actifs : ${avUnits.join(", ")})` : ""}.`,
      recommendation: "Vérifiez que les signatures sont à jour et que la protection en temps réel est active.",
    });
  } else if (container) {
    findings.push({
      id: "computer.antivirus",
      title: "Antivirus/EDR de l'hôte non évaluable dans un conteneur",
      category: ["malware_ransomware"],
      status: "unknown",
      severity: "low",
      detail: "L'outil s'exécute dans un conteneur et ne voit pas les protections installées sur l'hôte.",
      recommendation: "Vérifiez sur l'hôte la présence et l'état d'un antivirus/EDR (Defender, CrowdStrike, SentinelOne, etc.).",
    });
  } else {
    findings.push({
      id: "computer.antivirus",
      title: "Aucun antivirus/EDR détecté",
      category: ["malware_ransomware"],
      status: "warn",
      severity: "medium",
      detail: "Aucune solution antimalware ou EDR courante n'a été détectée. Sur Linux, une protection dédiée aux postes est moins courante mais reste recommandée face aux ransomwares et malwares ciblés.",
      recommendation:
        "Installez une solution de protection (par exemple ClamAV avec analyse planifiée, ou un EDR compatible avec votre parc) et surveillez les processus et connexions anormaux.",
    });
  }

  // Mandatory access control (AppArmor / SELinux)
  let macActive = false;
  let macName = "";
  const aa = await safeReadText("/sys/module/apparmor/parameters/enabled");
  if (aa && aa.trim().toUpperCase().startsWith("Y")) {
    macActive = true;
    macName = "AppArmor";
  }
  const se = await safeReadText("/sys/fs/selinux/enforce");
  if (se && se.trim() === "1") {
    macActive = true;
    macName = macName ? `${macName} + SELinux` : "SELinux";
  }
  if (!macActive && hasBinary("getenforce")) {
    const res = await runCommand("getenforce", [], 2000);
    if (/Enforcing/i.test(res.stdout)) {
      macActive = true;
      macName = "SELinux";
    }
  }
  if (macActive) {
    findings.push({
      id: "computer.mac",
      title: "Contrôle d'accès obligatoire actif",
      category: ["privilege_escalation", "malware_ransomware"],
      status: "pass",
      severity: "info",
      detail: `${macName} est actif et restreint les actions des programmes compromis.`,
      recommendation: "Aucune action requise.",
    });
  } else if (!container) {
    findings.push({
      id: "computer.mac",
      title: "Contrôle d'accès obligatoire (AppArmor/SELinux) non actif",
      category: ["privilege_escalation", "malware_ransomware"],
      status: "warn",
      severity: "low",
      detail: "Ni AppArmor ni SELinux ne semblent actifs. Un programme compromis dispose de moins de barrières pour escalader ou accéder aux fichiers.",
      recommendation: "Activez AppArmor (Debian/Ubuntu) ou SELinux en mode enforcing (Fedora/RHEL) et conservez les profils par défaut.",
    });
  }
  return findings;
}

async function checkSecureBoot(container: boolean): Promise<Finding> {
  if (container) {
    return {
      id: "computer.secure_boot",
      title: "Secure Boot non évaluable dans un conteneur",
      category: ["privilege_escalation", "supply_chain"],
      status: "unknown",
      severity: "low",
      detail: "L'état Secure Boot du firmware n'est pas visible depuis un conteneur.",
      recommendation: "Vérifiez Secure Boot dans le firmware UEFI ou avec « mokutil --sb-state » sur l'hôte.",
    };
  }
  const efi = await pathExists("/sys/firmware/efi");
  if (!efi) {
    return {
      id: "computer.secure_boot",
      title: "Système démarré en mode BIOS hérité (Secure Boot indisponible)",
      category: ["privilege_escalation", "supply_chain"],
      status: "warn",
      severity: "low",
      detail: "Le système n'utilise pas UEFI : Secure Boot n'est pas disponible, ce qui réduit la protection contre les bootkits.",
      recommendation: "Si la machine le permet, passez le firmware en mode UEFI et activez Secure Boot lors d'une réinstallation ou migration planifiée.",
    };
  }
  const dirs = await safeListDir("/sys/firmware/efi/efivars");
  const sbFile = dirs.find((d) => d.startsWith("SecureBoot-"));
  let enabled: boolean | null = null;
  if (sbFile) {
    try {
      const { readFile } = await import("node:fs/promises");
      const buf = await readFile(`/sys/firmware/efi/efivars/${sbFile}`);
      if (buf.length >= 5) enabled = buf[4] === 1;
    } catch {
      enabled = null;
    }
  }
  if (enabled === null && hasBinary("mokutil")) {
    const res = await runCommand("mokutil", ["--sb-state"], 3000);
    if (/SecureBoot enabled/i.test(res.stdout)) enabled = true;
    else if (/SecureBoot disabled/i.test(res.stdout)) enabled = false;
  }
  if (enabled === true) {
    return {
      id: "computer.secure_boot",
      title: "Secure Boot actif",
      category: ["privilege_escalation", "supply_chain"],
      status: "pass",
      severity: "info",
      detail: "Secure Boot est activé : le firmware vérifie la signature des chargeurs d'amorçage.",
      recommendation: "Aucune action requise.",
    };
  }
  if (enabled === false) {
    return {
      id: "computer.secure_boot",
      title: "Secure Boot désactivé",
      category: ["privilege_escalation", "supply_chain"],
      status: "fail",
      severity: "medium",
      detail: "Le système est en UEFI mais Secure Boot est désactivé : un bootkit ou un média piégé peut modifier l'amorçage.",
      recommendation: "Activez Secure Boot dans le firmware UEFI, après avoir vérifié la compatibilité des pilotes et du chargeur d'amorçage.",
    };
  }
  return {
    id: "computer.secure_boot",
    title: "État Secure Boot non déterminé",
    category: ["privilege_escalation", "supply_chain"],
    status: "unknown",
    severity: "low",
    detail: "La variable UEFI SecureBoot n'a pas pu être lue avec les droits courants.",
    recommendation: "Vérifiez dans le firmware UEFI ou avec « mokutil --sb-state ».",
  };
}

async function checkAutologin(): Promise<Finding> {
  const files = [
    "/etc/gdm3/custom.conf",
    "/etc/gdm/custom.conf",
    "/etc/sddm.conf",
    "/etc/lightdm/lightdm.conf",
  ];
  for (const dir of ["/etc/sddm.conf.d", "/etc/lightdm/lightdm.conf.d"]) {
    for (const f of await safeListDir(dir)) files.push(path.join(dir, f));
  }
  let found = false;
  for (const file of files) {
    const content = await safeReadText(file);
    if (!content) continue;
    if (
      /^\s*AutomaticLoginEnable\s*=\s*(?:true|yes|1)\b/im.test(content) ||
      /^\s*autologin-user\s*=\s*\S+/im.test(content) ||
      /\[Autologin\][\s\S]*?^\s*User\s*=\s*\S+/im.test(content) ||
      /^\s*AutomaticLogin\s*=\s*\S+/im.test(content)
    ) {
      found = true;
      break;
    }
  }
  if (found) {
    return {
      id: "computer.autologin",
      title: "Connexion automatique activée",
      category: ["physical_theft", "privilege_escalation"],
      status: "fail",
      severity: "medium",
      detail: "La configuration du gestionnaire de session active la connexion automatique d'un compte au démarrage, sans mot de passe.",
      recommendation: "Désactivez la connexion automatique dans les paramètres de connexion et exigez un mot de passe au démarrage.",
    };
  }
  const dm = await safeListDir("/etc/systemd/system");
  const graphicalSessionConfigured =
    files.some((f) => existsSync(f)) || dm.some((f) => f === "display-manager.service" || /gdm|sddm|lightdm/.test(f));
  if (!graphicalSessionConfigured) {
    return {
      id: "computer.autologin",
      title: "Aucune connexion graphique automatique détectée",
      category: ["physical_theft", "privilege_escalation"],
      status: "pass",
      severity: "info",
      detail: "Aucun gestionnaire de session graphique avec connexion automatique n'a été trouvé.",
      recommendation: "Aucune action requise.",
    };
  }
  return {
    id: "computer.autologin",
    title: "Aucune connexion automatique détectée",
    category: ["physical_theft", "privilege_escalation"],
    status: "pass",
    severity: "info",
    detail: "Les configurations GDM/SDDM/LightDM analysées n'activent pas de connexion automatique.",
    recommendation: "Aucune action requise.",
  };
}

async function checkScreenLock(): Promise<Finding> {
  const graphical = Boolean(process.env.DISPLAY || process.env.WAYLAND_DISPLAY);
  const dmActive = await systemdActive(["gdm", "gdm3", "sddm", "lightdm", "display-manager"]);
  if (!graphical && dmActive.length === 0) {
    return {
      id: "computer.screen_lock",
      title: "Verrouillage d'écran non applicable (pas de session graphique détectée)",
      category: ["physical_theft", "data_theft"],
      status: "info",
      severity: "info",
      detail: "Aucune session graphique active n'a été détectée. Sur un poste de travail, vérifiez manuellement le verrouillage automatique.",
      recommendation: "Si cette machine est utilisée avec un écran, activez le verrouillage automatique après 5 à 10 minutes d'inactivité.",
    };
  }
  if (hasBinary("gsettings")) {
    const lockEnabled = await runCommand("gsettings", ["get", "org.gnome.desktop.screensaver", "lock-enabled"], 2500);
    const idle = await runCommand("gsettings", ["get", "org.gnome.desktop.session", "idle-delay"], 2500);
    const lockDelay = await runCommand("gsettings", ["get", "org.gnome.desktop.screensaver", "lock-delay"], 2500);
    if (lockEnabled.ok && /true/i.test(lockEnabled.stdout)) {
      const idleMatch = /(\d+)/.exec(idle.stdout);
      const delayMatch = /(\d+)/.exec(lockDelay.stdout);
      const idleSec = idleMatch ? Number(idleMatch[1]) : undefined;
      const delaySec = delayMatch ? Number(delayMatch[1]) : 0;
      if (idleSec !== undefined && idleSec > 0 && idleSec <= 900 && delaySec <= 60) {
        return {
          id: "computer.screen_lock",
          title: "Verrouillage automatique de l'écran actif",
          category: ["physical_theft", "data_theft"],
          status: "pass",
          severity: "info",
          detail: `GNOME verrouille l'écran après ${Math.round(idleSec / 60)} minute(s) d'inactivité.`,
          recommendation: "Aucune action requise.",
        };
      }
      return {
        id: "computer.screen_lock",
        title: "Verrouillage automatique trop tardif ou désactivé",
        category: ["physical_theft", "data_theft"],
        status: "warn",
        severity: "medium",
        detail: `GNOME verrouille l'écran après ${idleSec !== undefined ? Math.round(idleSec / 60) : "?"} minute(s) d'inactivité${idleSec === 0 ? " (jamais)" : ""}.`,
        recommendation: "Réglez le délai de verrouillage sur 5 à 10 minutes maximum (gsettings set org.gnome.desktop.session idle-delay 300).",
      };
    }
  }
  return {
    id: "computer.screen_lock",
    title: "Verrouillage automatique de l'écran à vérifier",
    category: ["physical_theft", "data_theft"],
    status: "unknown",
    severity: "low",
    detail: "La configuration de verrouillage automatique de l'écran n'a pas pu être lue pour cet environnement de bureau.",
    recommendation: "Activez le verrouillage automatique de l'écran après 5 à 10 minutes d'inactivité dans les réglages du bureau.",
  };
}

async function checkSsh(ports: ListeningPort[]): Promise<Finding> {
  const files = ["/etc/ssh/sshd_config"];
  for (const f of await safeListDir("/etc/ssh/sshd_config.d")) {
    if (f.endsWith(".conf")) files.push(path.join("/etc/ssh/sshd_config.d", f));
  }
  let hasConfig = false;
  let rootYes = false;
  let passwordYes = false;
  let passwordExplicitNo = false;
  for (const file of files) {
    const content = await safeReadText(file);
    if (!content) continue;
    hasConfig = true;
    for (const raw of content.split(/\r?\n/)) {
      const line = raw.replace(/#.*$/, "").trim();
      const m = /^(\S+)\s+(.+)$/.exec(line);
      if (!m) continue;
      const key = m[1].toLowerCase();
      const val = m[2].trim().toLowerCase();
      if (key === "permitrootlogin") {
        if (val === "yes") rootYes = true;
      } else if (key === "passwordauthentication") {
        if (val === "yes") passwordYes = true;
        else if (val === "no") passwordExplicitNo = true;
      }
    }
  }
  const sshListening = ports.some((p) => p.port === 22);
  if (!hasConfig && !sshListening) {
    return {
      id: "computer.ssh",
      title: "Serveur SSH non configuré ou non détecté",
      category: ["exposed_services"],
      status: "pass",
      severity: "info",
      detail: "Aucune configuration SSH ni port 22 en écoute n'a été détecté.",
      recommendation: "Aucune action requise. Si SSH est installé plus tard, utilisez des clés et désactivez l'authentification par mot de passe.",
    };
  }
  if (rootYes) {
    return {
      id: "computer.ssh",
      title: "Connexion SSH root par mot de passe autorisée",
      category: ["exposed_services", "privilege_escalation"],
      status: "fail",
      severity: "high",
      detail: "La configuration SSH autorise PermitRootLogin yes : un attaquant peut tenter de se connecter directement en root, y compris par force brute.",
      recommendation: "Définissez « PermitRootLogin no » (ou au minimum prohibit-password) et utilisez un compte non privilégié avec sudo et clés SSH.",
    };
  }
  if (passwordYes && !passwordExplicitNo && sshListening) {
    return {
      id: "computer.ssh",
      title: "Authentification SSH par mot de passe activée",
      category: ["exposed_services", "phishing_credential"],
      status: "warn",
      severity: "medium",
      detail: "Le serveur SSH écoute et PasswordAuthentication est activé (ou activé par défaut). Les attaques par force brute de mots de passe sont possibles.",
      recommendation: "Passez à l'authentification par clés (PasswordAuthentication no, PubkeyAuthentication yes) et limitez les tentatives (fail2ban).",
    };
  }
  return {
    id: "computer.ssh",
    title: "Configuration SSH durcie",
    category: ["exposed_services"],
    status: "pass",
    severity: "info",
    detail: sshListening
      ? "SSH écoute mais la connexion root directe et l'authentification par mot de passe ne sont pas activées."
      : "Une configuration SSH existe mais aucun port 22 en écoute n'a été détecté.",
    recommendation: "Aucune action requise.",
  };
}

async function checkAccountsAndSudo(): Promise<Finding[]> {
  const findings: Finding[] = [];
  // Additional UID 0 accounts
  const passwd = await safeReadText("/etc/passwd");
  if (passwd) {
    const uid0 = passwd
      .split(/\r?\n/)
      .map((l) => l.split(":"))
      .filter((parts) => parts.length >= 4 && parts[2] === "0" && parts[0] !== "root")
      .map((parts) => parts[0]);
    if (uid0.length > 0) {
      findings.push({
        id: "computer.accounts.uid0",
        title: "Comptes supplémentaires avec UID 0",
        category: ["privilege_escalation"],
        status: "fail",
        severity: "critical",
        detail: `${uid0.length} compte(s) autre(s) que root possèdent l'UID 0 (droits équivalents root).`,
        recommendation: "Supprimez ou renumérotez ces comptes (usermod -u) s'ils ne sont pas strictement nécessaires et contrôlés.",
      });
    } else {
      findings.push({
        id: "computer.accounts.uid0",
        title: "Seul le compte root possède l'UID 0",
        category: ["privilege_escalation"],
        status: "pass",
        severity: "info",
        detail: "Aucun compte supplémentaire avec les privilèges équivalents root n'a été détecté.",
        recommendation: "Aucune action requise.",
      });
    }
  }

  // Empty passwords in /etc/shadow when readable
  const shadow = await safeReadText("/etc/shadow");
  if (shadow) {
    const empty = shadow
      .split(/\r?\n/)
      .map((l) => l.split(":"))
      .filter((parts) => parts.length >= 2 && parts[1] === "");
    if (empty.length > 0) {
      findings.push({
        id: "computer.accounts.empty_password",
        title: "Comptes sans mot de passe",
        category: ["privilege_escalation", "phishing_credential"],
        status: "fail",
        severity: "critical",
        detail: `${empty.length} compte(s) ont un mot de passe vide dans /etc/shadow.`,
        recommendation: "Définissez immédiatement un mot de passe fort ou verrouillez ces comptes (passwd -l).",
      });
    }
  }

  // sudo NOPASSWD
  const sudoFiles = ["/etc/sudoers"];
  for (const f of await safeListDir("/etc/sudoers.d")) sudoFiles.push(path.join("/etc/sudoers.d", f));
  let readable = false;
  let unreadable = false;
  const nopasswdFiles: string[] = [];
  for (const file of sudoFiles) {
    if (file.endsWith("~") || file.endsWith(".bak")) continue;
    const content = await safeReadText(file);
    if (content === null) {
      if (file === "/etc/sudoers") unreadable = true;
      continue;
    }
    readable = true;
    if (/^\s*(?!Default|#).*NOPASSWD\s*:/im.test(content)) {
      nopasswdFiles.push(path.basename(file));
    }
  }
  if (nopasswdFiles.length > 0) {
    findings.push({
      id: "computer.sudo",
      title: "Règles sudo sans mot de passe (NOPASSWD)",
      category: ["privilege_escalation"],
      status: "warn",
      severity: "high",
      detail: `${nopasswdFiles.length} fichier(s) sudo contiennent des règles NOPASSWD : ${nopasswdFiles.join(", ")}. Tout processus ou utilisateur concerné peut obtenir des droits root sans mot de passe.`,
      recommendation: "Retirez NOPASSWD sauf nécessité absolue et documentée, et restreignez les commandes autorisées à la liste minimale.",
      evidence: nopasswdFiles.join(", "),
    });
  } else if (readable) {
    findings.push({
      id: "computer.sudo",
      title: "Aucune règle sudo NOPASSWD détectée",
      category: ["privilege_escalation"],
      status: "pass",
      severity: "info",
      detail: "Les fichiers sudoers lisibles n'autorisent pas l'élévation de privilèges sans mot de passe.",
      recommendation: "Aucune action requise.",
    });
  } else if (unreadable) {
    findings.push({
      id: "computer.sudo",
      title: "Configuration sudo non lisible sans privilèges",
      category: ["privilege_escalation"],
      status: "unknown",
      severity: "low",
      detail: "Le fichier /etc/sudoers n'est pas lisible avec les droits courants : la présence de règles NOPASSWD n'a pas pu être vérifiée.",
      recommendation: "Vérifiez manuellement avec « sudo -l » et « grep -R NOPASSWD /etc/sudoers /etc/sudoers.d ».",
    });
  }

  // Admin group size fact (no names)
  const group = await safeReadText("/etc/group");
  let adminCount = 0;
  if (group) {
    for (const line of group.split(/\r?\n/)) {
      const parts = line.split(":");
      if (parts.length >= 4 && ["sudo", "wheel", "admin"].includes(parts[0])) {
        adminCount += parts[3] ? parts[3].split(",").filter(Boolean).length : 0;
      }
    }
  }
  return findings;
}

async function checkWifi(): Promise<{ finding: Finding; facts: Record<string, unknown> }> {
  if (hasBinary("nmcli")) {
    const res = await runCommand("nmcli", ["-t", "-f", "IN-USE,SSID,SECURITY", "device", "wifi", "list", "--rescan", "no"], 5000);
    if (res.ok && res.stdout) {
      const activeLine = res.stdout.split(/\r?\n/).find((l) => l.startsWith("*"));
      if (activeLine) {
        const parts = activeLine.split(":");
        const security = (parts[parts.length - 1] ?? "").trim();
        const facts = { activeConnection: true, security: security || "ouverte" };
        if (!security || security === "--" || /^open$/i.test(security)) {
          return {
            facts,
            finding: {
              id: "computer.wifi",
              title: "Wi-Fi actif sur un réseau ouvert",
              category: ["mitm_wifi"],
              status: "fail",
              severity: "high",
              detail: "La connexion Wi-Fi active utilise un réseau ouvert (sans chiffrement) : le trafic peut être intercepté ou modifié par un tiers sur le même réseau.",
              recommendation: "Évitez les réseaux Wi-Fi ouverts ou utilisez un VPN de confiance ; privilégiez WPA2/WPA3 pour votre box ou partage de connexion.",
            },
          };
        }
        if (/wep/i.test(security)) {
          return {
            facts,
            finding: {
              id: "computer.wifi",
              title: "Wi-Fi actif avec chiffrement WEP obsolète",
              category: ["mitm_wifi"],
              status: "fail",
              severity: "high",
              detail: "Le réseau Wi-Fi actif utilise WEP, cassable en quelques minutes.",
              recommendation: "Passez le routeur en WPA2-AES ou WPA3 et changez la clé Wi-Fi.",
            },
          };
        }
        if (/wpa(?!2|3)/i.test(security) && !/wpa[23]/i.test(security)) {
          return {
            facts,
            finding: {
              id: "computer.wifi",
              title: "Wi-Fi actif avec WPA de première génération",
              category: ["mitm_wifi"],
              status: "warn",
              severity: "medium",
              detail: "Le réseau Wi-Fi actif utilise WPA (v1), qui présente des faiblesses connues.",
              recommendation: "Configurez le routeur en WPA2-AES ou WPA3.",
            },
          };
        }
        return {
          facts,
          finding: {
            id: "computer.wifi",
            title: "Wi-Fi actif avec chiffrement moderne",
            category: ["mitm_wifi"],
            status: "pass",
            severity: "info",
            detail: `La connexion Wi-Fi active utilise une sécurité de type ${sanitizeText(security, 40)}.`,
            recommendation: "Aucune action requise. Évitez toujours les réseaux ouverts sans VPN.",
          },
        };
      }
    }
  }
  // Fallback: iwconfig if available
  if (hasBinary("iwconfig")) {
    const res = await runCommand("iwconfig", [], 3000);
    if (res.ok && /IEEE 802\.11/i.test(res.stdout)) {
      if (/Encryption key:\s*off/i.test(res.stdout)) {
        return {
          facts: { activeConnection: true, security: "ouverte" },
          finding: {
            id: "computer.wifi",
            title: "Wi-Fi actif sur un réseau ouvert",
            category: ["mitm_wifi"],
            status: "fail",
            severity: "high",
            detail: "Une interface Wi-Fi active utilise un réseau sans chiffrement (Encryption key: off).",
            recommendation: "Utilisez un réseau WPA2/WPA3 ou un VPN de confiance sur les réseaux ouverts.",
          },
        };
      }
      return {
        facts: { activeConnection: true, security: "chiffrée" },
        finding: {
          id: "computer.wifi",
          title: "Wi-Fi actif chiffré",
          category: ["mitm_wifi"],
          status: "pass",
          severity: "info",
          detail: "Une interface Wi-Fi active utilise le chiffrement.",
          recommendation: "Vérifiez que le routeur utilise WPA2-AES ou WPA3.",
        },
      };
    }
  }
  return {
    facts: { activeConnection: false, security: null },
    finding: {
      id: "computer.wifi",
      title: "Aucune connexion Wi-Fi active détectée",
      category: ["mitm_wifi"],
      status: "pass",
      severity: "info",
      detail: "Aucune interface Wi-Fi active n'a été détectée (connexion filaire ou machine sans Wi-Fi).",
      recommendation: "Aucune action requise. Si vous utilisez le Wi-Fi, privilégiez WPA3 ou WPA2.",
    },
  };
}

async function checkBackups(): Promise<Finding> {
  const tools = ["restic", "borg", "duplicity", "timeshift", "rsnapshot", "rclone", "rdesktop"].filter((b) => hasBinary(b));
  const installed = tools.filter((b) => b !== "rdesktop");
  const timers: string[] = [];
  for (const dir of ["/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"]) {
    for (const f of await safeListDir(dir)) {
      if (f.endsWith(".timer") && /(backup|restic|borg|duplicity|timeshift|rsnapshot|rclone)/i.test(f)) {
        timers.push(f.replace(/\.timer$/, ""));
      }
    }
  }
  const cronTexts: string[] = [];
  for (const file of ["/etc/crontab", ...(await safeListDir("/etc/cron.d")).map((f) => path.join("/etc/cron.d", f))]) {
    const content = await safeReadText(file);
    if (content && /(backup|restic|borg|duplicity|timeshift|rsnapshot|rclone)/i.test(content)) cronTexts.push(file);
  }
  const detected = [...new Set([...installed, ...timers, ...cronTexts.map(() => "cron")])];
  if (detected.length > 0) {
    return {
      id: "computer.backups",
      title: "Sauvegarde automatisée détectée (restauration à tester)",
      category: ["malware_ransomware"],
      status: "info",
      severity: "info",
      detail: `Des outils ou planifications de sauvegarde ont été détectés (${detected.join(", ")}). L'outil ne peut pas vérifier que la sauvegarde est récente, hors ligne ni restaurable.`,
      recommendation: "Testez une restauration complète, conservez une copie hors ligne/déconnectée et vérifiez que la sauvegarde n'est pas accessible en écriture depuis le poste.",
    };
  }
  return buildBackupManualFinding("Linux");
}

export async function scanComputerLinux(opts: ComputerScanOptions = {}): Promise<{
  findings: Finding[];
  facts: Record<string, unknown>;
}> {
  const progress = opts.onProgress ?? (() => {});
  const findings: Finding[] = [];
  const container = isContainerEnvironment();
  const osRelease = parseOsRelease((await safeReadText("/etc/os-release")) ?? "");
  const kernelRes = await runCommand("uname", ["-r"], 2000);
  const kernel = firstLine(kernelRes.stdout);

  progress("Analyse des ports en écoute…");
  const ports = [...(await readProcNetTcp("/proc/net/tcp", false)), ...(await readProcNetTcp("/proc/net/tcp6", true))];
  const portResult = buildListeningPortFindings(ports, {
    platform: "linux",
    canInspect: ports.length >= 0,
    note: container ? "espace réseau du conteneur" : undefined,
  });
  // A container with zero ports still inspected its own namespace; keep pass/info as-is.
  findings.push(...portResult.findings);
  const exposedRisky = ports.some(
    (p) => p.exposed && [21, 23, 139, 445, 1433, 1521, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 9200, 11211, 27017].includes(p.port),
  );

  progress("Vérification du chiffrement du disque, du pare-feu et des mises à jour…");
  findings.push(await checkDiskEncryption(container));
  findings.push(await checkFirewall(container, exposedRisky));
  findings.push(...(await checkUpdates(container)));

  progress("Vérification de l'antivirus, de Secure Boot et des accès…");
  findings.push(...(await checkEndpointProtection(container)));
  findings.push(await checkSecureBoot(container));
  findings.push(await checkAutologin());
  findings.push(await checkScreenLock());
  findings.push(await checkSsh(ports));
  findings.push(...(await checkAccountsAndSudo()));

  progress("Vérification du Wi-Fi et des sauvegardes…");
  const wifi = await checkWifi();
  findings.push(wifi.finding);
  findings.push(await checkBackups());
  findings.push(buildSocialEngineeringFinding());
  findings.push(buildSupplyChainManualFinding("Linux"));

  const facts: Record<string, unknown> = {
    os: {
      family: "linux",
      id: sanitizeText(osRelease.ID ?? "linux", 40),
      prettyName: sanitizeText(osRelease.PRETTY_NAME ?? "Linux", 80),
      version: sanitizeText(osRelease.VERSION_ID ?? "", 30) || null,
      kernel: sanitizeText(kernel, 60) || null,
    },
    container,
    network: portResult.facts,
    wifi: wifi.facts,
  };

  return { findings, facts };
}
