import type { Finding } from "../types.ts";
import { sanitizeText, unique } from "../util.ts";
import { firstLine, runCommand } from "../system.ts";
import {
  buildBackupManualFinding,
  buildListeningPortFindings,
  buildSocialEngineeringFinding,
  buildSupplyChainManualFinding,
  isLoopbackAddress,
  pathExists,
  safeListDir,
  safeReadText,
  type ComputerScanOptions,
  type ListeningPort,
} from "./computer-common.ts";

async function checkFileVault(): Promise<Finding> {
  const res = await runCommand("fdesetup", ["status"], 5000);
  const out = `${res.stdout}\n${res.stderr}`;
  if (/FileVault is On/i.test(out)) {
    return {
      id: "computer.disk_encryption",
      title: "FileVault actif",
      category: ["physical_theft", "data_theft"],
      status: "pass",
      severity: "info",
      detail: "FileVault chiffre le disque de démarrage : les données sont illisibles en cas de vol de l'appareil.",
      recommendation: "Aucune action requise. Conservez la clé de récupération dans un endroit sûr.",
    };
  }
  if (/FileVault is Off/i.test(out)) {
    return {
      id: "computer.disk_encryption",
      title: "FileVault désactivé",
      category: ["physical_theft", "data_theft"],
      status: "fail",
      severity: "high",
      detail: "Le chiffrement du disque FileVault est désactivé : un accès physique au Mac permet de lire les données.",
      recommendation: "Activez FileVault dans Réglages Système > Confidentialité et sécurité > FileVault et conservez la clé de récupération en lieu sûr.",
    };
  }
  return {
    id: "computer.disk_encryption",
    title: "État de FileVault non déterminé",
    category: ["physical_theft", "data_theft"],
    status: "unknown",
    severity: "medium",
    detail: `La commande fdesetup status n'a pas renvoyé d'état exploitable${res.stderr ? ` (${sanitizeText(res.stderr, 120)})` : ""}.`,
    recommendation: "Vérifiez manuellement l'état de FileVault dans Réglages Système > Confidentialité et sécurité.",
  };
}

async function checkFirewall(): Promise<Finding> {
  const fwBin = "/usr/libexec/ApplicationFirewall/socketfilterfw";
  const res = await runCommand(fwBin, ["--getglobalstate"], 4000);
  const out = `${res.stdout}\n${res.stderr}`;
  let enabled: boolean | null = null;
  if (/Firewall is enabled/i.test(out)) enabled = true;
  else if (/Firewall is disabled/i.test(out)) enabled = false;
  if (enabled === null) {
    const def = await runCommand("defaults", ["read", "/Library/Preferences/com.apple.alf", "globalstate"], 3000);
    const val = firstLine(def.stdout);
    if (val === "1" || val === "2") enabled = true;
    else if (val === "0") enabled = false;
  }
  if (enabled === true) {
    const stealth = await runCommand(fwBin, ["--getstealthmode"], 3000);
    const stealthOn = /stealth mode is enabled/i.test(stealth.stdout);
    return {
      id: "computer.firewall",
      title: "Pare-feu macOS actif",
      category: ["exposed_services"],
      status: "pass",
      severity: "info",
      detail: `Le pare-feu applicatif macOS est activé${stealthOn ? " (mode furtif actif)" : ""}.`,
      recommendation: "Aucune action requise. Envisagez d'activer le mode furtif s'il ne l'est pas déjà.",
    };
  }
  if (enabled === false) {
    return {
      id: "computer.firewall",
      title: "Pare-feu macOS désactivé",
      category: ["exposed_services"],
      status: "fail",
      severity: "medium",
      detail: "Le pare-feu applicatif macOS est désactivé : les services en écoute peuvent être joints depuis le réseau sans filtrage local.",
      recommendation: "Activez le pare-feu dans Réglages Système > Réseau > Pare-feu et activez le mode furtif.",
    };
  }
  return {
    id: "computer.firewall",
    title: "État du pare-feu macOS non déterminé",
    category: ["exposed_services"],
    status: "unknown",
    severity: "medium",
    detail: "L'état du pare-feu applicatif n'a pas pu être lu avec les droits courants.",
    recommendation: "Vérifiez le pare-feu dans Réglages Système > Réseau > Pare-feu.",
  };
}

async function checkUpdates(): Promise<Finding[]> {
  const findings: Finding[] = [];
  const res = await runCommand(
    "defaults",
    ["read", "/Library/Preferences/com.apple.SoftwareUpdate"],
    3500,
  );
  const out = res.stdout;
  const autoCheck = /AutomaticCheckEnabled\s*=\s*1/.test(out);
  const autoInstall = /AutomaticallyInstallMacOSUpdates\s*=\s*1/.test(out);
  const critical = /CriticalUpdateInstall\s*=\s*1/.test(out);
  const schedule = await runCommand("softwareupdate", ["--schedule"], 4000);
  const scheduleOn = /Automatic check for updates is:\s*on/i.test(schedule.stdout) || /turned on/i.test(schedule.stdout);
  const hasConfig = Boolean(out.trim());
  if (autoCheck || scheduleOn) {
    findings.push({
      id: "computer.updates.auto",
      title: "Vérification automatique des mises à jour activée",
      category: ["unpatched"],
      status: "pass",
      severity: "info",
      detail: `macOS vérifie automatiquement les mises à jour${autoInstall ? " et installe automatiquement les mises à jour macOS" : ""}${critical ? " (correctifs critiques inclus)" : ""}.`,
      recommendation: autoInstall
        ? "Aucune action requise. Redémarrez régulièrement pour appliquer les mises à jour système."
        : "Envisagez d'activer l'installation automatique des mises à jour de sécurité dans Réglages Système > Général > Mise à jour de logiciels.",
    });
  } else if (hasConfig || /off/i.test(schedule.stdout)) {
    findings.push({
      id: "computer.updates.auto",
      title: "Mises à jour automatiques désactivées",
      category: ["unpatched"],
      status: "fail",
      severity: "medium",
      detail: "La vérification automatique des mises à jour macOS est désactivée : les correctifs de sécurité peuvent rester non installés.",
      recommendation: "Activez la mise à jour automatique de macOS dans Réglages Système > Général > Mise à jour de logiciels.",
    });
  } else {
    findings.push({
      id: "computer.updates.auto",
      title: "Configuration des mises à jour automatiques non lisible",
      category: ["unpatched"],
      status: "unknown",
      severity: "medium",
      detail: "Les préférences de mise à jour automatique de macOS n'ont pas pu être lues.",
      recommendation: "Vérifiez manuellement les réglages de mise à jour et exécutez « softwareupdate -l » pour voir les mises à jour en attente.",
    });
  }
  return findings;
}

async function checkGatekeeperAndSip(): Promise<Finding[]> {
  const findings: Finding[] = [];
  const gk = await runCommand("spctl", ["--status"], 3000);
  const gkOut = `${gk.stdout}\n${gk.stderr}`;
  if (/assessments enabled/i.test(gkOut)) {
    findings.push({
      id: "computer.gatekeeper",
      title: "Gatekeeper actif",
      category: ["supply_chain", "malware_ransomware"],
      status: "pass",
      severity: "info",
      detail: "Gatekeeper vérifie la signature et la notarisation des applications téléchargées.",
      recommendation: "Aucune action requise.",
    });
  } else if (/assessments disabled/i.test(gkOut)) {
    findings.push({
      id: "computer.gatekeeper",
      title: "Gatekeeper désactivé",
      category: ["supply_chain", "malware_ransomware"],
      status: "fail",
      severity: "high",
      detail: "Gatekeeper est désactivé : des applications non signées ou non notariées peuvent s'exécuter sans avertissement.",
      recommendation: "Réactivez Gatekeeper avec « sudo spctl --master-enable » et n'installez que des applications notariées.",
    });
  } else {
    findings.push({
      id: "computer.gatekeeper",
      title: "État de Gatekeeper non déterminé",
      category: ["supply_chain", "malware_ransomware"],
      status: "unknown",
      severity: "medium",
      detail: "La commande spctl --status n'a pas renvoyé d'état exploitable.",
      recommendation: "Vérifiez Gatekeeper dans Réglages Système > Confidentialité et sécurité.",
    });
  }

  const sip = await runCommand("csrutil", ["status"], 3000);
  const sipOut = `${sip.stdout}\n${sip.stderr}`;
  if (/System Integrity Protection status:\s*enabled/i.test(sipOut)) {
    findings.push({
      id: "computer.sip",
      title: "System Integrity Protection (SIP) actif",
      category: ["privilege_escalation", "malware_ransomware"],
      status: "pass",
      severity: "info",
      detail: "SIP protège les fichiers et zones système critiques contre les modifications, même par root.",
      recommendation: "Aucune action requise.",
    });
  } else if (/System Integrity Protection status:\s*disabled/i.test(sipOut)) {
    findings.push({
      id: "computer.sip",
      title: "System Integrity Protection (SIP) désactivé",
      category: ["privilege_escalation", "malware_ransomware"],
      status: "fail",
      severity: "high",
      detail: "SIP est désactivé : un logiciel malveillant disposant de droits root peut modifier les fichiers système protégés.",
      recommendation: "Réactivez SIP depuis le mode récupération (csrutil enable) sauf nécessité de développement temporaire.",
    });
  } else {
    findings.push({
      id: "computer.sip",
      title: "État de SIP non déterminé",
      category: ["privilege_escalation", "malware_ransomware"],
      status: "unknown",
      severity: "low",
      detail: "La commande csrutil status n'a pas renvoyé d'état exploitable.",
      recommendation: "Vérifiez SIP avec « csrutil status » dans le Terminal.",
    });
  }
  return findings;
}

async function checkEndpointProtection(): Promise<Finding> {
  const apps = await safeListDir("/Applications");
  const known = /(Defender|CrowdStrike|Falcon|SentinelOne|Sophos|Malwarebytes|ESET|Kaspersky|Norton|Bitdefender|Avast|AVG|Trend Micro|Carbon Black|Jamf Protect|Wazuh)/i;
  const found = unique(apps.filter((a) => known.test(a)));
  if (found.length > 0) {
    return {
      id: "computer.antivirus",
      title: "Solution de sécurité tierce détectée",
      category: ["malware_ransomware"],
      status: "pass",
      severity: "info",
      detail: `Application(s) de sécurité détectée(s) : ${found.map((f) => sanitizeText(f.replace(/\.app$/, ""), 40)).join(", ")}.`,
      recommendation: "Vérifiez que la protection en temps réel est active et que les définitions sont à jour.",
    };
  }
  return {
    id: "computer.antivirus",
    title: "Protection intégrée macOS (aucun EDR tiers détecté)",
    category: ["malware_ransomware"],
    status: "info",
    severity: "info",
    detail:
      "Aucun antivirus/EDR tiers courant n'a été trouvé dans /Applications. macOS intègre XProtect, Gatekeeper et le mode isolement, généralement suffisants pour un usage personnel, mais un EDR est recommandé en entreprise.",
    recommendation: "Assurez-vous que Gatekeeper et les mises à jour automatiques sont actifs ; un EDR peut être ajouté pour une protection avancée.",
  };
}

async function checkSecureBoot(): Promise<Finding> {
  const arch = process.arch === "arm64";
  const uname = await runCommand("uname", ["-m"], 2000);
  const isArm = arch || /arm64/i.test(uname.stdout);
  if (isArm) {
    return {
      id: "computer.secure_boot",
      title: "Démarrage sécurisé Apple Silicon actif",
      category: ["privilege_escalation", "supply_chain"],
      status: "pass",
      severity: "info",
      detail: "Sur Apple Silicon, la chaîne de démarrage est vérifiée matériellement (Secure Boot intégré) et macOS démarre avec une sécurité renforcée par défaut.",
      recommendation: "Aucune action requise. Ne réduisez pas le niveau de sécurité dans les réglages de démarrage.",
    };
  }
  const bridge = await runCommand("system_profiler", ["SPiBridgeDataType"], 6000);
  if (/Apple T2 Security Chip/i.test(bridge.stdout)) {
    return {
      id: "computer.secure_boot",
      title: "Mac Intel avec puce T2 (démarrage sécurisé à vérifier)",
      category: ["privilege_escalation", "supply_chain"],
      status: "unknown",
      severity: "low",
      detail: "Ce Mac dispose d'une puce T2 qui prend en charge le démarrage sécurisé, mais son niveau (Full/Medium/None) n'a pas pu être lu sans privilèges.",
      recommendation: "Vérifiez le niveau de démarrage sécurisé dans l'Utilitaire de démarrage (bputil -g ou Réglages de démarrage).",
    };
  }
  return {
    id: "computer.secure_boot",
    title: "Mac Intel sans Secure Boot matériel",
    category: ["privilege_escalation", "supply_chain"],
    status: "warn",
    severity: "low",
    detail: "Ce Mac Intel sans puce T2 ne dispose pas de Secure Boot matériel : la protection contre les bootkits repose sur SIP et le firmware.",
    recommendation: "Maintenez SIP et les mises à jour firmware actives ; envisagez du matériel plus récent pour les usages sensibles.",
  };
}

async function checkAutologin(): Promise<Finding> {
  const res = await runCommand("defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"], 3000);
  const out = `${res.stdout}\n${res.stderr}`;
  const enabled =
    res.ok &&
    res.stdout.trim().length > 0 &&
    !/does not exist|not found|Domain .* does not exist/i.test(out);
  if (enabled) {
    return {
      id: "computer.autologin",
      title: "Connexion automatique activée",
      category: ["physical_theft", "privilege_escalation"],
      status: "fail",
      severity: "medium",
      detail: "Le Mac est configuré pour ouvrir automatiquement une session utilisateur au démarrage, sans mot de passe.",
      recommendation: "Désactivez la connexion automatique dans Réglages Système > Utilisateurs et groupes > Options de connexion automatique.",
    };
  }
  return {
    id: "computer.autologin",
    title: "Aucune connexion automatique détectée",
    category: ["physical_theft", "privilege_escalation"],
    status: "pass",
    severity: "info",
    detail: "La connexion automatique au démarrage n'est pas activée.",
    recommendation: "Aucune action requise.",
  };
}

async function checkScreenLock(): Promise<Finding> {
  const status = await runCommand("sysadminctl", ["-screenLock", "status"], 4000);
  const out = `${status.stdout}\n${status.stderr}`;
  if (/screenLock is off/i.test(out)) {
    return {
      id: "computer.screen_lock",
      title: "Verrouillage automatique de l'écran désactivé",
      category: ["physical_theft", "data_theft"],
      status: "fail",
      severity: "medium",
      detail: "Le verrouillage automatique de l'écran est désactivé : un tiers peut accéder à la session après une période d'inactivité.",
      recommendation: "Activez le verrouillage dans Réglages Système > Écran verrouillé > Exiger un mot de passe après le début de l'économie d'écran, avec un délai de 5 minutes maximum.",
    };
  }
  const m = /screenLock delay is (\d+) minutes?/i.exec(out);
  if (m) {
    const minutes = Number(m[1]);
    if (minutes > 0 && minutes <= 10) {
      return {
        id: "computer.screen_lock",
        title: "Verrouillage automatique de l'écran actif",
        category: ["physical_theft", "data_theft"],
        status: "pass",
        severity: "info",
        detail: `L'écran se verrouille automatiquement après ${minutes} minute(s).`,
        recommendation: "Aucune action requise.",
      };
    }
    return {
      id: "computer.screen_lock",
      title: "Verrouillage automatique de l'écran trop tardif",
      category: ["physical_theft", "data_theft"],
      status: "warn",
      severity: "medium",
      detail: `Le verrouillage automatique intervient après ${minutes === 0 ? "une durée indéterminée" : `${minutes} minutes`} (recommandé : 10 minutes ou moins).`,
      recommendation: "Réduisez le délai de verrouillage à 5 minutes dans Réglages Système > Écran verrouillé.",
    };
  }
  // Fallback via preferences
  const ask = await runCommand("defaults", ["-currentHost", "read", "com.apple.screensaver", "askForPassword"], 3000);
  const delay = await runCommand("defaults", ["-currentHost", "read", "com.apple.screensaver", "askForPasswordDelay"], 3000);
  if (ask.ok && /1|true/.test(ask.stdout)) {
    const seconds = Number(firstLine(delay.stdout));
    if (Number.isFinite(seconds) && seconds <= 60) {
      return {
        id: "computer.screen_lock",
        title: "Verrouillage automatique de l'écran actif",
        category: ["physical_theft", "data_theft"],
        status: "pass",
        severity: "info",
        detail: "Le mot de passe est exigé rapidement après le début de l'économie d'écran.",
        recommendation: "Aucune action requise.",
      };
    }
  }
  return {
    id: "computer.screen_lock",
    title: "Verrouillage automatique de l'écran à vérifier",
    category: ["physical_theft", "data_theft"],
    status: "unknown",
    severity: "low",
    detail: "Le délai de verrouillage automatique de l'écran n'a pas pu être lu.",
    recommendation: "Vérifiez le réglage dans Réglages Système > Écran verrouillé et exigez un mot de passe après 5 minutes d'inactivité.",
  };
}

function parseLsof(stdout: string): ListeningPort[] {
  const out: ListeningPort[] = [];
  for (const line of stdout.split(/\r?\n/).slice(1)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 9) continue;
    const name = cols[cols.length - 1];
    const idx = name.lastIndexOf(":");
    if (idx <= 0) continue;
    const port = Number(name.slice(idx + 1));
    if (!Number.isFinite(port)) continue;
    let address = name.slice(0, idx);
    address = address.replace(/^\[|\]$/g, "");
    if (address === "*") address = "0.0.0.0";
    const loopback = isLoopbackAddress(address);
    out.push({ port, address, loopback, exposed: !loopback });
  }
  return out;
}

function parseNetstat(stdout: string): ListeningPort[] {
  const out: ListeningPort[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 6 || cols[0] !== "tcp4" && cols[0] !== "tcp6" && cols[0] !== "tcp") continue;
    if (!cols.includes("LISTEN")) continue;
    const local = cols[3];
    const idx = local.lastIndexOf(".");
    if (idx <= 0) continue;
    const port = Number(local.slice(idx + 1));
    if (!Number.isFinite(port)) continue;
    let address = local.slice(0, idx).replace(/^\[|\]$/g, "");
    if (address === "*") address = "0.0.0.0";
    const loopback = isLoopbackAddress(address);
    out.push({ port, address, loopback, exposed: !loopback });
  }
  return out;
}

async function collectPorts(): Promise<{ ports: ListeningPort[]; inspected: boolean; note?: string }> {
  const lsof = await runCommand("lsof", ["-nP", "-iTCP", "-sTCP:LISTEN"], 6000);
  if (lsof.ok && lsof.stdout.includes("COMMAND")) {
    return { ports: parseLsof(lsof.stdout), inspected: true };
  }
  const netstat = await runCommand("netstat", ["-anv", "-p", "tcp"], 5000);
  if (netstat.ok && netstat.stdout) {
    const ports = parseNetstat(netstat.stdout);
    if (ports.length > 0) return { ports, inspected: true };
    // netstat succeeded with no LISTEN sockets is still a valid observation.
    return { ports, inspected: true };
  }
  return { ports: [], inspected: false, note: "lsof et netstat indisponibles" };
}

async function checkSsh(ports: ListeningPort[]): Promise<Finding> {
  const content = (await safeReadText("/etc/ssh/sshd_config")) ?? "";
  const hasConfig = content.length > 0;
  let rootYes = false;
  let passwordNo = false;
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim();
    const m = /^(\S+)\s+(.+)$/.exec(line);
    if (!m) continue;
    const key = m[1].toLowerCase();
    const val = m[2].trim().toLowerCase();
    if (key === "permitrootlogin" && val === "yes") rootYes = true;
    if (key === "passwordauthentication" && val === "no") passwordNo = true;
  }
  const sshListening = ports.some((p) => p.port === 22);
  if (!sshListening) {
    return {
      id: "computer.ssh",
      title: "Accès SSH distant non actif",
      category: ["exposed_services"],
      status: "pass",
      severity: "info",
      detail: "Aucun port 22 en écoute : le partage SSH distant n'est pas activé (ou n'écoute pas sur TCP).",
      recommendation: "Aucune action requise. Si vous activez SSH plus tard, utilisez des clés et limitez les utilisateurs autorisés.",
    };
  }
  if (rootYes) {
    return {
      id: "computer.ssh",
      title: "Connexion SSH root autorisée",
      category: ["exposed_services", "privilege_escalation"],
      status: "fail",
      severity: "high",
      detail: "SSH écoute et PermitRootLogin yes est configuré.",
      recommendation: "Désactivez la connexion root SSH (PermitRootLogin no) et redémarrez le service.",
    };
  }
  if (!passwordNo && hasConfig) {
    return {
      id: "computer.ssh",
      title: "Partage SSH distant actif avec mot de passe",
      category: ["exposed_services", "phishing_credential"],
      status: "warn",
      severity: "medium",
      detail: "Le partage SSH distant est actif et l'authentification par mot de passe n'est pas désactivée dans sshd_config.",
      recommendation: "Désactivez le partage SSH s'il n'est pas nécessaire ; sinon utilisez uniquement des clés (PasswordAuthentication no) et activez le pare-feu.",
    };
  }
  return {
    id: "computer.ssh",
    title: "Partage SSH distant actif",
    category: ["exposed_services"],
    status: "info",
    severity: "info",
    detail: "Le port 22 est en écoute. Vérifiez que l'accès distant est réellement nécessaire et filtré par le pare-feu.",
    recommendation: "Désactivez « Connexion à distance » dans Réglages Système > Général > Partage si vous ne l'utilisez pas.",
  };
}

async function checkAccounts(): Promise<Finding[]> {
  const findings: Finding[] = [];
  const uidRes = await runCommand("dscl", [".", "-list", "/Users", "UniqueID"], 5000);
  if (uidRes.ok && uidRes.stdout) {
    const extraUid0 = uidRes.stdout
      .split(/\r?\n/)
      .map((l) => l.trim().split(/\s+/))
      .filter((parts) => parts.length >= 2 && parts[1] === "0" && parts[0] !== "root");
    if (extraUid0.length > 0) {
      findings.push({
        id: "computer.accounts.uid0",
        title: "Comptes supplémentaires avec UID 0",
        category: ["privilege_escalation"],
        status: "fail",
        severity: "critical",
        detail: `${extraUid0.length} compte(s) autre(s) que root possèdent l'UID 0 (privilèges root).`,
        recommendation: "Vérifiez ces comptes avec dscl et supprimez-les s'ils ne sont pas légitimes.",
      });
    } else {
      findings.push({
        id: "computer.accounts.uid0",
        title: "Seul root possède l'UID 0",
        category: ["privilege_escalation"],
        status: "pass",
        severity: "info",
        detail: "Aucun compte utilisateur supplémentaire ne dispose de l'UID 0.",
        recommendation: "Aucune action requise.",
      });
    }
  }

  const adminRes = await runCommand("dscl", [".", "-read", "/Groups/admin", "GroupMembership"], 4000);
  if (adminRes.ok) {
    const parts = adminRes.stdout.replace(/^GroupMembership:\s*/i, "").trim().split(/\s+/).filter(Boolean);
    if (parts.length > 4) {
      findings.push({
        id: "computer.accounts.admin_count",
        title: "Nombre élevé de comptes administrateur",
        category: ["privilege_escalation"],
        status: "warn",
        severity: "low",
        detail: `${parts.length} comptes appartiennent au groupe admin. Multiplier les administrateurs augmente la surface d'attaque.`,
        recommendation: "Limitez les comptes administrateur au strict nécessaire et utilisez un compte standard pour l'usage quotidien.",
      });
    }
  }

  // sudoers NOPASSWD when readable
  const files = ["/etc/sudoers", ...(await safeListDir("/etc/sudoers.d")).map((f) => `/etc/sudoers.d/${f}`)];
  let readable = false;
  let nopasswd = false;
  for (const file of files) {
    const content = await safeReadText(file);
    if (content === null) continue;
    readable = true;
    if (/^\s*(?!Default|#).*NOPASSWD\s*:/im.test(content)) nopasswd = true;
  }
  if (nopasswd) {
    findings.push({
      id: "computer.sudo",
      title: "Règles sudo NOPASSWD détectées",
      category: ["privilege_escalation"],
      status: "warn",
      severity: "high",
      detail: "La configuration sudo contient des règles autorisant l'élévation sans mot de passe.",
      recommendation: "Retirez les règles NOPASSWD non indispensables et limitez les commandes autorisées.",
    });
  } else if (!readable) {
    findings.push({
      id: "computer.sudo",
      title: "Configuration sudo non lisible sans privilèges",
      category: ["privilege_escalation"],
      status: "unknown",
      severity: "low",
      detail: "Les fichiers sudoers ne sont pas lisibles avec les droits courants : les règles NOPASSWD n'ont pas pu être vérifiées.",
      recommendation: "Contrôlez manuellement avec « sudo -l » et « sudo grep -R NOPASSWD /etc/sudoers /etc/sudoers.d ».",
    });
  } else {
    findings.push({
      id: "computer.sudo",
      title: "Aucune règle sudo NOPASSWD détectée",
      category: ["privilege_escalation"],
      status: "pass",
      severity: "info",
      detail: "Les fichiers sudoers lisibles n'autorisent pas l'élévation sans mot de passe.",
      recommendation: "Aucune action requise.",
    });
  }
  return findings;
}

async function checkWifi(): Promise<{ finding: Finding; facts: Record<string, unknown> }> {
  const hw = await runCommand("networksetup", ["-listallhardwareports"], 4000);
  if (!hw.ok) {
    return {
      facts: { activeConnection: false, security: null },
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi à vérifier manuellement",
        category: ["mitm_wifi"],
        status: "unknown",
        severity: "low",
        detail: "L'inventaire des interfaces réseau n'a pas pu être lu.",
        recommendation: "Vérifiez que votre Wi-Fi domestique utilise WPA2-AES ou WPA3 et évitez les réseaux ouverts sans VPN.",
      },
    };
  }
  const blocks = hw.stdout.split(/\r?\n\r?\n/);
  let wifiDevice: string | null = null;
  for (const block of blocks) {
    if (/Hardware Port:\s*Wi-?Fi/i.test(block)) {
      const m = /Device:\s*(\S+)/i.exec(block);
      if (m) wifiDevice = m[1];
    }
  }
  if (!wifiDevice) {
    return {
      facts: { activeConnection: false, security: null },
      finding: {
        id: "computer.wifi",
        title: "Aucune interface Wi-Fi détectée",
        category: ["mitm_wifi"],
        status: "pass",
        severity: "info",
        detail: "Ce Mac ne dispose pas d'interface Wi-Fi détectée.",
        recommendation: "Aucune action requise.",
      },
    };
  }
  const net = await runCommand("networksetup", ["-getairportnetwork", wifiDevice], 4000);
  if (/not associated/i.test(net.stdout) || /not a Wi-Fi interface/i.test(`${net.stdout} ${net.stderr}`)) {
    return {
      facts: { activeConnection: false, security: null },
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi non connecté",
        category: ["mitm_wifi"],
        status: "pass",
        severity: "info",
        detail: "L'interface Wi-Fi n'est associée à aucun réseau (connexion filaire ou Wi-Fi inactif).",
        recommendation: "Aucune action requise. Si vous utilisez le Wi-Fi, privilégiez WPA3 ou WPA2.",
      },
    };
  }
  // Airport tool may expose the link security without admin rights on some macOS versions.
  const airportBin = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport";
  let auth: string | null = null;
  if (await pathExists(airportBin)) {
    const air = await runCommand(airportBin, ["-I"], 4000);
    const m = /link auth:\s*(\S+)/i.exec(air.stdout);
    if (m) auth = m[1].toLowerCase();
  }
  const facts = { activeConnection: true, security: auth ?? "inconnue" };
  if (!auth) {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Sécurité du Wi-Fi actif non déterminée",
        category: ["mitm_wifi"],
        status: "unknown",
        severity: "low",
        detail: "Une connexion Wi-Fi est active mais le protocole de sécurité n'a pas pu être lu sans privilèges.",
        recommendation: "Vérifiez que le réseau Wi-Fi utilise WPA2-AES ou WPA3 dans les réglages du routeur.",
      },
    };
  }
  if (auth === "none" || auth === "open") {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi actif sur un réseau ouvert",
        category: ["mitm_wifi"],
        status: "fail",
        severity: "high",
        detail: "La connexion Wi-Fi active ne chiffre pas le trafic : un tiers sur le réseau peut intercepter ou modifier les données.",
        recommendation: "Évitez ce réseau ou utilisez un VPN de confiance ; privilégiez WPA2/WPA3.",
      },
    };
  }
  if (auth.includes("wep")) {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi actif avec chiffrement WEP obsolète",
        category: ["mitm_wifi"],
        status: "fail",
        severity: "high",
        detail: "Le réseau Wi-Fi actif utilise WEP, cassable facilement.",
        recommendation: "Configurez le routeur en WPA2-AES ou WPA3.",
      },
    };
  }
  if (auth.startsWith("wpa") && !auth.includes("2") && !auth.includes("3")) {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi actif avec WPA de première génération",
        category: ["mitm_wifi"],
        status: "warn",
        severity: "medium",
        detail: "Le réseau Wi-Fi actif utilise WPA v1, qui présente des faiblesses connues.",
        recommendation: "Passez le routeur en WPA2-AES ou WPA3.",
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
      detail: `La connexion Wi-Fi active utilise une sécurité de type ${sanitizeText(auth, 30)}.`,
      recommendation: "Aucune action requise.",
    },
  };
}

async function checkBackups(): Promise<Finding> {
  const dest = await runCommand("tmutil", ["destinationinfo"], 6000);
  const out = `${dest.stdout}\n${dest.stderr}`;
  if (/No destinations configured/i.test(out) || (!/Name\s*:/i.test(out) && !/Kind\s*:/i.test(out))) {
    return buildBackupManualFinding("macOS");
  }
  const latest = await runCommand("tmutil", ["latestbackup"], 6000);
  const backupPath = firstLine(latest.stdout);
  let ageDays: number | null = null;
  if (latest.ok && backupPath) {
    const base = backupPath.split("/").filter(Boolean).pop() ?? "";
    const m = /(\d{4})-(\d{2})-(\d{2})-(\d{2})(\d{2})(\d{2})/.exec(base);
    if (m) {
      const date = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6]));
      if (!Number.isNaN(date.getTime())) ageDays = Math.floor((Date.now() - date.getTime()) / 86_400_000);
    }
  }
  if (ageDays !== null && ageDays > 14) {
    return {
      id: "computer.backups",
      title: "Dernière sauvegarde Time Machine ancienne",
      category: ["malware_ransomware"],
      status: "warn",
      severity: "medium",
      detail: `Une destination Time Machine est configurée mais la dernière sauvegarde date d'environ ${ageDays} jours.`,
      recommendation: "Vérifiez que le disque de sauvegarde Time Machine est connecté et que les sauvegardes automatiques sont activées.",
    };
  }
  return {
    id: "computer.backups",
    title: "Sauvegarde Time Machine configurée",
    category: ["malware_ransomware"],
    status: "info",
    severity: "info",
    detail:
      ageDays !== null
        ? `Une destination Time Machine est configurée et la dernière sauvegarde date d'environ ${ageDays} jour(s). La restaurabilité n'est pas vérifiée.`
        : "Une destination Time Machine est configurée, mais la date de la dernière sauvegarde n'a pas pu être lue (accès complet au disque requis).",
    recommendation: "Testez une restauration, conservez une copie hors ligne et vérifiez que les sauvegardes automatiques sont actives.",
  };
}

export async function scanComputerMacos(opts: ComputerScanOptions = {}): Promise<{
  findings: Finding[];
  facts: Record<string, unknown>;
}> {
  const progress = opts.onProgress ?? (() => {});
  const findings: Finding[] = [];
  const swVers = await runCommand("sw_vers", ["-productVersion"], 2500);
  const productVersion = firstLine(swVers.stdout) || null;

  progress("Analyse des ports en écoute…");
  const { ports, inspected, note } = await collectPorts();
  const portResult = buildListeningPortFindings(ports, { platform: "macos", canInspect: inspected, note });
  findings.push(...portResult.findings);

  progress("Vérification de FileVault, du pare-feu et des protections système…");
  findings.push(await checkFileVault());
  findings.push(await checkFirewall());
  findings.push(...(await checkUpdates()));
  findings.push(...(await checkGatekeeperAndSip()));
  findings.push(await checkEndpointProtection());
  findings.push(await checkSecureBoot());

  progress("Vérification du verrouillage, des comptes et des accès distants…");
  findings.push(await checkAutologin());
  findings.push(await checkScreenLock());
  findings.push(await checkSsh(ports));
  findings.push(...(await checkAccounts()));

  progress("Vérification du Wi-Fi et des sauvegardes…");
  const wifi = await checkWifi();
  findings.push(wifi.finding);
  findings.push(await checkBackups());
  findings.push(buildSocialEngineeringFinding());
  findings.push(buildSupplyChainManualFinding("macOS"));

  return {
    findings,
    facts: {
      os: {
        family: "macos",
        prettyName: `macOS ${productVersion ?? ""}`.trim(),
        version: productVersion,
        arch: process.arch,
      },
      container: false,
      network: portResult.facts,
      wifi: wifi.facts,
    },
  };
}
