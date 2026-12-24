import type { Finding } from "../types.ts";
import { sanitizeText } from "../util.ts";
import { runCommand, runPowerShell, runPowerShellJson } from "../system.ts";
import {
  buildBackupManualFinding,
  buildListeningPortFindings,
  buildSocialEngineeringFinding,
  buildSupplyChainManualFinding,
  isLoopbackAddress,
  type ComputerScanOptions,
  type ListeningPort,
} from "./computer-common.ts";

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) return value;
  return value === null || value === undefined ? [] : [value];
}

async function checkFirewall(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$p = @(Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled); @{ profiles = $p } | ConvertTo-Json -Compress -Depth 4",
    10000,
  );
  const profiles = asArray(data?.profiles)
    .map(asRecord)
    .filter((p): p is Record<string, unknown> => p !== null)
    .map((p) => ({ name: String(p.Name ?? "Profil"), enabled: Boolean(p.Enabled) }));
  if (profiles.length === 0) {
    const res = await runCommand("netsh", ["advfirewall", "show", "allprofiles", "state"], 6000);
    if (res.ok || res.stdout) {
      const states = [...res.stdout.matchAll(/State\s+(\w+)/gi)].map((m) => m[1].toLowerCase());
      if (states.length > 0) {
        const on = states.every((s) => s === "on");
        if (on) {
          return {
            id: "computer.firewall",
            title: "Pare-feu Windows actif",
            category: ["exposed_services"],
            status: "pass",
            severity: "info",
            detail: "Tous les profils de pare-feu Windows sont actifs.",
            recommendation: "Aucune action requise.",
          };
        }
        return {
          id: "computer.firewall",
          title: "Pare-feu Windows partiellement ou totalement désactivé",
          category: ["exposed_services"],
          status: "fail",
          severity: "medium",
          detail: "Au moins un profil de pare-feu Windows (Domaine, Privé ou Public) est désactivé.",
          recommendation: "Activez tous les profils de pare-feu dans Sécurité Windows > Pare-feu et protection réseau.",
        };
      }
    }
    return {
      id: "computer.firewall",
      title: "État du pare-feu Windows non déterminé",
      category: ["exposed_services"],
      status: "unknown",
      severity: "medium",
      detail: "Les profils de pare-feu Windows n'ont pas pu être lus.",
      recommendation: "Vérifiez l'état du pare-feu dans Sécurité Windows > Pare-feu et protection réseau.",
    };
  }
  const disabled = profiles.filter((p) => !p.enabled);
  if (disabled.length > 0) {
    return {
      id: "computer.firewall",
      title: "Pare-feu Windows désactivé sur au moins un profil",
      category: ["exposed_services"],
      status: "fail",
      severity: disabled.some((p) => /public/i.test(p.name)) ? "high" : "medium",
      detail: `Profil(s) de pare-feu désactivé(s) : ${disabled.map((p) => p.name).join(", ")}. Les services en écoute peuvent être exposés sur ces réseaux.`,
      recommendation: "Activez le pare-feu sur tous les profils (Public, Privé, Domaine) dans Sécurité Windows.",
      evidence: disabled.map((p) => p.name).join(", "),
    };
  }
  return {
    id: "computer.firewall",
    title: "Pare-feu Windows actif",
    category: ["exposed_services"],
    status: "pass",
    severity: "info",
    detail: `Tous les profils de pare-feu sont actifs (${profiles.map((p) => p.name).join(", ")}).`,
    recommendation: "Aucune action requise.",
  };
}

async function checkDiskEncryption(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$v=$null; try { $v = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop | Select-Object VolumeStatus, ProtectionStatus, EncryptionPercentage } catch {}; @{ volume = $v } | ConvertTo-Json -Compress -Depth 4",
    12000,
  );
  const vol = asRecord(data?.volume);
  if (vol) {
    const protection = String(vol.ProtectionStatus ?? "");
    const status = String(vol.VolumeStatus ?? "");
    const pct = Number(vol.EncryptionPercentage ?? 0);
    if (/^on$/i.test(protection) || /fullyencrypted/i.test(status.replace(/\s+/g, ""))) {
      return {
        id: "computer.disk_encryption",
        title: "Chiffrement BitLocker actif",
        category: ["physical_theft", "data_theft"],
        status: "pass",
        severity: "info",
        detail: `BitLocker protège le lecteur système (protection ${protection || "active"}${Number.isFinite(pct) ? `, ${pct}% chiffré` : ""}).`,
        recommendation: "Aucune action requise. Sauvegardez la clé de récupération BitLocker dans un endroit sûr.",
      };
    }
    return {
      id: "computer.disk_encryption",
      title: "Chiffrement BitLocker désactivé ou incomplet",
      category: ["physical_theft", "data_theft"],
      status: "fail",
      severity: "high",
      detail: `BitLocker n'est pas entièrement actif sur le lecteur système (protection : ${sanitizeText(protection || "inconnue", 40)}, statut : ${sanitizeText(status || "inconnu", 40)}${Number.isFinite(pct) ? `, ${pct}%` : ""}). En cas de vol, le disque peut être lu.`,
      recommendation:
        "Activez le chiffrement de l'appareil ou BitLocker dans Paramètres > Confidentialité et sécurité > Chiffrement de l'appareil, puis sauvegardez la clé de récupération.",
    };
  }
  const mbde = await runCommand("manage-bde", ["-status", "C:"], 8000);
  const out = `${mbde.stdout}\n${mbde.stderr}`;
  if (/Protection On/i.test(out)) {
    return {
      id: "computer.disk_encryption",
      title: "Chiffrement BitLocker actif",
      category: ["physical_theft", "data_theft"],
      status: "pass",
      severity: "info",
      detail: "BitLocker est activé sur le lecteur C:.",
      recommendation: "Aucune action requise. Sauvegardez la clé de récupération BitLocker.",
    };
  }
  if (/Protection Off/i.test(out)) {
    return {
      id: "computer.disk_encryption",
      title: "Chiffrement BitLocker désactivé",
      category: ["physical_theft", "data_theft"],
      status: "fail",
      severity: "high",
      detail: "BitLocker est désactivé sur le lecteur C:.",
      recommendation: "Activez BitLocker ou le chiffrement de l'appareil dans les paramètres Windows et conservez la clé de récupération.",
    };
  }
  return {
    id: "computer.disk_encryption",
    title: "État du chiffrement du disque non déterminé",
    category: ["physical_theft", "data_theft"],
    status: "unknown",
    severity: "medium",
    detail: "L'état de BitLocker n'a pas pu être lu avec les droits courants (souvent réservé aux administrateurs).",
    recommendation: "Vérifiez le chiffrement dans Paramètres > Confidentialité et sécurité > Chiffrement de l'appareil, ou exécutez « manage-bde -status » en administrateur.",
  };
}

async function checkUpdates(): Promise<Finding[]> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$au=$null; try { $au = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update' -ErrorAction Stop).AUOptions } catch {}; " +
      "$svc=@(); try { $svc = @(Get-Service wuauserv, UsoSvc, BITS -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType) } catch {}; " +
      "$reboot1 = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'; " +
      "$reboot2 = Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending'; " +
      "$hf=$null; try { $h = Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 1; if ($h) { $hf = @{ id = $h.HotFixID; date = $(if ($h.InstalledOn) { $h.InstalledOn.ToString('yyyy-MM-dd') } else { $null }) } } } catch {}; " +
      "@{ auOptions = $au; services = $svc; rebootRequired = ($reboot1 -or $reboot2); hotfix = $hf } | ConvertTo-Json -Compress -Depth 5",
    15000,
  );
  const findings: Finding[] = [];
  const auOptions = Number(data?.auOptions ?? NaN);
  const services = asArray(data?.services)
    .map(asRecord)
    .filter((s): s is Record<string, unknown> => s !== null);
  const wuauserv = services.find((s) => String(s.Name).toLowerCase() === "wuauserv");
  const startType = String(wuauserv?.StartType ?? "");
  const status = String(wuauserv?.Status ?? "");
  const disabled = /disabled/i.test(startType);

  if (disabled) {
    findings.push({
      id: "computer.updates.auto",
      title: "Service Windows Update désactivé",
      category: ["unpatched"],
      status: "fail",
      severity: "high",
      detail: "Le service Windows Update (wuauserv) est désactivé : le système ne reçoit plus automatiquement les correctifs de sécurité.",
      recommendation: "Réactivez le service Windows Update (StartType automatique ou manuel) et vérifiez les stratégies de groupe qui le désactivent.",
    });
  } else if (auOptions === 2) {
    findings.push({
      id: "computer.updates.auto",
      title: "Mises à jour Windows en mode « télécharger sans installer »",
      category: ["unpatched"],
      status: "warn",
      severity: "medium",
      detail: "Windows Update est configuré pour notifier/télécharger sans installer automatiquement les mises à jour. Les correctifs peuvent s'accumuler.",
      recommendation: "Rétablissez l'installation automatique des mises à jour dans Paramètres > Windows Update > Options avancées.",
    });
  } else if (wuauserv || auOptions === 3 || auOptions === 4) {
    findings.push({
      id: "computer.updates.auto",
      title: "Mises à jour Windows automatiques actives",
      category: ["unpatched"],
      status: "pass",
      severity: "info",
      detail: `Le service Windows Update est présent${status ? ` (état : ${sanitizeText(status, 20)})` : ""}${auOptions === 4 ? " et configuré pour installer automatiquement les mises à jour" : ""}.`,
      recommendation: "Aucune action requise. Redémarrez régulièrement pour appliquer les correctifs.",
    });
  } else {
    findings.push({
      id: "computer.updates.auto",
      title: "Configuration des mises à jour Windows non déterminée",
      category: ["unpatched"],
      status: "unknown",
      severity: "medium",
      detail: "Les paramètres de Windows Update n'ont pas pu être lus.",
      recommendation: "Vérifiez les mises à jour dans Paramètres > Windows Update et installez les correctifs en attente.",
    });
  }

  if (data?.rebootRequired === true) {
    findings.push({
      id: "computer.updates.pending",
      title: "Redémarrage requis pour finaliser des mises à jour",
      category: ["unpatched"],
      status: "warn",
      severity: "medium",
      detail: "Windows signale des mises à jour en attente de redémarrage. Les correctifs déjà téléchargés ne sont pas encore appliqués.",
      recommendation: "Redémarrez l'ordinateur dès que possible pour terminer l'installation des mises à jour.",
    });
  } else {
    findings.push({
      id: "computer.updates.pending",
      title: "Aucun redémarrage de mise à jour en attente signalé",
      category: ["unpatched"],
      status: "pass",
      severity: "info",
      detail:
        "Aucun marqueur de redémarrage Windows Update n'a été détecté. Les mises à jour disponibles doivent tout de même être vérifiées dans Windows Update.",
      recommendation: "Aucune action requise.",
    });
  }
  return findings;
}

async function checkEndpointProtection(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$def=$null; try { $d = Get-MpComputerStatus -ErrorAction Stop; $def = @{ antivirus = $d.AntivirusEnabled; realtime = $d.RealTimeProtectionEnabled; sigAge = $d.AntivirusSignatureAge; tamper = $d.IsTamperProtected } } catch {}; " +
      "$av=@(); try { $av = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object { @{ name = $_.displayName; state = $_.productState } }) } catch {}; " +
      "@{ defender = $def; products = $av } | ConvertTo-Json -Compress -Depth 5",
    15000,
  );
  const defender = asRecord(data?.defender);
  const products = asArray(data?.products)
    .map(asRecord)
    .filter((p): p is Record<string, unknown> => p !== null)
    .map((p) => ({
      name: sanitizeText(p.name, 60),
      state: Number(p.state ?? 0),
    }));
  if (!data && products.length === 0) {
    return {
      id: "computer.antivirus",
      title: "État de l'antivirus Windows non déterminé",
      category: ["malware_ransomware"],
      status: "unknown",
      severity: "medium",
      detail: "Les informations sur Microsoft Defender et les antivirus enregistrés n'ont pas pu être lues.",
      recommendation: "Ouvrez Sécurité Windows > Protection contre les virus et menaces et vérifiez que la protection en temps réel est active.",
    };
  }
  if (defender) {
    const avOn = defender.antivirus !== false;
    const rtOn = defender.realtime === true;
    const sigAge = Number(defender.sigAge ?? NaN);
    if (!avOn || !rtOn) {
      return {
        id: "computer.antivirus",
        title: "Protection Microsoft Defender désactivée",
        category: ["malware_ransomware"],
        status: "fail",
        severity: "high",
        detail: `Microsoft Defender est présent mais ${!avOn ? "l'antivirus est désactivé" : "la protection en temps réel est désactivée"}.`,
        recommendation: "Réactivez la protection en temps réel dans Sécurité Windows > Protection contre les virus et menaces, et retirez toute exclusion ou stratégie qui la désactive.",
      };
    }
    if (Number.isFinite(sigAge) && sigAge > 7) {
      return {
        id: "computer.antivirus",
        title: "Signatures Microsoft Defender anciennes",
        category: ["malware_ransomware"],
        status: "warn",
        severity: "medium",
        detail: `Les signatures antivirus Microsoft Defender datent d'environ ${sigAge} jours (recommandé : moins de 7 jours).`,
        recommendation: "Lancez une mise à jour des définitions dans Sécurité Windows > Protection contre les virus et menaces > Mises à jour.",
      };
    }
    return {
      id: "computer.antivirus",
      title: "Microsoft Defender actif",
      category: ["malware_ransomware"],
      status: "pass",
      severity: "info",
      detail: `Microsoft Defender protège l'appareil (antivirus actif, protection en temps réel active${Number.isFinite(sigAge) ? `, signatures âgées de ${sigAge} jour(s)` : ""}).`,
      recommendation: "Aucune action requise. Vérifiez que les mises à jour des définitions sont automatiques.",
    };
  }
  const enabledThirdParty = products.filter((p) => (p.state & 0x1000) !== 0);
  if (enabledThirdParty.length > 0) {
    return {
      id: "computer.antivirus",
      title: "Antivirus tiers actif",
      category: ["malware_ransomware"],
      status: "pass",
      severity: "info",
      detail: `Solution(s) de sécurité active(s) : ${enabledThirdParty.map((p) => p.name).join(", ")}.`,
      recommendation: "Vérifiez que la protection en temps réel et les signatures sont à jour.",
    };
  }
  return {
    id: "computer.antivirus",
    title: "Aucune protection antivirus active détectée",
    category: ["malware_ransomware"],
    status: "fail",
    severity: "high",
    detail: "Aucun antivirus activé n'a été trouvé via le Centre de sécurité Windows ni Microsoft Defender.",
    recommendation: "Activez Microsoft Defender ou installez une solution antivirus reconnue et assurez-vous que la protection en temps réel est active.",
  };
}

async function checkSecureBoot(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$confirm=$null; $note=$null; try { $confirm = Confirm-SecureBootUEFI -ErrorAction Stop } catch { $note = $_.Exception.Message }; " +
      "$reg=$null; try { $reg = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State' -ErrorAction Stop).UEFISecureBootEnabled } catch {}; " +
      "$bios=$null; try { $bios = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).BootupState } catch {}; " +
      "@{ confirm = $confirm; reg = $reg; note = $note; bios = $bios } | ConvertTo-Json -Compress",
    10000,
  );
  if (data?.confirm === true || data?.reg === 1) {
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
  if (data?.confirm === false || data?.reg === 0) {
    return {
      id: "computer.secure_boot",
      title: "Secure Boot désactivé",
      category: ["privilege_escalation", "supply_chain"],
      status: "fail",
      severity: "medium",
      detail: "Le système est en UEFI mais Secure Boot est désactivé : un bootkit ou un média piégé peut compromettre l'amorçage.",
      recommendation: "Activez Secure Boot dans le firmware UEFI (souvent requis par Windows 11) après avoir vérifié la compatibilité matérielle.",
    };
  }
  const note = String(data?.note ?? "");
  if (/not supported|n'est pas pris en charge|unsupported/i.test(note)) {
    return {
      id: "computer.secure_boot",
      title: "Secure Boot non pris en charge (BIOS hérité)",
      category: ["privilege_escalation", "supply_chain"],
      status: "warn",
      severity: "low",
      detail: "Le système démarre en mode BIOS hérité ou Secure Boot n'est pas pris en charge par la plateforme.",
      recommendation: "Si possible, passez le firmware en UEFI et activez Secure Boot ; sinon maintenez les mises à jour firmware à jour.",
    };
  }
  return {
    id: "computer.secure_boot",
    title: "État de Secure Boot non déterminé",
    category: ["privilege_escalation", "supply_chain"],
    status: "unknown",
    severity: "low",
    detail: "L'état de Secure Boot n'a pas pu être lu (droits insuffisants ou environnement particulier).",
    recommendation: "Vérifiez Secure Boot dans l'application Sécurité Windows > Sécurité de l'appareil > Sécurité au démarrage.",
  };
}

async function checkAutologin(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$w=$null; try { $w = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -ErrorAction Stop } catch {}; " +
      "if ($w) { @{ auto = [string]$w.AutoAdminLogon; hasPassword = [bool]($w.DefaultPassword) } } else { @{ error = $true } } | ConvertTo-Json -Compress",
    7000,
  );
  if (!data || data.error) {
    return {
      id: "computer.autologin",
      title: "Configuration de connexion automatique non vérifiée",
      category: ["physical_theft", "privilege_escalation"],
      status: "unknown",
      severity: "low",
      detail: "La clé de registre Winlogon n'a pas pu être lue.",
      recommendation: "Vérifiez que la connexion automatique est désactivée dans les paramètres de compte (netplwiz).",
    };
  }
  if (data.hasPassword === true) {
    return {
      id: "computer.autologin",
      title: "Mot de passe de connexion automatique stocké dans Winlogon",
      category: ["physical_theft", "privilege_escalation", "data_theft"],
      status: "fail",
      severity: "high",
      detail: "Un mot de passe par défaut est stocké dans la clé Winlogon (DefaultPassword), lisible par un administrateur local et parfois par des outils d'extraction de secrets.",
      recommendation: "Désactivez la connexion automatique et supprimez la valeur DefaultPassword de la clé Winlogon, puis changez le mot de passe du compte concerné.",
    };
  }
  if (String(data.auto) === "1") {
    return {
      id: "computer.autologin",
      title: "Connexion automatique activée",
      category: ["physical_theft", "privilege_escalation"],
      status: "fail",
      severity: "medium",
      detail: "AutoAdminLogon est activé : une session s'ouvre automatiquement au démarrage sans mot de passe.",
      recommendation: "Désactivez la connexion automatique via netplwiz ou les paramètres de compte, et exigez un mot de passe au démarrage.",
    };
  }
  return {
    id: "computer.autologin",
    title: "Aucune connexion automatique détectée",
    category: ["physical_theft", "privilege_escalation"],
    status: "pass",
    severity: "info",
    detail: "La connexion automatique n'est pas activée et aucun mot de passe par défaut Winlogon n'est stocké.",
    recommendation: "Aucune action requise.",
  };
}

async function checkScreenLock(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$d=$null; try { $d = Get-ItemProperty 'HKCU:\\Control Panel\\Desktop' -ErrorAction Stop } catch {}; " +
      "$p=$null; try { $p = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name InactivityTimeoutSecs -ErrorAction Stop).InactivityTimeoutSecs } catch {}; " +
      "@{ active = $d.ScreenSaveActive; secure = $d.ScreenSaverIsSecure; timeout = $d.ScreenSaveTimeOut; inactivity = $p } | ConvertTo-Json -Compress",
    7000,
  );
  if (!data) {
    return {
      id: "computer.screen_lock",
      title: "Verrouillage automatique de l'écran à vérifier",
      category: ["physical_theft", "data_theft"],
      status: "unknown",
      severity: "low",
      detail: "Les paramètres d'écran de veille et de verrouillage n'ont pas pu être lus.",
      recommendation: "Activez le verrouillage automatique après 10 minutes au maximum dans Paramètres > Comptes > Options de connexion > Verrouillage dynamique, et exigez une connexion à la reprise.",
    };
  }
  const active = String(data.active ?? "0") === "1";
  const secure = String(data.secure ?? "0") === "1";
  const timeout = Number(data.timeout ?? 0);
  const inactivity = Number(data.inactivity ?? 0);
  const inactivityOk = Number.isFinite(inactivity) && inactivity > 0 && inactivity <= 900;
  const saverOk = active && secure && Number.isFinite(timeout) && timeout > 0 && timeout <= 900;
  if (inactivityOk || saverOk) {
    const minutes = inactivityOk ? Math.round(inactivity / 60) : Math.round(timeout / 60);
    return {
      id: "computer.screen_lock",
      title: "Verrouillage automatique de la session configuré",
      category: ["physical_theft", "data_theft"],
      status: "pass",
      severity: "info",
      detail: `Un verrouillage automatique est configuré (environ ${minutes} minute(s)).`,
      recommendation: "Aucune action requise.",
    };
  }
  return {
    id: "computer.screen_lock",
    title: "Verrouillage automatique de la session absent ou trop long",
    category: ["physical_theft", "data_theft"],
    status: "warn",
    severity: "medium",
    detail: "Aucun écran de veille sécurisé ni limite d'inactivité ≤ 15 minutes n'a été détecté. Un tiers peut accéder à la session laissée ouverte.",
    recommendation: "Activez l'écran de veille avec mot de passe ou la limite d'inactivité (≤ 10 minutes) dans Paramètres > Comptes > Options de connexion, et verrouillez avec Windows+L en quittant le poste.",
  };
}

function parseNetstatWindows(stdout: string): ListeningPort[] {
  const ports: ListeningPort[] = [];
  for (const line of stdout.split(/\r?\n/)) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 4 || !/^TCP/i.test(cols[0])) continue;
    if (!/LISTENING/i.test(cols[3])) continue;
    const local = cols[1];
    const idx = local.lastIndexOf(":");
    if (idx <= 0) continue;
    const port = Number(local.slice(idx + 1));
    if (!Number.isFinite(port)) continue;
    let address = local.slice(0, idx).replace(/^\[|\]$/g, "");
    if (address === "0.0.0.0" || address === "::") address = "0.0.0.0";
    const loopback = isLoopbackAddress(address);
    ports.push({ port, address, loopback, exposed: !loopback });
  }
  return ports;
}

async function checkNetwork(): Promise<{ findings: Finding[]; facts: Record<string, unknown> }> {
  const findings: Finding[] = [];
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$ports=@(); try { $ports = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress, LocalPort) } catch {}; " +
      "$rdpDeny=$null; try { $rdpDeny = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -ErrorAction Stop).fDenyTSConnections } catch {}; " +
      "$nla=$null; try { $nla = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -ErrorAction Stop).UserAuthentication } catch {}; " +
      "$smb=$null; try { $s = Get-SmbServerConfiguration -ErrorAction Stop; $smb = @{ smb1 = $s.EnableSMB1Protocol; signing = $s.EnableSecuritySignature; requireSigning = $s.RequireSecuritySignature } } catch {}; " +
      "@{ ports = $ports; rdpDeny = $rdpDeny; nla = $nla; smb = $smb } | ConvertTo-Json -Compress -Depth 5",
    12000,
  );

  let ports: ListeningPort[] = [];
  let inspected = false;
  let note: string | undefined;
  if (data) {
    for (const p of asArray(data.ports)) {
      const rec = asRecord(p);
      if (!rec) continue;
      const address = String(rec.LocalAddress ?? "");
      const port = Number(rec.LocalPort ?? NaN);
      if (!Number.isFinite(port)) continue;
      const loopback = isLoopbackAddress(address);
      ports.push({ port, address, loopback, exposed: !loopback });
    }
    inspected = true;
  } else {
    const ns = await runCommand("netstat", ["-ano", "-p", "tcp"], 8000);
    if (ns.ok || ns.stdout) {
      ports = parseNetstatWindows(ns.stdout);
      inspected = true;
    } else {
      note = "Get-NetTCPConnection et netstat indisponibles";
    }
  }
  const portResult = buildListeningPortFindings(ports, { platform: "windows", canInspect: inspected, note });
  findings.push(...portResult.findings);

  const rdpListen = ports.some((p) => p.port === 3389);
  const rdpDeny = data?.rdpDeny === 1 || data?.rdpDeny === "1";
  const rdpEnabled = data?.rdpDeny !== undefined && data?.rdpDeny !== null ? !rdpDeny : rdpListen;
  if (rdpEnabled) {
    const nlaOn = data?.nla === 1 || data?.nla === "1";
    if (!nlaOn) {
      findings.push({
        id: "computer.rdp",
        title: "Bureau à distance (RDP) activé sans Network Level Authentication",
        category: ["exposed_services", "phishing_credential"],
        status: "fail",
        severity: "high",
        detail: "Le Bureau à distance est activé et Network Level Authentication (NLA) n'est pas exigé : la surface d'attaque par force brute ou fuite d'identifiants est plus large.",
        recommendation: "Désactivez le Bureau à distance s'il n'est pas utilisé ; sinon exigez NLA, utilisez un VPN/MFA et des mots de passe forts avec verrouillage de compte.",
      });
    } else {
      findings.push({
        id: "computer.rdp",
        title: "Bureau à distance (RDP) activé",
        category: ["exposed_services"],
        status: "warn",
        severity: "low",
        detail: "Le Bureau à distance est activé avec NLA. Il reste une cible privilégiée pour les attaques par force brute ou vol d'identifiants.",
        recommendation: "Limitez RDP au réseau local/VPN, activez le verrouillage de compte et la MFA, et fermez le port 3389 sur Internet.",
      });
    }
  } else if (data?.rdpDeny !== undefined && data?.rdpDeny !== null) {
    findings.push({
      id: "computer.rdp",
      title: "Bureau à distance (RDP) désactivé",
      category: ["exposed_services"],
      status: "pass",
      severity: "info",
      detail: "Le Bureau à distance Windows est désactivé.",
      recommendation: "Aucune action requise.",
    });
  }

  const smb = asRecord(data?.smb);
  if (smb) {
    const smb1 = smb.smb1 === true || smb.smb1 === "True";
    const requireSigning = smb.requireSigning === true || smb.requireSigning === "True";
    const signing = smb.signing === true || smb.signing === "True";
    if (smb1) {
      findings.push({
        id: "computer.smb",
        title: "SMBv1 activé",
        category: ["exposed_services", "data_theft", "malware_ransomware"],
        status: "fail",
        severity: "high",
        detail: "Le protocole SMBv1 est activé sur le serveur Windows. Il est obsolète, vulnérable (WannaCry/EternalBlue) et ne doit plus être utilisé.",
        recommendation: "Désactivez SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false, puis désinstallez la fonctionnalité SMB1 si inutile).",
      });
    } else if (!requireSigning) {
      findings.push({
        id: "computer.smb",
        title: "Signature SMB non obligatoire",
        category: ["exposed_services", "mitm_wifi"],
        status: "warn",
        severity: "medium",
        detail: "SMBv1 est désactivé mais la signature SMB n'est pas exigée : une attaque de type relais SMB ou homme du milieu reste possible sur le réseau local.",
        recommendation: "Exigez la signature SMB (Set-SmbServerConfiguration -RequireSecuritySignature $true) et désactivez le partage inutile.",
      });
    } else if (!signing) {
      findings.push({
        id: "computer.smb",
        title: "Signature SMB désactivée",
        category: ["exposed_services", "mitm_wifi"],
        status: "warn",
        severity: "medium",
        detail: "La signature SMB n'est pas activée sur le serveur Windows.",
        recommendation: "Activez la signature SMB (EnableSecuritySignature et RequireSecuritySignature).",
      });
    } else {
      findings.push({
        id: "computer.smb",
        title: "Configuration SMB durcie",
        category: ["exposed_services", "mitm_wifi"],
        status: "pass",
        severity: "info",
        detail: "SMBv1 est désactivé et la signature SMB est obligatoire.",
        recommendation: "Aucune action requise.",
      });
    }
  } else if (inspected) {
    findings.push({
      id: "computer.smb",
      title: "Configuration SMB non déterminée",
      category: ["exposed_services"],
      status: "unknown",
      severity: "low",
      detail: "La configuration du serveur SMB n'a pas pu être lue.",
      recommendation: "Vérifiez avec « Get-SmbServerConfiguration » que EnableSMB1Protocol est à false et que la signature SMB est requise.",
    });
  }

  return { findings, facts: portResult.facts };
}

async function checkAccounts(): Promise<Finding[]> {
  const findings: Finding[] = [];
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$admins=@(); try { $admins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop | Where-Object { $_.ObjectClass -eq 'User' }) } catch {}; " +
      "$users=@(); try { $users = @(Get-LocalUser -ErrorAction Stop | Where-Object { $_.Enabled -eq $true }) } catch {}; " +
      "$guest=$false; try { $g = Get-LocalUser -Name 'Guest' -ErrorAction Stop; $guest = [bool]$g.Enabled } catch {}; " +
      "$sys=$null; try { $sys = Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -ErrorAction Stop } catch {}; " +
      "@{ admins = $admins.Count; users = $users.Count; guest = $guest; uac = $sys.EnableLUA; consent = $sys.ConsentPromptBehaviorAdmin } | ConvertTo-Json -Compress -Depth 4",
    12000,
  );
  if (!data) {
    return [
      {
        id: "computer.accounts",
        title: "Comptes et UAC à vérifier manuellement",
        category: ["privilege_escalation"],
        status: "unknown",
        severity: "low",
        detail: "La liste des comptes locaux et les paramètres UAC n'ont pas pu être lus.",
        recommendation: "Vérifiez les comptes administrateur locaux et le niveau UAC dans les paramètres Windows.",
      },
    ];
  }
  const uac = data.uac !== 0 && data.uac !== "0" && data.uac !== false;
  const consent = Number(data.consent ?? NaN);
  if (!uac) {
    findings.push({
      id: "computer.accounts.uac",
      title: "Contrôle de compte d'utilisateur (UAC) désactivé",
      category: ["privilege_escalation"],
      status: "fail",
      severity: "high",
      detail: "EnableLUA est désactivé : les applications s'exécutent avec des droits administrateur sans consentement, et les autres utilisateurs peuvent élever leurs privilèges silencieusement.",
      recommendation: "Réactivez UAC dans Sécurité Windows > Contrôle des applications et du navigateur > Paramètres de contrôle de compte d'utilisateur.",
    });
  } else if (consent === 0) {
    findings.push({
      id: "computer.accounts.uac",
      title: "UAC configuré pour élever sans demander confirmation",
      category: ["privilege_escalation"],
      status: "fail",
      severity: "high",
      detail: "ConsentPromptBehaviorAdmin vaut 0 : un administrateur obtient une élévation silencieuse sans invite de consentement.",
      recommendation: "Réglez UAC sur le niveau par défaut ou supérieur (inviter pour consentement sur le bureau sécurisé).",
    });
  } else if (uac) {
    findings.push({
      id: "computer.accounts.uac",
      title: "Contrôle de compte d'utilisateur (UAC) actif",
      category: ["privilege_escalation"],
      status: "pass",
      severity: "info",
      detail: "UAC est activé et demande une confirmation avant l'élévation de privilèges.",
      recommendation: "Aucune action requise.",
    });
  }
  if (data.guest === true) {
    findings.push({
      id: "computer.accounts.guest",
      title: "Compte Invité activé",
      category: ["privilege_escalation"],
      status: "warn",
      severity: "medium",
      detail: "Le compte Invité local est activé, ce qui offre un accès sans identité nominative.",
      recommendation: "Désactivez le compte Invité (Disable-LocalUser -Name Guest).",
    });
  }
  const adminCount = Number(data.admins ?? 0);
  if (Number.isFinite(adminCount) && adminCount > 3) {
    findings.push({
      id: "computer.accounts.admin_count",
      title: "Nombre élevé de comptes administrateur",
      category: ["privilege_escalation"],
      status: "warn",
      severity: "low",
      detail: `${adminCount} comptes utilisateurs locaux appartiennent au groupe Administrateurs.`,
      recommendation: "Limitez les comptes administrateur locaux au strict nécessaire et utilisez un compte standard pour l'usage quotidien.",
    });
  }
  return findings;
}

async function checkWifi(): Promise<{ finding: Finding; facts: Record<string, unknown> }> {
  const res = await runPowerShell(
    "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; netsh wlan show interfaces",
    8000,
  );
  const out = `${res.stdout}\n${res.stderr}`;
  if (!res.ok && !out.trim()) {
    return {
      facts: { activeConnection: false, security: null },
      finding: {
        id: "computer.wifi",
        title: "État du Wi-Fi non déterminé",
        category: ["mitm_wifi"],
        status: "unknown",
        severity: "low",
        detail: "La commande netsh wlan n'a pas pu être exécutée (service Wi-Fi absent ou droits insuffisants).",
        recommendation: "Vérifiez que votre Wi-Fi domestique utilise WPA2-AES ou WPA3 et évitez les réseaux ouverts sans VPN.",
      },
    };
  }
  const connected = /(?:State|\u00c9tat)\s*:\s*(?:connected|connect\u00e9)/i.test(out);
  if (!connected) {
    return {
      facts: { activeConnection: false, security: null },
      finding: {
        id: "computer.wifi",
        title: "Aucune connexion Wi-Fi active",
        category: ["mitm_wifi"],
        status: "pass",
        severity: "info",
        detail: "Aucune interface Wi-Fi connectée n'a été détectée (connexion filaire, Wi-Fi désactivé ou pas de carte Wi-Fi).",
        recommendation: "Aucune action requise. Si vous utilisez le Wi-Fi, privilégiez WPA3 ou WPA2.",
      },
    };
  }
  const lines = out.split(/\r?\n/);
  let auth = "";
  for (const line of lines) {
    const m = /^\s*[^:]+:\s*(.+)$/.exec(line);
    if (!m) continue;
    const val = m[1].trim();
    if (/^(WPA[23]?|WEP|Open|Ouvert|Aucune|None)/i.test(val)) {
      auth = val;
      break;
    }
  }
  const lower = auth.toLowerCase();
  const facts = { activeConnection: true, security: auth || "inconnue" };
  if (!auth) {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Sécurité du Wi-Fi actif non déterminée",
        category: ["mitm_wifi"],
        status: "unknown",
        severity: "low",
        detail: "Une connexion Wi-Fi est active mais son mécanisme de sécurité n'a pas été reconnu dans la sortie de netsh.",
        recommendation: "Vérifiez que le réseau Wi-Fi utilise WPA2-AES ou WPA3 dans les paramètres du routeur.",
      },
    };
  }
  if (lower.startsWith("open") || lower.startsWith("ouvert") || lower.startsWith("none") || lower.startsWith("aucune")) {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi actif sur un réseau ouvert",
        category: ["mitm_wifi"],
        status: "fail",
        severity: "high",
        detail: "La connexion Wi-Fi active n'utilise aucun chiffrement : le trafic peut être intercepté ou modifié par un tiers.",
        recommendation: "Évitez les réseaux Wi-Fi ouverts ou utilisez un VPN de confiance ; privilégiez WPA2/WPA3.",
      },
    };
  }
  if (lower.startsWith("wep")) {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi actif avec chiffrement WEP obsolète",
        category: ["mitm_wifi"],
        status: "fail",
        severity: "high",
        detail: "Le Wi-Fi actif utilise WEP, cassable en quelques minutes.",
        recommendation: "Configurez le routeur en WPA2-AES ou WPA3.",
      },
    };
  }
  if (/^wpa(?!2|3)/i.test(auth)) {
    return {
      facts,
      finding: {
        id: "computer.wifi",
        title: "Wi-Fi actif avec WPA de première génération",
        category: ["mitm_wifi"],
        status: "warn",
        severity: "medium",
        detail: "Le Wi-Fi actif utilise WPA v1, qui présente des faiblesses connues.",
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
      detail: `La connexion Wi-Fi active utilise : ${sanitizeText(auth, 40)}.`,
      recommendation: "Aucune action requise.",
    },
  };
}

async function checkSupplyChainConfig(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$pol=$null; try { $pol = @(Get-ExecutionPolicy -List | Select-Object Scope, ExecutionPolicy) } catch {}; " +
      "$sm=$null; try { $sm = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer' -ErrorAction Stop).SmartScreenEnabled } catch {}; " +
      "$smp=$null; try { $smp = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\System' -ErrorAction Stop).EnableSmartScreen } catch {}; " +
      "@{ policies = $pol; smartScreen = $sm; smartPolicy = $smp } | ConvertTo-Json -Compress -Depth 4",
    10000,
  );
  if (!data) return buildSupplyChainManualFinding("Windows");
  const policies = asArray(data.policies)
    .map(asRecord)
    .filter((p): p is Record<string, unknown> => p !== null)
    .map((p) => ({ scope: String(p.Scope ?? ""), policy: String(p.ExecutionPolicy ?? "") }));
  const weak = policies.filter(
    (p) => /^(Bypass|Unrestricted)$/i.test(p.policy) && /LocalMachine|CurrentUser/i.test(p.scope),
  );
  const ss = String(data.smartScreen ?? "").toLowerCase();
  const ssPolicy = String(data.smartPolicy ?? "").toLowerCase();
  if (ss === "off" || ssPolicy === "disabled") {
    return {
      id: "computer.supply_chain",
      title: "SmartScreen désactivé",
      category: ["supply_chain", "malware_ransomware"],
      status: "warn",
      severity: "medium",
      detail: "SmartScreen est désactivé : Windows n'avertit plus avant l'exécution d'applications ou de fichiers téléchargés non reconnus.",
      recommendation: "Réactivez SmartScreen dans Sécurité Windows > Contrôle des applications et du navigateur > Paramètres SmartScreen.",
    };
  }
  if (weak.length > 0) {
    return {
      id: "computer.supply_chain",
      title: "Stratégie d'exécution PowerShell permissive",
      category: ["supply_chain"],
      status: "warn",
      severity: "low",
      detail: `La politique d'exécution PowerShell est permissive (${weak.map((w) => `${w.scope}: ${w.policy}`).join(", ")}) : des scripts téléchargés peuvent s'exécuter sans restriction.`,
      recommendation: "Définissez une politique RemoteSigned ou AllSigned pour LocalMachine/CurrentUser et évitez Bypass/Unrestricted.",
    };
  }
  return {
    id: "computer.supply_chain",
    title: "SmartScreen et politique PowerShell actifs",
    category: ["supply_chain", "malware_ransomware"],
    status: "pass",
    severity: "info",
    detail: `SmartScreen n'est pas désactivé${policies.length > 0 ? " et aucune politique d'exécution PowerShell permissive n'a été détectée" : ""}.`,
    recommendation: "Installez uniquement des logiciels depuis les sites officiels ou le Microsoft Store et vérifiez les signatures.",
  };
}

async function checkBackups(): Promise<Finding> {
  const data = await runPowerShellJson<Record<string, unknown>>(
    "$fh=$null; try { $s = Get-Service fhsvc -ErrorAction Stop; $fh = @{ status = [string]$s.Status; startType = [string]$s.StartType } } catch {}; " +
      "$tools=@(); try { $tools = @(Get-Command restic, borg, duplicati*, wbadmin -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name) } catch {}; " +
      "@{ fileHistory = $fh; tools = $tools } | ConvertTo-Json -Compress -Depth 4",
    10000,
  );
  const tools = asArray(data?.tools).map((t) => sanitizeText(t, 30)).filter(Boolean);
  const fh = asRecord(data?.fileHistory);
  const fhConfigured = fh && /automatic/i.test(String(fh.startType ?? ""));
  if (tools.length > 0 || fhConfigured) {
    const names = [...tools, ...(fhConfigured ? ["Historique des fichiers"] : [])];
    return {
      id: "computer.backups",
      title: "Sauvegarde détectée (restauration à tester)",
      category: ["malware_ransomware"],
      status: "info",
      severity: "info",
      detail: `Des outils de sauvegarde sont présents (${[...new Set(names)].join(", ")}). L'outil ne peut pas confirmer que des sauvegardes récentes existent ni qu'elles sont restaurables.`,
      recommendation: "Vérifiez que des sauvegardes récentes sont créées, testez une restauration et conservez une copie hors ligne/déconnectée (par exemple un disque externe débranché après sauvegarde).",
    };
  }
  return buildBackupManualFinding("Windows");
}

export async function scanComputerWindows(opts: ComputerScanOptions = {}): Promise<{
  findings: Finding[];
  facts: Record<string, unknown>;
}> {
  const progress = opts.onProgress ?? (() => {});
  const findings: Finding[] = [];
  const osInfo = await runPowerShellJson<Record<string, unknown>>(
    "$o = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue | Select-Object Caption, Version, BuildNumber; @{ os = $o } | ConvertTo-Json -Compress -Depth 3",
    10000,
  );

  progress("Analyse des ports, du pare-feu et des accès distants…");
  const net = await checkNetwork();
  findings.push(...net.findings);
  findings.push(await checkFirewall());

  progress("Vérification du chiffrement, des mises à jour et de l'antivirus…");
  findings.push(await checkDiskEncryption());
  findings.push(...(await checkUpdates()));
  findings.push(await checkEndpointProtection());
  findings.push(await checkSecureBoot());

  progress("Vérification du verrouillage, des comptes et de l'UAC…");
  findings.push(await checkAutologin());
  findings.push(await checkScreenLock());
  findings.push(...(await checkAccounts()));
  findings.push(await checkSupplyChainConfig());

  progress("Vérification du Wi-Fi et des sauvegardes…");
  const wifi = await checkWifi();
  findings.push(wifi.finding);
  findings.push(await checkBackups());
  findings.push(buildSocialEngineeringFinding());
  if (!findings.some((f) => f.id === "computer.supply_chain")) {
    findings.push(buildSupplyChainManualFinding("Windows"));
  }

  const os = asRecord(osInfo?.os);
  const caption = sanitizeText(os?.Caption ?? "Windows", 80);
  const version = sanitizeText(os?.Version ?? "", 30) || null;
  const build = sanitizeText(os?.BuildNumber ?? "", 20) || null;

  return {
    findings,
    facts: {
      os: {
        family: "windows",
        prettyName: caption,
        version,
        build,
        arch: process.arch,
      },
      container: false,
      network: net.facts,
      wifi: wifi.facts,
    },
  };
}
