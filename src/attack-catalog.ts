import type {
  AttackCatalogEntry,
  AttackCoverage,
  CoverageStatus,
  Finding,
  TargetType,
} from "./types.ts";
import { severityRank, unique, worstSeverity } from "./util.ts";

export const COMPUTER_ATTACKS: AttackCatalogEntry[] = [
  {
    id: "malware_ransomware",
    name: "Malware, ransomware et sauvegardes insuffisantes",
    description:
      "Exécution de logiciel malveillant, chiffrement des fichiers par un ransomware, perte de données faute de sauvegardes testées.",
    manualGuidance:
      "Vérifier qu'une sauvegarde hors ligne ou déconnectée existe et qu'une restauration a déjà été testée. Éviter d'ouvrir des pièces jointes ou des exécutables non sollicités.",
  },
  {
    id: "phishing_credential",
    name: "Hameçonnage et vol d'identifiants",
    description:
      "Phishing, réutilisation de mots de passe, bourrage d'identifiants, prise de contrôle de session ou de compte.",
    manualGuidance:
      "Activer la double authentification (MFA) sur la messagerie, la banque et les comptes importants. Utiliser un gestionnaire de mots de passe et des mots de passe uniques.",
  },
  {
    id: "unpatched",
    name: "Exploitation de logiciels non corrigés (CVE)",
    description:
      "Attaques automatisées ou ciblées exploitant un système ou un logiciel dont la mise à jour de sécurité manque.",
    manualGuidance:
      "Vérifier dans les réglages du système que les mises à jour automatiques sont activées, puis redémarrer pour appliquer les correctifs en attente.",
  },
  {
    id: "exposed_services",
    name: "Services réseau et accès distant exposés",
    description:
      "SSH, RDP, SMB, VNC, bases de données ou panneaux d'administration accessibles depuis le réseau, avec un pare-feu absent ou trop permissif.",
    manualGuidance:
      "Désactiver les services distants inutilisés. Si un accès distant est nécessaire, le limiter au VPN ou à des adresses de confiance et exiger des clés ou du MFA.",
  },
  {
    id: "mitm_wifi",
    name: "Homme du milieu (MitM), Wi-Fi et DNS",
    description:
      "Interception du trafic sur un Wi-Fi ouvert ou mal chiffré (WEP/WPA), faux point d'accès, DNS détourné.",
    manualGuidance:
      "Éviter les Wi-Fi publics sans VPN, privilégier WPA3 ou WPA2, vérifier que les sites sensibles utilisent bien HTTPS et envisager un DNS chiffré.",
  },
  {
    id: "privilege_escalation",
    name: "Élévation de privilèges et mauvaise configuration",
    description:
      "Comptes administrateur superflus, sudo sans mot de passe, permissions trop larges, Secure Boot désactivé.",
    manualGuidance:
      "Limiter les comptes administrateur au strict nécessaire, protéger les comptes par mot de passe, ne pas laisser de règle sudo NOPASSWD sans justification.",
  },
  {
    id: "data_theft",
    name: "Vol ou fuite de données",
    description:
      "Données personnelles ou professionnelles lues après vol, accès non autorisé ou absence de chiffrement du disque.",
    manualGuidance:
      "Chiffrer les disques et sauvegardes, verrouiller la session, vérifier les périphériques amovibles et les services de partage de fichiers activés.",
  },
  {
    id: "physical_theft",
    name: "Vol ou perte physique de l'appareil",
    description:
      "Un ordinateur portable volé ou perdu peut être démonté pour lire le disque si celui-ci n'est pas chiffré.",
    manualGuidance:
      "Activer le chiffrement du disque (FileVault, BitLocker, LUKS), le verrouillage automatique de l'écran et, si possible, un mot de passe au démarrage (BIOS/UEFI).",
  },
  {
    id: "supply_chain",
    name: "Chaîne d'approvisionnement et logiciels non fiables",
    description:
      "Installation d'un logiciel piégé ou altéré, dépendances compromises, exécution de code non signé.",
    manualGuidance:
      "Télécharger les logiciels uniquement depuis les sites officiels ou les gestionnaires de paquets, vérifier les signatures quand c'est possible et éviter les dépôts non vérifiés.",
  },
  {
    id: "social_engineering",
    name: "Ingénierie sociale et sensibilisation",
    description:
      "Manipulation d'un utilisateur pour obtenir un mot de passe, un code MFA ou l'exécution d'une action dangereuse.",
    manualGuidance:
      "Ne jamais communiquer un code MFA ou un mot de passe. En cas d'urgence prétendue (banque, support, dirigeant), raccrocher et rappeler un numéro officiel connu.",
  },
];

export const WEBSITE_ATTACKS: AttackCatalogEntry[] = [
  {
    id: "web_data_exposure",
    name: "Fuite de fichiers et de données sensibles",
    description:
      "Fichiers .env, dépôt Git, sauvegardes, secrets intégrés au HTML ou annuaires ouverts accessibles publiquement.",
    manualGuidance:
      "Vérifier les dépôts et sauvegardes, supprimer les fichiers de développement du serveur web et faire tourner les secrets qui auraient pu être exposés.",
  },
  {
    id: "web_access_control",
    name: "Contrôle d'accès défaillant et CORS (OWASP A01)",
    description:
      "Accès à des ressources normalement réservées, CORS trop permissif, énumération d'utilisateurs ou panneaux d'administration exposés.",
    manualGuidance:
      "Tester avec un compte non privilégié que chaque URL d'API vérifie bien les droits côté serveur (IDOR/BOLA). Restreindre CORS aux origines réellement utilisées.",
  },
  {
    id: "web_crypto",
    name: "Défaillances cryptographiques et interception (OWASP A02)",
    description:
      "HTTPS absent ou mal configuré, certificat invalide, protocoles TLS obsolètes, HSTS manquant, cookies sans Secure, contenu mixte.",
    manualGuidance:
      "Vérifier le renouvellement automatique du certificat et forcer HTTPS/HSTS. Tester les parcours de connexion et de paiement uniquement en HTTPS.",
  },
  {
    id: "web_injection",
    name: "XSS et injections (OWASP A03)",
    description:
      "Injection SQL, XSS réfléchi ou stocké, injection de commande. L'outil ne lance pas de charges intrusives et vérifie seulement des défenses passives comme la CSP.",
    manualGuidance:
      "Faire tester les formulaires et paramètres par un professionnel ou un outil spécialisé autorisé. Utiliser des requêtes paramétrées et échapper les sorties côté serveur.",
  },
  {
    id: "web_misconfig",
    name: "Mauvaise configuration de sécurité (OWASP A05)",
    description:
      "En-têtes de sécurité absents, bannières logicielles détaillées, XML-RPC actif, listing d'annuaires, pages de développement oubliées.",
    manualGuidance:
      "Appliquer une configuration durcie du serveur web et du framework, désactiver les fonctions inutilisées (XML-RPC, listings, pages de test) et masquer les versions.",
  },
  {
    id: "web_outdated",
    name: "Composants obsolètes et vulnérables (OWASP A06)",
    description:
      "CMS, bibliothèques JavaScript ou serveur web dont la version exposée est ancienne et peut contenir des CVE connues.",
    manualGuidance:
      "Tenir à jour le CMS, les plugins, le serveur web et les bibliothèques. Vérifier les versions exactes et consulter les avis de sécurité de l'éditeur.",
  },
  {
    id: "web_auth",
    name: "Défaillances d'authentification (OWASP A07)",
    description:
      "Force brute, bourrage d'identifiants, absence de limitation des tentatives ou de MFA, énumération de comptes.",
    manualGuidance:
      "Activer la limitation des tentatives et la double authentification sur les comptes administrateur et clients. Vérifier la réinitialisation de mot de passe et la gestion des sessions.",
  },
  {
    id: "web_integrity",
    name: "Intégrité logicielle et chaîne d'approvisionnement (OWASP A08)",
    description:
      "Scripts tiers chargés sans intégrité (SRI), ressources chargées en HTTP, secrets ou code non maîtrisé injecté dans les pages.",
    manualGuidance:
      "Auditer les scripts tiers, utiliser Subresource Integrity ou héberger localement les bibliothèques critiques, et mettre en place une politique CSP stricte.",
  },
  {
    id: "web_phishing_email",
    name: "Hameçonnage et usurpation d'e-mail (SPF, DMARC, DKIM)",
    description:
      "Absence ou faiblesse des records SPF/DMARC/DKIM permettant à un attaquant d'envoyer des e-mails au nom du domaine.",
    manualGuidance:
      "Publier un SPF strict, une politique DMARC quarantine/reject et configurer DKIM. Tester l'envoi externe après modification des records DNS.",
  },
  {
    id: "web_clickjacking",
    name: "Clickjacking et détournement d'interface",
    description:
      "Le site peut être intégré dans une iframe tierce et inciter l'utilisateur à cliquer sur des actions sensibles.",
    manualGuidance:
      "Vérifier X-Frame-Options ou la directive CSP frame-ancestors sur les pages sensibles (paiement, administration, réglages).",
  },
  {
    id: "web_ddos",
    name: "Déni de service (DDoS) et épuisement de ressources",
    description:
      "Saturation du serveur ou de l'application, absence de limitation de débit ou de protection CDN/WAF.",
    manualGuidance:
      "Vérifier auprès de l'hébergeur la protection DDoS et les limites de requêtes, et surveiller les pics de trafic ou d'erreurs.",
  },
  {
    id: "web_logic_monitoring",
    name: "SSRF, logique métier et journalisation (OWASP A04, A09, A10)",
    description:
      "Faille de conception, SSRF, journalisation ou supervision insuffisante : ces points ne peuvent pas être conclus par un scan passif.",
    manualGuidance:
      "Mettre en place des journaux de sécurité centralisés et des alertes, puis faire tester les logiques métier sensibles (paiement, upload, URL distantes) par un expert.",
  },
];

export function catalogFor(targetType: TargetType): AttackCatalogEntry[] {
  return targetType === "computer" ? COMPUTER_ATTACKS : WEBSITE_ATTACKS;
}

function worstStatusSeverity(findings: Finding[]): Finding["severity"] | undefined {
  const severities = findings.filter((f) => f.status === "fail" || f.status === "warn").map((f) => f.severity);
  return worstSeverity(severities);
}

export function buildCoverage(targetType: TargetType, findings: Finding[]): AttackCoverage[] {
  const catalog = catalogFor(targetType);
  return catalog.map((entry) => {
    const related = findings.filter((f) => f.category.includes(entry.id));
    const issues = related.filter((f) => f.status === "fail" || f.status === "warn");
    const passes = related.filter((f) => f.status === "pass");
    const unknowns = related.filter((f) => f.status === "unknown");
    const infos = related.filter((f) => f.status === "info");

    let status: CoverageStatus = "manual";
    if (issues.length > 0) {
      status = "issues";
    } else if (unknowns.length > 0 && passes.length > 0) {
      status = "partial";
    } else if (unknowns.length > 0 && passes.length === 0) {
      status = "manual";
    } else if (passes.length > 0) {
      status = "protected";
    } else if (infos.length > 0) {
      status = "manual";
    } else {
      status = "manual";
    }

    const worst = worstStatusSeverity(related);
    return {
      ...entry,
      status,
      worstSeverity: worst,
      checkIds: unique(related.map((f) => f.id)),
    };
  });
}

export function coverageStatusLabel(status: CoverageStatus): string {
  switch (status) {
    case "protected":
      return "Conforme (contrôles auto.)";
    case "issues":
      return "À corriger";
    case "partial":
      return "Partiel";
    case "manual":
      return "À vérifier manuellement";
    case "none":
      return "Non couvert";
  }
}

export function coverageWorstRank(entry: AttackCoverage): number {
  return entry.worstSeverity ? severityRank(entry.worstSeverity) : -1;
}
