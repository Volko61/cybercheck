# CyberCheck

**CyberCheck** est un outil open-source d'audit de cybersécurité **non intrusif**, en français, disponible sur **macOS, Windows et Linux** sous forme de binaire autonome (aucune installation de Node.js, Bun ou Python nécessaire).

Il vous demande s'il faut auditer **votre ordinateur local** ou **un site web**, vérifie les cyberattaques les plus classiques, calcule un **score déterministe** et utilise **DeepSeek V4.1 Flash 1214 TEE** (via [cheapllm.shop](https://cheapllm.shop)) pour **rechercher activement des faiblesses** à l'aide de sondes non destructives guidées par l'IA, puis produire une synthèse, prioriser les actions, décrire des scénarios d'attaque plausibles et lister les vérifications manuelles.

> ⚠️ CyberCheck n'exploite aucune vulnérabilité et ne remplace ni un test d'intrusion complet, ni une revue manuelle, ni un antivirus/EDR. Un score élevé ne garantit pas une sécurité parfaite.

---

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Installation rapide](#installation-rapide)
- [Configuration de l'IA](#configuration-de-lia)
- [Utilisation](#utilisation)
- [Options](#options)
- [Ce qui est audité](#ce-qui-est-audité)
- [Confidentialité et sécurité](#confidentialité-et-sécurité)
- [Rapports et codes retour](#rapports-et-codes-retour)
- [Développement](#développement)
- [Publication d'une version](#publication-dune-version)
- [Licence](#licence)

---

## Fonctionnalités

- **Choix interactif de la cible** : ordinateur local ou site web.
- **Binaire unique** pour Linux (x64/arm64), macOS (x64/arm64) et Windows (x64).
- **Installation en une ligne** (script shell pour macOS/Linux, PowerShell pour Windows) avec vérification **SHA-256** des binaires.
- **Audit local en lecture seule** : chiffrement du disque, pare-feu, mises à jour, antivirus/EDR, Secure Boot, verrouillage d'écran, autologin, ports en écoute, SSH/RDP/SMB, sudo/UAC, Wi-Fi, sauvegardes, Gatekeeper/SIP/SmartScreen, etc.
- **Audit web passif par défaut** : TLS et certificat, redirection HTTP→HTTPS, en-têtes de sécurité (HSTS, CSP, X-Frame-Options, etc.), cookies, CORS, contenu mixte, formulaires, SRI, bibliothèques obsolètes, secrets exposés dans le HTML, SPF/DMARC/DKIM, CDN/WAF.
- **Mode approfondi facultatif** (`--deep`) : fichiers sensibles courants, listings de répertoires, XML-RPC, énumération WordPress, quelques ports TCP usuels — requêtes **non destructives** uniquement.
- **Couverture des cyberattaques classiques** : 10 catégories pour l'ordinateur, 12 catégories pour le web (OWASP Top 10 + phishing/e-mail, clickjacking, DDoS, logique et journalisation).
- **Recherche active assistée par IA** : quand l'IA est activée, le modèle pilote lui-même des **sondes non destructives bornées** (GET/HEAD/OPTIONS sur la même origine, chemins sensibles courants, scripts JavaScript, en-têtes/CORS/cookies ; ports courants uniquement avec `--deep` ; contrôles locaux en lecture seule) pour découvrir des faiblesses concrètes.
- **Constats IA validés par l'outil** : chaque constat proposé par l'IA doit citer une sonde réussie enregistrée et une preuve ; l'outil borne statut/sévérité, déduplique, puis **recalcule le score et la couverture** de façon déterministe.
- **Synthèse IA en français** via `cheapllm.shop` (API compatible OpenAI), sans jamais transmettre de secrets, de noms d'utilisateur ou de nom de machine.
- **Rapports** : terminal coloré, Markdown, HTML autonome (sans script) et JSON.
- **Intégration CI** : code retour configurable via `--fail-on`.

---

## Installation rapide

> ℹ️ Les commandes ci-dessous pointent vers le dépôt public **`Volko61/cybercheck`**. Si vous utilisez un fork, remplacez `Volko61/cybercheck` par `votre-compte/votre-depot` (ou définissez `CYBERCHECK_REPO`).

### macOS / Linux — une ligne

```sh
curl -fsSL https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.sh | sh
```

Le script détecte votre système et votre architecture, télécharge le bon binaire depuis les releases GitHub, vérifie sa somme SHA-256, l'installe dans `~/.local/bin` puis vérifie qu'il s'exécute.

Variantes utiles :

```sh
# Choisir une version précise
curl -fsSL https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.sh | CYBERCHECK_VERSION=v1.2.0 sh

# Choisir le répertoire d'installation
curl -fsSL https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.sh | CYBERCHECK_INSTALL_DIR="$HOME/bin" sh

# Installer depuis un fork
CYBERCHECK_REPO="votre-compte/votre-depot" sh scripts/install.sh
```

Si `~/.local/bin` n'est pas dans votre `PATH`, le script affiche la ligne à ajouter à votre `~/.zshrc`, `~/.bashrc` ou `~/.profile`.

### Windows — PowerShell

```powershell
irm https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.ps1 | iex
```

Le script télécharge `cybercheck-windows-x64.exe`, vérifie son SHA-256, l'installe dans `%LOCALAPPDATA%\CyberCheck\bin`, ajoute ce dossier au `PATH` utilisateur et débloque le fichier si nécessaire.

Version ou dossier personnalisés :

```powershell
$env:CYBERCHECK_VERSION = "v1.2.0"
$env:CYBERCHECK_INSTALL_DIR = "$HOME\Tools\CyberCheck"
irm https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.ps1 | iex
```

Depuis un fork :

```powershell
$env:CYBERCHECK_REPO = "votre-compte/votre-depot"
irm https://raw.githubusercontent.com/Volko61/cybercheck/main/scripts/install.ps1 | iex
```

### Téléchargement direct du `.exe`

Téléchargez `cybercheck-windows-x64.exe` depuis la page des releases GitHub et exécutez-le directement, sans installation :

```powershell
.\cybercheck-windows-x64.exe
```

Vérifiez toujours la somme SHA-256 publiée dans `SHA256SUMS.txt` :

```powershell
Get-FileHash -Algorithm SHA256 .\cybercheck-windows-x64.exe
```

### Vérifier l'installation

```sh
cybercheck --version
cybercheck --help
```

---

## Configuration de l'IA

CyberCheck utilise un **fournisseur unique** : `cheapllm.shop`, API compatible OpenAI, modèle TEE par défaut `deepseek-v4.1-flash-1214-tee`.

**Autorisation automatique (recommandée)** : si `CHEAPLLM_API_KEY` est absent, CyberCheck ouvre votre navigateur sur la page d'autorisation de cheapllm.shop (connexion ou création de compte si besoin, puis **un seul bouton** « Authorize CyberCheck »). La clé est renvoyée à CyberCheck sur `127.0.0.1`, définie dans `CHEAPLLM_API_KEY` pour la session en cours, enregistrée dans `~/.config/cheapllm/env` (droits privés) pour les exécutions suivantes, puis l'audit reprend dans le terminal.

Vous pouvez aussi définir votre clé vous-même dans la variable d'environnement `CHEAPLLM_API_KEY` :

**macOS / Linux (bash/zsh)**

```sh
export CHEAPLLM_API_KEY="votre-clé"
# Pour la conserver :
echo 'export CHEAPLLM_API_KEY="votre-clé"' >> ~/.zshrc   # ou ~/.bashrc
```

**Windows (PowerShell)**

```powershell
$env:CHEAPLLM_API_KEY = "votre-clé"
# Définitive (nouveau terminal) :
[Environment]::SetEnvironmentVariable("CHEAPLLM_API_KEY", "votre-clé", "User")
```

**Windows (invite de commandes)**

```cmd
set CHEAPLLM_API_KEY=votre-clé
```

Variables optionnelles :

| Variable | Défaut | Rôle |
| --- | --- | --- |
| `CHEAPLLM_API_KEY` | — | Clé API (nécessaire pour l'analyse IA) |
| `CHEAPLLM_BASE_URL` | `https://cheapllm.shop/v1` | URL de base de l'API |
| `CHEAPLLM_MODEL` | `deepseek-v4.1-flash-1214-tee` | Modèle à utiliser |
| `CHEAPLLM_CONFIG_DIR` | `~/.config/cheapllm` | Dossier où la clé autorisée est mémorisée |

Sans clé et hors terminal interactif (ou si l'autorisation échoue), CyberCheck fonctionne quand même : il réalise l'audit complet et produit un rapport, mais sans synthèse IA. Utilisez `--no-ai` pour désactiver explicitement l'IA et **toutes les sondes guidées par l'IA** (aucun appel réseau vers cheapllm.shop n'est alors effectué).

Lorsque l'IA est activée, CyberCheck utilise le **tool calling** compatible OpenAI : le modèle demande des sondes ciblées (quotas, délais et périmètre verrouillés par l'outil), lit des résultats expurgés, puis rédige une synthèse JSON incluant ses `constats_decouverts`. Ceux-ci ne sont intégrés qu'après validation par l'outil ; sinon ils sont écartés avec un avertissement. Si l'API refuse les outils, l'outil bascule automatiquement sur une synthèse sans sonde.

> L'outil envoie `reasoning_effort` (`low`, `medium` ou `high`, défaut `medium`) et demande une sortie JSON structurée. Si l'API refuse le format `json_schema`, il bascule automatiquement vers `json_object`, puis vers une réponse JSON libre. Les erreurs 401/403, 404, 429 et 5xx sont signalées clairement, sans jamais afficher votre clé.

### Sondes IA disponibles

- **Site web** : `web_fetch` (GET/HEAD même origine), `web_probe_paths` (jusqu'à 8 chemins courants, contenu sensible masqué), `web_analyze_js` (endpoints et signaux dans les scripts, jamais le code brut), `web_options` (méthodes et CORS), `web_port_check` (connexions TCP courantes, uniquement avec `--deep`).
- **Ordinateur local** : `local_sensitive_files` (présence et permissions de fichiers sensibles, sans lecture de contenu), `local_critical_permissions` (permissions système critiques), `local_remote_access_tools` (outils d'accès distant/tunnels/VPN), `local_listening_processes` (ports en écoute et processus).
- **Garde-fous** : origine unique du site audité, redirections non suivies, méthodes et tailles plafonnées, 10 sondes et 4 tours par défaut, budget de temps, refus des outils inconnus, aucune commande shell contrôlée par l'IA.

---

## Utilisation

### Mode interactif

Lancez simplement :

```sh
cybercheck
```

CyberCheck vous demande alors :

1. Ce que vous voulez auditer : **1) Cet ordinateur** ou **2) Un site web**.
2. Si vous choisissez un site web : son adresse, puis une **confirmation explicite d'autorisation** (obligatoire avant toute requête vers le site).
3. Si aucune clé API n'est détectée : ouverture du navigateur sur cheapllm.shop pour autoriser CyberCheck en un clic (puis retour automatique au terminal).

### Audit de l'ordinateur local

```sh
cybercheck --local
cybercheck --local --no-ai --format html --output audit-pc.html
cybercheck --local --fail-on high
```

L'audit local est en **lecture seule** : il interroge la configuration du système (fichiers système, commandes d'information, sockets en écoute) sans rien modifier.

### Audit d'un site web

```sh
cybercheck --web https://exemple.fr --authorized
cybercheck exemple.fr --authorized
cybercheck --web https://exemple.fr --authorized --deep
cybercheck --web https://exemple.fr --authorized --format json --output rapport.json
```

- Le site est analysé en mode **passif** par défaut.
- `--deep` ajoute des requêtes HTTP/TCP non destructives (fichiers sensibles courants, listings, XML-RPC, WordPress, ports usuels).
- En mode non interactif, `--authorized` est **obligatoire** : sans lui, CyberCheck refuse de scanner le site. En mode interactif, une question de confirmation est posée.
- N'auditez que des sites dont vous êtes propriétaire ou pour lesquels vous disposez d'une autorisation écrite explicite.

### Rapports

```sh
# Markdown (défaut avec --format md)
cybercheck --local --no-ai --format markdown --output audit.md

# HTML autonome (lisible dans un navigateur, sans JavaScript)
cybercheck --web https://exemple.fr --authorized --format html --output rapport.html

# JSON (intégrable dans un pipeline)
cybercheck --web https://exemple.fr --authorized --no-ai --format json --output rapport.json

# Écrire le rapport seul sur stdout (sans bannière ni résumé terminal)
cybercheck --local --no-ai --format json --output - > rapport.json
```

Si `--format` est omis mais que `--output` possède une extension `.md`, `.html` ou `.json`, le format est déduit de l'extension. Sans `--output`, un nom de fichier est généré automatiquement (par exemple `cybercheck-exemple-fr-20261224-114000.html`).

---

## Options

| Option | Description |
| --- | --- |
| `--local`, `--computer` | Auditer cet ordinateur (Linux, macOS ou Windows) |
| `--web <url>`, `--site <url>` | Auditer un site web (ou passer l'URL en argument) |
| `--deep` | Analyses web approfondies non destructives |
| `--authorized` | Confirme l'autorisation du propriétaire du site |
| `--no-ai` | Désactiver l'analyse IA et les sondes guidées par l'IA |
| `--base-url <url>` | URL de base API OpenAI-compatible (défaut : `https://cheapllm.shop/v1`) |
| `--model <nom>` | Modèle (défaut : `deepseek-v4.1-flash-1214-tee`) |
| `--effort <niveau>` | `reasoning_effort` : `low`, `medium` ou `high` (défaut : `medium`) |
| `--scan-timeout <sec>` | Délai des requêtes réseau du scan (défaut : 12) |
| `--ai-timeout <sec>` | Délai de l'appel IA (défaut : 120) |
| `-f`, `--format <format>` | `markdown` (`md`), `html` ou `json` |
| `-o`, `--output <fichier>` | Fichier de sortie ; `-` écrit le rapport sur stdout |
| `--fail-on <sévérité>` | Code retour 1 si un problème atteint au moins ce seuil : `critical`, `high`, `medium`, `low` (ou `critique`, `élevé`, `moyen`, `faible`) |
| `--no-color` / `--color` | Désactiver / forcer les couleurs ANSI |
| `-h`, `--help` | Aide |
| `-V`, `--version` | Version |

### Codes retour

| Code | Signification |
| --- | --- |
| `0` | Audit terminé (ou seuil `--fail-on` non atteint) |
| `1` | Seuil `--fail-on` atteint, ou arrêt volontaire |
| `2` | Erreur d'argument, cible manquante, autorisation web absente ou erreur interne |

---

## Ce qui est audité

### Ordinateur local

- **Chiffrement du disque** : LUKS (Linux), FileVault (macOS), BitLocker (Windows).
- **Pare-feu** : ufw/nftables/iptables (Linux), socketfilterfw (macOS), pare-feu Windows.
- **Mises à jour** : unattended-upgrades / dnf-automatic, mises à jour automatiques macOS et Windows.
- **Antivirus / EDR** : ClamAV, Defender, XProtect, solutions tierces détectées.
- **Démarrage sécurisé** : Secure Boot, Gatekeeper, SIP.
- **Verrouillage de session** et **connexion automatique**.
- **Ports en écoute** et services associés, avec détection des ports risqués exposés (SSH, RDP, SMB, bases de données, etc.).
- **Configuration distante** : SSH (root, mots de passe, clés), RDP, SMBv1, partages.
- **Élévation de privilèges** : comptes UID 0, règles sudo `NOPASSWD`, UAC, sudoers.
- **Réseau** : Wi-Fi, DNS, proxy, configuration réseau (sans exposer le SSID ni les secrets).
- **Sauvegardes** : Time Machine, sauvegardes Windows, outils détectés.
- **Hameçonnage / chaîne d'approvisionnement** : points de contrôle et vérifications manuelles guidées.

> Certains contrôles ne sont pas disponibles dans un conteneur ou un environnement restreint : ils sont alors signalés comme « non vérifiés » avec une recommandation manuelle.

### Site web (mode passif)

- **TLS** : validité, expiration proche, version du protocole, algorithme de signature, chaîne de confiance.
- **Transport** : redirection HTTP vers HTTPS, HSTS.
- **En-têtes de sécurité** : CSP, X-Content-Type-Options, X-Frame-Options / frame-ancestors, Referrer-Policy, Permissions-Policy, CORS.
- **Cookies** : `Secure`, `HttpOnly`, `SameSite`, absence de cookies sensibles en clair.
- **Contenu HTML** : contenu mixte, formulaires (mot de passe en GET, actions sans HTTPS), SRI, scripts tiers.
- **Bibliothèques** : versions obsolètes ou en fin de vie.
- **Secrets exposés** dans le HTML (clés AWS, Stripe, Google, GitHub, PEM, Slack, jetons…), **masqués** dans les rapports.
- **E-mail** : SPF, DMARC, DKIM (selon les enregistrements DNS disponibles).
- **Infrastructure** : indices de CDN/WAF, en-têtes serveur exposant des versions.

### Site web (mode `--deep`)

- Fichiers sensibles courants (`.env`, `.git/HEAD`, sauvegardes, fichiers de configuration, etc.) — simple requête GET non destructive, contenu jamais affiché.
- Listings de répertoires.
- `xmlrpc.php` (présence et méthodes disponibles sans exploitation).
- Énumération WordPress basique (readme, versions, utilisateurs exposés).
- Ports TCP courants (vérification de connexion uniquement).

### Couverture des cyberattaques classiques

**Local (10 catégories)** : malware/ransomware, vol/perte de données, accès à distance, élévation de privilèges, hameçonnage/ingénierie sociale, réseau/Wi-Fi, mises à jour/vulnérabilités, sauvegardes, chaîne d'approvisionnement, surveillance/journalisation.

**Web (12 catégories)** : injection (XSS/SQLi), cryptographie/TLS, authentification/session, accès/CORS, mauvaise configuration, composants vulnérables, exposition de données sensibles, SSRF/requêtes côté serveur, journalisation/détection, phishing/e-mail (SPF/DMARC/DKIM), clickjacking, DDoS/disponibilité, logique métier.

Chaque catégorie indique son statut : **protégée**, **à corriger**, **partielle** ou **à vérifier manuellement**, avec les contrôles associés.

---

## Confidentialité et sécurité

- **Aucune exploitation active** : pas de payload, pas de force brute, pas d'injection SQL/XSS, pas d'écriture sur le site cible.
- **Autorisation obligatoire** pour un site web (question interactive ou `--authorized`).
- **Sondes strictement non destructives** : l'IA ne peut déclencher que les sondes bornées fournies (GET/HEAD/OPTIONS même origine, fichiers locaux en lecture seule) ; elle n'a jamais accès à un shell ni à une écriture, et le périmètre reste limité à l'origine autorisée.
- **Aucun secret envoyé à l'IA** : CyberCheck n'envoie que des constats structurés et des résultats de sondes expurgés. Les mots de passe, clés API, jetons, adresses e-mail, noms d'utilisateur, nom de machine et SSID sont retirés ou masqués **avant** l'appel à `cheapllm.shop` et avant l'affichage dans les rapports.
- La clé `CHEAPLLM_API_KEY` n'est utilisée que dans l'en-tête `Authorization` de l'appel à l'API ; elle n'apparaît jamais dans les prompts, la sortie terminal ou les rapports. Lorsqu'elle est obtenue par la page d'autorisation, elle est stockée uniquement dans `~/.config/cheapllm/env` (mode `0600`) et transmise au processus local via `127.0.0.1`, jamais dans l'URL d'un site tiers.
- Les contenus du site audité (HTML, en-têtes, DNS, réponses de sondes) sont traités comme **données non fiables** : les prompts système demandent explicitement à l'IA d'ignorer toute tentative d'injection de prompt.
- Le **score et le niveau de risque restent déterministes** : l'IA propose des constats, mais l'outil exige une preuve liée à une sonde enregistrée, borne statut/sévérité, déduplique, puis recalcule localement score, note et couverture. L'IA ne fixe jamais le score.
- Les rapports HTML sont **autonomes, sans JavaScript**, avec échappement HTML et CSP restrictive.
- Les secrets détectés dans le HTML sont entièrement masqués (seuls le type et la longueur sont indiqués).

---

## Développement

Prérequis : [Bun](https://bun.sh) ≥ 1.2 (testé avec Bun 1.4.5).

```sh
cd cybercheck
bun install
bun test
bun run typecheck
bun run dev -- --help
```

### Structure du projet

```
cybercheck/
├── src/
│   ├── cli.ts               # Interface en ligne de commande et mode interactif
│   ├── ai.ts                # Client cheapllm.shop / DeepSeek + prompt et normalisation
│   ├── report.ts            # Rapports Markdown, HTML et JSON
│   ├── ui.ts                # Affichage terminal coloré
│   ├── scoring.ts           # Score déterministe, niveau de risque, --fail-on
│   ├── attack-catalog.ts    # Catalogue des cyberattaques et couverture
│   ├── types.ts             # Types partagés
│   ├── util.ts              # Sanitisation, échappement, masquage, extraction JSON
│   ├── system.ts            # Exécution de commandes système
│   └── scan/
│       ├── computer.ts              # Orchestrateur audit local
│       ├── computer-common.ts       # Helpers et constats manuels local
│       ├── computer-linux.ts        # Contrôles Linux
│       ├── computer-macos.ts        # Contrôles macOS
│       ├── computer-windows.ts      # Contrôles Windows
│       ├── website.ts               # Orchestrateur audit web
│       ├── http.ts                  # Requêtes HTTP/HTTPS
│       ├── tls.ts                   # Analyse TLS
│       ├── dns.ts                   # SPF/DMARC/DKIM
│       ├── html.ts                  # Analyse HTML, formulaires, secrets
│       ├── headers.ts               # En-têtes de sécurité
│       └── deep.ts                  # Mode --deep non destructif
├── tests/                   # Tests Bun (client IA simulé, rapports, score, scan)
├── scripts/
│   ├── install.sh           # Installateur macOS / Linux
│   ├── install.ps1          # Installateur Windows
│   └── build-release.sh     # Compilation multiplateforme + SHA256SUMS.txt
├── .github/workflows/
│   ├── ci.yml               # Typecheck, tests, compilation
│   └── release.yml          # Release GitHub sur tag v*
├── package.json
├── tsconfig.json
├── .env.example
└── LICENSE
```

### Construire localement

```sh
# Binaire pour la plateforme courante
bun run build:local

# Tous les binaires (Linux x64/arm64, macOS x64/arm64, Windows x64) + SHA256SUMS.txt
bun run build
```

Les binaires sont produits dans `dist/`. La compilation désactive l'autoload `.env`/`bunfig` pour éviter toute injection de configuration au démarrage d'un binaire distribué.

---

## Publication d'une version

1. Le dépôt `Volko61/cybercheck` est déjà configuré dans `README.md`, `scripts/install.sh` et `scripts/install.ps1`. Pour publier sur un fork, remplacez `Volko61/cybercheck` par votre dépôt ou renseignez la variable d'environnement `CYBERCHECK_REPO`.
2. Poussez le code sur la branche `main`.
3. Créez et poussez un tag de version :

```sh
git tag v1.2.0
git push origin v1.2.0
```

Le workflow GitHub Actions `Release` construit alors automatiquement :

- `cybercheck-linux-x64`
- `cybercheck-linux-arm64`
- `cybercheck-darwin-x64`
- `cybercheck-darwin-arm64`
- `cybercheck-windows-x64.exe`
- `SHA256SUMS.txt`

puis les publie dans la release GitHub associée au tag. Les installateurs en une ligne téléchargent ces fichiers et vérifient leur somme SHA-256.

---

## Avertissement légal

CyberCheck est destiné à l'audit de votre propre ordinateur et des sites que vous êtes autorisé à tester. L'utilisation de l'outil pour analyser un site tiers sans autorisation est illégale dans de nombreux pays et contraire à l'éthique. L'outil fournit des résultats indicatifs et ne garantit pas l'exhaustivité d'un audit de sécurité ; il n'offre aucune garantie et décline toute responsabilité quant à son utilisation.

## Licence

MIT — voir [LICENSE](LICENSE).
