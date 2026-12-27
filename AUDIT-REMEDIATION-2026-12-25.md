# Audit et remédiation du dépôt — SecuCorp CEH Blue Team / Wazuh (INC-2026-001)

**Date :** 2026-12-25 (UTC)  
**Périmètre audité :** dépôt `https://github.com/dirdaymi/ceh-secucorp` (clone local d'analyse, `main` = `52b8765`, branche `ceh-wazuh` = `9805e46`, diff vide entre les deux) et relevé lecture seule des 5 clones VMware.  
**Branche de remédiation :** `audit/remediation` dans `C:\Users\amlou\Documents\ceh-secucorp-remediation` (créée depuis `52b8765`). **Aucun push, aucune VM démarrée/arrêtée/modifiée, aucun secret reproduit dans les documents.** Toutes les propositions sont des modifications de fichiers locaux.

---

## 1. Synthèse

Le dépôt se présentait comme un SOC Wazuh opérationnel ayant détecté un incident, avec 8 à 27 règles, des preuves forensiques et un rapport de 30 pages. L'audit montre que :

- **Ce qui est établi** : 5 clones liés existent ; Wazuh **v4.11.2** est installé et 4 services sont `active` sur le clone SIEM (`10.10.0.10`) ; les ports 1514, 1515, 443 et 55000 écoutent ; **2 agents sont déclarés** sur le Manager (ID 001 `server`, ID 002 `sift`, IP `any`) ; Kali répond sur `172.16.1.223`.
- **Ce qui n'est pas établi** : aucun agent n'est prouvé actif sur sa cible ; aucune simulation Red/Blue n'a été exécutée ; aucune alerte réelle, aucune capture de dashboard, aucune acquisition disque/mémoire, aucun snapshot `J0-reference` ; `C:\Evidence\SecuCorp` est vide (3 dossiers vides).
- **Ce qui était faux ou dangereux dans le dépôt** : trois architectures contradictoires ; Server décrit en Windows/Sysmon/AD alors que le `.vmx` est AlmaLinux ; règles/décodeurs non fonctionnels ; scripts non exécutables ; secrets commités ; `.gitignore` cassé ; captures présentées comme « VRAIES » alors qu'il s'agit d'écrans de login, de doublons et de PNG 1×1 ; timeline incohérente ; rapports L1 contradictoires.

### Gravités utilisées

| Niveau | Signification |
|--------|---------------|
| **Bloquant** | Rend une affirmation fausse, expose un secret ou empêche l'exécution correcte |
| **Majeur** | Incohérence fonctionnelle ou documentaire importante |
| **Mineur** | Qualité, cohérence de nommage, risque de confusion |

---

## 2. Faits vérifiés (lecture seule, 2026-12-25)

| Élément | Constat | Source |
|---------|---------|--------|
| Clones | `SecuCorp-Clones\{siem-secucorp-ceh-blue, sift-secucorp-ceh-blue, Server-ceh-blue, kali-ceh-blue, Metasploitable2-Linux-ceh-blue}` présents | `vmrun list`, inspection `.vmx` |
| État au relevé | SIEM, SIFT, Server, Kali allumées ; Metasploitable2 arrêtée | `vmrun list` |
| IP | SIEM `10.10.0.10`, SIFT `10.10.0.11`, Kali `172.16.1.223` ; Server non confirmée (VMware Tools ne répondent pas) ; Metasploitable2 non confirmée (arrêtée) | `vmrun getGuestIPAddress` |
| OS Server | `.vmx` = `almalinux-64`, disque `AlmaLinux-cl2.vmdk` → **AlmaLinux**, pas Windows | lecture `.vmx` |
| RAM | SIEM 4096 Mo, SIFT 4096 Mo, Server 2048 Mo, Kali 2048 Mo, Metasploitable2 512 Mo ; 4 VM allumées = **12 Go** | `memsize` des `.vmx` |
| Snapshots | **0** sur les 5 clones ; aucun `J0-reference` | `vmrun listSnapshots` |
| Réseau | VMnet10 (`ethernet0.connectionType = "custom"`) ; Server et Kali ont une 2e carte déclarée (`ethernet1.present = "TRUE"`) | `.vmx` |
| Wazuh | v4.11.2 ; `wazuh-manager`, `wazuh-indexer`, `wazuh-dashboard`, `filebeat` : 4 × `active` | `captures/REAL/siem_terminal_20261225_093326.txt`, `siem_wazuh_status_20261225_095300.txt` |
| Ports | 1514, 1515, 443, 55000 en écoute | `captures/REAL/siem_wazuh_status_20261225_095300.txt` |
| Agents | ID 001 `server`, groupe `linux-web` ; ID 002 `sift`, groupe `forensic` ; IP `any` | sortie `manage_agents -l` archivée |
| Stockage preuves | `C:\Evidence\SecuCorp` : 3 dossiers vides (`captures`, `original`, `work`) | inspection système de fichiers |
| Outils d'audit | Python 3.11, `pdflatex`, Git Bash (validation `bash -n`) disponibles ; `jq`, `pandoc`, `yara` absents | vérification locale |

**Non vérifié (limites) :** contenu des systèmes de fichiers invités (aucun accès SSH effectué — identifiants non utilisés), validation à l'exécution des règles sur le Manager (`wazuh-analysisd -t` / `wazuh-logtest` non joués), état réel des groupes d'agents et de `ossec.conf` sur le SIEM au-delà des sorties archivées.

---

## 3. Constats détaillés et corrections

### 3.1 Sécurité des secrets

| # | Constat | Gravité | Action dans la branche | Reste à faire |
|---|---------|---------|------------------------|---------------|
| S-1 | `forensics/evidence/agent_keys.csv` versionné : contient les clés d'agents (ID 001 et 002) | **Bloquant** | Fichier supprimé (`git rm`) ; `.gitignore` le bloque nommément | **Rotation** des clés des agents 001/002 sur le Manager et ré-enrôlement ; purge de l'historique Git public |
| S-2 | `CONFLICTS_ET_CORRECTIONS.md` contenait des mots de passe en clair (comptes VM et lançait des commandes `sudo -S` / `sshpass`) | **Bloquant** | Document réécrit sans aucun secret ni commande contenant un secret | **Rotation** des mots de passe concernés (hôte, SIEM, SIFT, Server) ; purge d'historique ; vérifier les accès |
| S-3 | `.gitignore` : motif `forensique/evidence/` (faute de frappe, dossier inexistant) ne bloquait rien de forensics/evidence, motifs peu ciblés | **Majeur** | Réécrit : `*.vmdk`, `*.vmem`, `*.vmss`, `*.vmsn`, `*.raw`, `*.E01`, `*.pcap`, `forensics/evidence/agent_keys.csv`, `SHA256_*.txt`, `*.pass`, `*.kdbx`, `*password*`, `*secret*`, etc. ; les CSV de preuves légitimes restent versionnés | Vérifier `git check-ignore` sur les futurs fichiers d'acquisition |
| S-4 | `02-Playbook/PA3-Regles-detection.md` : exemple `sshpass -p <mot de passe littéral>` | Mineur | Remplacé par `<VAULT:test-password>` | — |

> [!danger] Les secrets retirés de la branche restent dans l'historique Git public. Tant que la rotation et la purge de l'historique (ex. `git filter-repo` puis force-push coordonné) ne sont pas faites, considérer ces secrets comme compromis. La purge d'historique est une opération destructive sur le dépôt distant : elle nécessite votre accord explicite.

### 3.2 Détection Wazuh (`siem/`)

| Fichier | Constat | Gravité | Action effectuée |
|---------|---------|---------|------------------|
| `siem/rules/secucorp_rules.xml` | Ancienne version : 8 règles annoncées mais IDs/parents faux ou incohérents (ex. `if_sid 5732–5735` inexistants pour useradd/crontab/authorized_keys ; `31108` = « Ignored URLs » et non attaque ; `5710` seul pour les échecs SSH ; blocs `<mitre>` mal formés) ; règle 100113 « volume sortant » sans télémétrie réseau | **Bloquant** | Réécrit : **23 règles** IDs 100101–100140, IDs uniques ; parents corrigés d'après le ruleset 4.11.2 (SSH 5710/5716 → brique 100120, succès 5715 ; 5902 création de compte ; 2960/2961 ajout groupe ; 2832/2833 crontab ; FIM 550/553/554 avec champs `file`/`sha256` ; web 31100 + `<url>` ; 91802 PowerShell ; 60105/60106/60109/60113/60117/60228/61138/61603/61615/61465–61476/61513/61671 pour les règles Windows) ; `same_srcip` + `frequency`/`timeframe` ; `<mitre><id>T…</id></mitre>` ; règles Windows explicitement marquées non déployables (aucune VM Windows) ; règle 100140 YARA via décodeur `secucorp-yara-ar`. **Non validé sur le Manager** |
| `siem/rules/secucorp_ioc_rules.xml` | Doublons d'IDs 100201–100204 avec un autre fichier ; champs inexistants (`file.path`, `file.md5`) ; dépendance Zeek 86601 inexistante | **Bloquant** | Réécrit : 4 règles 100201–100204 ; `<list field="srcip" lookup="address_match_key">` et `<list field="sha256" lookup="match_key">` ; 100202 sur FIM 554/550 ; 100203 nom de webshell ; 100204 Windows inactif. Listes à déclarer dans `<ruleset>` |
| `siem/decoders/secucorp_decoders.xml` | XML invalide (regex `(?P<url>…)` non échappée dans un décodeur) ; décodeur PowerShell inutile | **Bloquant** | Réécrit : décodeur unique `secucorp-yara-ar` (`program_name` `^yara-ar$`, `prematch` `^YARA_MATCH `, regex PCRE2 file/sha256, `<order>file, sha256</order>`) ; valide XML |
| `siem/agents/agent.conf.example` | Groupes fictifs `windows`, `dc`, `srv-ad`, `pc-user`, `srv-web` ; configuration non applicable | **Majeur** | Réécrit pour le groupe réel `linux-web` (FIM `/var/www/html`, `/var/spool/cron`, `/root/.ssh`, `/var/log` ; localfiles auth/secure/syslog/messages/apache2/httpd) ; s'installe dans `etc/shared/linux-web/agent.conf` |
| `siem/lists/secucorp-ioc-hash`, `siem/lists/secucorp-ioc-ip` | Commentaires `#` en tête (non conformes au format CDB `clé:valeur` tel qu'attendu par le Manager) ; contenu = hashes de fichiers de test SIFT et IP `10.10.0.99` présentés comme IoC | **Majeur** | Réécrits au format CDB strict (`clé:valeur`, une entrée par ligne, sans commentaire) ; contenu conservé mais **requalifié comme indicateurs de test** (libellés `EICAR_test_com_EV-011`, etc.) ; à remplacer après la simulation réelle |
| `siem/dashboards/secucorp_dashboard.json` | JSON valide ; 6 visualisations | — | Conservé tel quel ; aucune capture réelle associée |
| `01-Architecture/Mapping-CEH-MITRE-Wazuh.md`, `04-Livrables/modeles/*` | Modèles cohérents mais fondés sur l'ancien mapping (8 règles, 12 détections) | Mineur | Bandeau « document hérité » ajouté pour `Mapping-CEH-MITRE-Wazuh.md` ; les modèles restent des gabarits |

### 3.3 Scripts Wazuh (`scripts/wazuh/`)

| Fichier | Constat | Gravité | Action effectuée |
|---------|---------|---------|------------------|
| `setup-ceh-rules.sh` | Ancienne version : copie de doublons, `sed` fragile sur `ossec.conf`, listes non déclarées dans `<ruleset>`, pas de validation, pas d'Active Response | **Bloquant** | Réécrit : chemins relatifs au dépôt, sauvegarde d'`ossec.conf`, copie des 2 fichiers de règles + décodeur + 2 listes + `agent.conf`, insertion des listes dans `<ruleset>` et de la commande/Active Response `secucorp-yara-scan` avant `</ossec_config>` (via Python et vérification XML), validation `wazuh-analysisd -t`, rollback en cas d'échec, redémarrage, journal UTC. Syntaxe `bash -n` OK |
| `enroll-agent-linux.sh` | Ancienne version : insertion de blocs XML après `</ossec_config>` (XML invalide), `serveur` en placeholder, mot de passe en clair, `agent-auth` sans mot de passe, pas de gestion de groupe | **Bloquant** | Réécrit : gestion des groupes `linux-web|forensic`, lecture du mot de passe via `WAZUH_AUTHD_PASSWORD` ou prompt masqué, `agent-auth -m … -p 1515 -P … -G <groupe>`, installation optionnelle de YARA + Active Response depuis `REPO_DIR`, ne modifie pas les blocs FIM locaux (poussés par `agent.conf`). `bash -n` OK |
| `active-response-yara.sh` | Ancienne version : lisait `$1..$4` (obsolète en Wazuh 4.x : JSON sur stdin), extraction non fiable | **Bloquant** | Réécrit : lecture du JSON stdin par `python3`, extraction `parameters.alert.syscheck.path`, règle, agent ; contrôle de périmètre, SHA-256, copie en quarantaine (sans supprimer l'original), scan YARA, émission syslog `YARA_MATCH file=… sha256=… rules=…` (décodée par `secucorp-yara-ar` → règle 100140), journalisation UTC. `bash -n` OK |
| `deploy-wazuh-server.sh` | Ancienne version : placeholders `<VAULT:…>` dans le code, chemins `/vagrant` et `~/ceh-secucorp`, `wazuh-version` inexistant, mot de passe affiché dans le log | **Bloquant** | Réécrit : chemins relatifs au dépôt, détection d'installation existante, configuration `authd.pass` (root:wazuh 640) et `use_password=yes` uniquement depuis `WAZUH_AUTHD_PASSWORD`, ajout `logall_json` et groupes `linux-web`/`forensic`, appel `setup-ceh-rules.sh`, aucun secret journalisé. `bash -n` OK |
| `enroll-agent-windows.ps1` | Cible Windows inexistante dans le lab ; entretient la confusion Server Windows | **Majeur** | **Supprimé** (`git rm`) ; à recréer si une VM Windows est ajoutée un jour |

### 3.4 Scripts VMware (`scripts/vmware/`)

| Fichier | Constat | Gravité | Action effectuée |
|---------|---------|---------|------------------|
| `01-clone-source-vms.ps1` | Cibles de clonage ne correspondaient pas aux 5 clones réels ; chemins génériques | **Majeur** | Réécrit : sources → clones réels `-ceh-blue`, refus des chemins `ARTEX`, contrôle `vmrun list` avant clonage, idempotence (clone existant ignoré). Syntaxe PowerShell OK |
| `phase-a-siem.ps1` | Absent ou incomplet selon les versions ; gestion RAM/phase à fiabiliser | **Majeur** | Réécrit : phases A/A2/B/C sur les 5 clones réels, RAM lue dans les `.vmx`, contrôle du cumul (`-MaxRamGo`, défaut 10 Go), refus Kali + SIFT simultanées, actions `start`/`stop`/`status`. Syntaxe PowerShell OK |
| `02-phase-a-siem.ps1` | Doublon obsolète de `phase-a-siem.ps1` | Majeur | **Supprimé** (`git rm`) |
| `03-phase-c-acquire.ps1` | Ancienne version : créait un snapshot `J0-reference` **pendant** l'acquisition (contraire à la démarche : le snapshot doit précéder l'attaque et un snapshot post-attaque fige l'état compromis), copiait `.vmem` sans vérifier l'état de la VM, `$LASTEXITCODE` non testé après `vmrun`, hash non en flux, horodatage local | **Bloquant** | Réécrit : aucun snapshot créé ; exige VM arrêtée ou suspendue (`-IncludeMemory` suspend la VM et la laisse suspendue) ; copie `.vmdk`/`.vmx`/`.nvram` (et `.vmem`/`.vmss` seulement si VM suspendue/allumée) ; contrôle `vmrun` immédiat ; SHA-256 source/copie + manifeste CSV et rapport dans `C:\Evidence\SecuCorp\<clone>\` ; `-SkipSourceHash` explicite et tracé ; horodatage UTC. Syntaxe PowerShell OK |
| `phase-c-acquire.ps1` | Doublon obsolète de `03-phase-c-acquire.ps1` | Majeur | **Supprimé** (`git rm`) |
| `check-vms.ps1` | Contrôles lecture seule ; pas de secret | — | Conservé tel quel |

### 3.5 Documentation et données

| Fichier | Constat | Gravité | Action effectuée |
|---------|---------|---------|------------------|
| `README.md` | Annonçait 10.10.10.x mélangé à 10.10.0.x, Server Windows, 12+ règles, livrables prêts, 8 règles ; ne signalait ni l'absence de simulation ni les secrets | **Majeur** | Réécrit : statut honnête, architecture réelle, 5 clones, règles 23+4, secrets, livrables (L1 brouillon), interdiction live sans accord |
| `01-Architecture/Valeurs-de-reference.md` | Source unique fausse : `10.10.10.0/24`, `srv-web`/`pc-user`, Server Windows, `<VAULT>` pour certains comptes, aucune réalité constatée | **Bloquant** | Réécrit : faits observés, architecture canonique `10.10.0.0/24`, tableau des IP et RAM réelles, groupes réels, version 4.11.2, budget RAM réel, secrets/rotation, statut des acquis |
| `EXIGENCES_ET_TACHES.md` | Déclarait « Réalisé » le SOC, la détection, les preuves, le rapport 30 pages, le push ; citait 8 règles et `local_rules.xml` | **Bloquant** | Réécrit : statut ✅/🟡/🔴 par exigence avec preuve, tâches faites (limitées), TR-00 à TR-11 restantes, contraintes |
| `CONFLICTS_ET_CORRECTIONS.md` | Contenait des **mots de passe en clair**, des commandes dangereuses et un titre « exécution immédiate » ; n'était pas un registre fiable | **Bloquant** | Assaini (aucun secret), transformé en registre C-01 à C-15 avec traitement et reste à faire ; renvoie au présent audit |
| `captures/INDEX.md` | Déclarait 5 « VRAIES » captures (dont `sift_terminal.txt` et `server_terminal.txt` inexistants, un dashboard qui n'en est pas un) | **Bloquant** | Réécrit : inventaire réel CAP-001 à CAP-010 (tailles, contenu vérifié), statut ⚠️/❌/✅, liste des fichiers annoncés absents, captures à produire |
| `forensics/evidence/Timeline-UTC.csv` | Timeline EV-001..EV-025 impossible : preuves à 08:59–09:00 avant démarrage du SIEM (09:12) et des agents (09:20) ; EV-025 avant EV-001 ; chemins de preuve inexistants ; présente comme une chronologie d'attaque | **Bloquant** | Réécrite en **journal de vérifications** V-001 à V-012 du 2026-12-25 (statut `verifie`/`a_traiter`/`non_reverifie`, preuves existantes) |
| `forensics/evidence/IoC.csv` | Hashes de fichiers de test SIFT présentés comme IoC d'incident, avec `evidence_id` EV-xxx et règles `R-1001xx` inexistantes | **Bloquant** | Réécrit : 6 lignes `IOC-001`–`IOC-006` requalifiées `test_uniquement`, source = fichiers de test SIFT / simulateur, sans fausses références de preuve |
| `docs/04-Livrables/latex/main.tex` | Affirmait un incident du 2026-12-14 (30 pages) non exécuté ; architecture 10.10.10.x | **Bloquant** | Réécrit en rapport d'**état d'avancement (brouillon non validé)** : vérifié / non établi / écarts / règles corrigées / preuves honnêtes / plan P0–P4 ; recompilé en `L1-etat-avancement-INC-2026-001.pdf` (pdflatex, 2 passes) |
| `docs/04-Livrables/L1-rapport-incident.md` | Marquée « Rapport final » tout en étant un gabarit vide ; architecture 10.10.10.x et VM fictives | **Majeur** | Requalifié brouillon non validé ; contexte/périmètre/architecture alignés sur le réel ; placeholders conservés |
| `docs/04-Livrables/L2-doc-technique-siem.md` | Architecture 10.10.10.x, VM Windows/AD inexistantes, 12 règles, groupes fictifs | **Majeur** | Réécrit : schéma réel, Wazuh 4.11.2, groupes `linux-web`/`forensic`, règles 23+4 et limites, Active Response, sources prévues (non collectées) |
| `docs/04-Livrables/L6-fiches-tracabilite.md` | Registre EV-001..EV-025, intégrité « préservée », ClamAV/YARA/TSK présentés comme faits | **Majeur** | Réécrit : 5 empreintes de fichiers de test (TF-001..TF-005), résultats non rejoués et sans sorties archivées, ce qui reste à produire, règles de traçabilité |
| `docs/04-Livrables/L7-plan-soutenance.md` | Plan supposant alertes et preuves existantes | Mineur | Bandeau ajouté + diapo 5 corrigée (23+4 règles, non validées) |
| `00-INDEX.md` | Lien vers `Rapport-incident` supprimé ; référence aux 8 règles ; pas de mention de l'audit | Mineur | Mis à jour (audit, brouillon L1, statut réel, réseau `10.10.0.0/24`) |
| `01-Architecture/Dossier-architecture.md`, `01-Architecture/Mapping-CEH-MITRE-Wazuh.md`, `02-Playbook/*.md` (13 fichiers), `investigation/requetes.md` (total 16 fichiers) | Scénario historique 10.10.10.x / `srv-web`/`srv-ad`/`pc-user` / Server Windows ; non applicable au lab réel | Majeur | **Bandeau « document hérité »** ajouté en tête renvoyant vers `Valeurs-de-reference.md` et le présent audit ; contenu conservé pour l'historique (réécriture complète hors périmètre de ce patch) |
| `02-Playbook/PA3-Regles-detection.md` | Exemple avec mot de passe littéral (voir S-4) | Mineur | Mot de passe remplacé par `<VAULT:test-password>` |
| `tout-le-projet.txt` | Brouillon d'architecture 10.20.0.x + WireGuard, contradictoire avec tout le reste | Majeur | **Supprimé** (`git rm`) |
| `04-Livrables/Rapport-incident.md`, `04-Livrables/Rapport-incident-INC-2026-001.pdf`, `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf`, `docs/04-Livrables/latex/L1-rapport-incident-INC-2026-001.pdf` | Rapports L1 concurrents (30/9/6 pages) affirmant un incident non exécuté | **Bloquant** | **Supprimés** (`git rm`) ; remplacés par le brouillon d'état d'avancement |
| Autres annexes (`03-Equipe/`, `04-Livrables/` modèles, `05-Annexes/`, `forensics/templates/`, `forensics/*.py`) | Non auditées ligne à ligne ; certaines citent l'ancien scénario ou des preuves absentes | Mineur / Majeur | Signalées dans ce registre ; à reprendre au fil de la rédaction finale. Les scripts Python et modèles n'ont pas été modifiés |

---

## 4. Fichiers ajoutés, supprimés, modifiés dans `audit/remediation`

**Ajoutés :** `docs/04-Livrables/latex/L1-etat-avancement-INC-2026-001.pdf` (recompilé), `AUDIT-REMEDIATION-2026-12-25.md` (ce fichier).

**Supprimés :** `forensics/evidence/agent_keys.csv`, `tout-le-projet.txt`, `04-Livrables/Rapport-incident.md`, `04-Livrables/Rapport-incident-INC-2026-001.pdf`, `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf`, `docs/04-Livrables/latex/L1-rapport-incident-INC-2026-001.pdf`, `scripts/vmware/02-phase-a-siem.ps1`, `scripts/vmware/phase-c-acquire.ps1`, `scripts/wazuh/enroll-agent-windows.ps1`.

**Réécrits intégralement :** `.gitignore`, `README.md`, `00-INDEX.md`, `01-Architecture/Valeurs-de-reference.md`, `EXIGENCES_ET_TACHES.md`, `CONFLICTS_ET_CORRECTIONS.md`, `captures/INDEX.md`, `forensics/evidence/Timeline-UTC.csv`, `forensics/evidence/IoC.csv`, `docs/04-Livrables/L1-rapport-incident.md`, `docs/04-Livrables/L2-doc-technique-siem.md`, `docs/04-Livrables/L6-fiches-tracabilite.md`, `docs/04-Livrables/latex/main.tex`, `siem/rules/secucorp_rules.xml`, `siem/rules/secucorp_ioc_rules.xml`, `siem/decoders/secucorp_decoders.xml`, `siem/agents/agent.conf.example`, `siem/lists/secucorp-ioc-ip`, `siem/lists/secucorp-ioc-hash`, les 4 scripts `scripts/wazuh/*.sh`, `scripts/vmware/01-clone-source-vms.ps1`, `scripts/vmware/03-phase-c-acquire.ps1`, `scripts/vmware/phase-a-siem.ps1`.

**Modifiés partiellement :** bandeau hérité sur `01-Architecture/Dossier-architecture.md`, `01-Architecture/Mapping-CEH-MITRE-Wazuh.md`, `02-Playbook/*.md` (13), `investigation/requetes.md` ; `docs/04-Livrables/L7-plan-soutenance.md`.

**Non modifiés :** `check-vms.ps1`, `siem/dashboards/secucorp_dashboard.json`, `forensics/rules/secucorp_malware.yar`, scripts Python `forensics/*.py`, modèles `04-Livrables/modeles/*`, `forensics/templates/*`, `03-Equipe/*`, `05-Annexes/*`, `captures/REAL/*`, `captures/ARCHI/*`.

---

## 5. Validations exécutées (locales, sans VM)

| Contrôle | Résultat |
|----------|----------|
| XML (`siem/agents/agent.conf.example`, `siem/decoders/*.xml`, `siem/rules/*.xml`) | 4/4 valides |
| JSON (`siem/dashboards/secucorp_dashboard.json`, `04-Livrables/modeles/ioc_stix.json`) | 2/2 valides |
| CSV (`forensics/evidence/*.csv`, modèles/templates) | 6/6 analysables, colonnes cohérentes, 6 et 12 lignes pour IoC et Timeline |
| Listes CDB | format `clé:valeur` strict (1 ligne IP, 5 lignes hash), aucun commentaire |
| Règles Wazuh | 27 IDs uniques (23 + 4) ; balises `<mitre><id>` au format `Txxxx(.xxx)` ; **validation fonctionnelle non faite** (pas de `wazuh-logtest`/`wazuh-analysisd -t` hors VM) |
| PowerShell (`Parser::ParseFile`) | 4/4 scripts valides |
| Bash (`bash -n`) | 4/4 scripts valides |
| LaTeX | `pdflatex` 2 passes, code 0 ; PDF 181 386 octets généré |
| Secrets | recherche des anciennes valeurs (`admin***` valeur retiree, `sshpass -p`, `agent_keys.csv`) : absentes des fichiers de travail hors mentions/documentation de rotation |

---

## 6. Plan d'exécution live (à valider avant toute action VM)

Chaque phase exige un **accord explicite** ; aucune n'a été exécutée. Les VM ne doivent jamais être manipulées sans vérifier les chemins (`SecuCorp-Clones`, interdiction ARTEX).

### P0 — Infrastructure et réseau

1. Arrêter proprement les VM hors phase (Kali et SIFT ne doivent pas être allumées ensemble). État actuel : 4 VM allumées (12 Go), hors procédure.
2. `kali-ceh-blue` : retirer/désactiver la carte hors VMnet10, fixer `10.10.0.40` ; vérifier `ip -4 addr`.
3. `Server-ceh-blue` : confirmer l'IP `10.10.0.5`, désactiver la 2e carte si inutile, démarrer les VMware Tools ; confirmer qu'il s'agit d'AlmaLinux et non Windows.
4. `Metasploitable2-Linux-ceh-blue` : confirmer `10.10.0.20` après démarrage.
5. Vérifier l'absence de sortie Internet sur VMnet10 (test `curl` depuis une VM, règles hôte).
6. Prendre un snapshot `J0-reference` sur les cibles **avant** toute simulation (`vmrun snapshot`), puis vérifier avec `listSnapshots`.

### P1 — Sécurité et secrets

1. Rotation du mot de passe `authd` sur le Manager, des clés d'agents 001/002 (supprimer puis ré-enrôler), des mots de passe des VM exposés dans l'ancien `CONFLICTS`.
2. Ranger les nouveaux secrets dans le coffre KeePassXC ; définir `WAZUH_AUTHD_PASSWORD` au moment de l'enrôlement uniquement.
3. Purge de l'historique Git (souvent `git filter-repo --path forensics/evidence/agent_keys.csv --invert-paths` + réécriture du fichier `CONFLICTS`) puis force-push coordonné — **opération destructive, accord requis**.

### P2 — Déploiement et validation des règles

1. Sur le SIEM (10.10.0.10) : récupérer la branche de remédiation (sans les secrets), exécuter `deploy-wazuh-server.sh` puis `setup-ceh-rules.sh` (chemins relatifs au dépôt).
2. Vérifier `wazuh-analysisd -t` puis `wazuh-logtest` sur des échantillons synthétiques (lignes sshd échec/succès, sudo, useradd, crontab, accès Apache, JSON syscheck FIM, ligne `YARA_MATCH`).
3. Enrôler les agents : Server + Metasploitable2 (groupe `linux-web`), SIFT (`forensic`) via `enroll-agent-linux.sh` ; installer YARA et `active-response-yara.sh` sur les cibles `linux-web`.
4. Sur le Manager : `agent_control -l` doit montrer les agents `Active` ; capturer la sortie et le dashboard (navigateur) ; enregistrer dans `captures/`.
5. Mettre à jour `Valeurs-de-reference.md` et `captures/INDEX.md` avec les IP confirmées et les captures réelles.

### P3 — Simulation contrôlée (phase B)

1. Démarrer siem + Metasploitable2 + Server (+ Kali seulement pendant la fenêtre d'attaque) via `phase-a-siem.ps1` ; respecter le budget RAM.
2. Journaliser chaque commande avec `date -u` dans un journal opérateur (hors dépôt ou à commiter sans secret).
3. Séquence progressive sur cibles autorisées : reconnaissance/scan (`nmap`), brute force SSH contrôlé (mot de passe de test hors dictionnaire réel), dépôt d'un fichier PHP de test dans `/var/www/html`, ajout `authorized_keys` de test, modification crontab de test, tentative d'effacement de log de test, fichier EICAR de test sur une cible `linux-web` pour l'Active Response YARA.
4. Après chaque étape : capturer la ligne d'alerte Wazuh et le dashboard ; noter règle, niveau, horodatage UTC, machine ; arrêter Kali dès la fin de la fenêtre.
5. Comparer attendu/détecté ; corriger les règles (faux positifs/négatifs) avec `wazuh-logtest` puis redéployer.

### P4 — Acquisition, analyse, rapport

1. Arrêter proprement les VM cibles (ou les suspendre pour la mémoire), exécuter `03-phase-c-acquire.ps1 -VmFolder <clone> [-IncludeMemory]`.
2. Vérifier les manifestes `acquisition-*.csv` (SHA-256 source = copie, statut OK) ; archiver hors Git sous `C:\Evidence\SecuCorp\`.
3. Sur SIFT (seule) : analyser les copies (Volatility 3, TSK, Plaso, YARA, ClamAV), hacher avant/après, conserver les sorties dans `captures/FORENSIC/`.
4. Remplacer les indicateurs de test dans `siem/lists/` par les IoC réels et redéployer.
5. Remplir la timeline d'attaque (événements horodatés UTC issus du SIEM et des traces), les fiches EV-nnn, puis rédiger le rapport L1 final et mettre à jour `main.tex`/PDF.

---

## 7. Ce qui reste explicitement non fait

- Aucune rotation ni purge d'historique des secrets (nécessite des actions sur le Manager, les VM et le dépôt distant).
- Aucun déploiement des règles/scripts sur le SIEM ni validation `wazuh-logtest`.
- Aucun enrôlement/activation d'agent, aucune simulation, aucune capture réelle, aucune acquisition.
- Réécriture complète des annexes `03-Equipe/`, `05-Annexes/` et des modèles `04-Livrables/modeles/` (seuls les bandeaux/audit les signalent).
- Aucun push GitHub (volontaire).

---

## 8. Exécution live (2026-12-26/27) — journal des actions réalisées

> Accord explicite « total authz » donné par l'opérateur le 2026-12-26. Toutes les actions ci-dessous ont été réellement exécutées et sont prouvées par les captures de `captures/SOC/`, `captures/FORENSIC/` et `C:\Evidence\SecuCorp\`.

### 8.1 P0 — Infrastructure, réseau, horloges

| Action | Résultat |
|--------|----------|
| Kali : carte parasite supprimée du `.vmx` (`ethernet1.*` retirés), `ethernet0.present` ajouté (absent d'origine), IP statique `10.10.0.40/24` (NM keyfile), sshd activé, clé publique injectée, hostname `kali-ceh-blue` | SSH par clé OK ; pas de sortie Internet ; ping SIEM/Server OK |
| Server : 2e carte retirée du `.vmx`, connexion NM `10.10.0.5/24`, timezone UTC, horloge resynchronisée (dérive ~11 min constatée) | SSH OK, agent 005 Active |
| Metasploitable2 : config statique `10.10.0.20/24` posée hors ligne (disque attaché temporairement à SIFT) | Ping/SSH OK (msfadmin) |
| SIEM/SIFT : netplan `/27` → `/24`, tunnel wg0 du SIEM désactivé et retiré | Pas de route par défaut sur tout le lab ; isolation confirmée |
| Snapshots `J0-reference` pris sur Server, Kali, Metasploitable2 AVANT simulation | `vmrun listSnapshots` : 1 snapshot chacun |

### 8.2 P1 — Secrets

| Action | Résultat |
|--------|----------|
| Rotation mots de passe OS (SIEM `louki-abdelhamid`, Server `louki`, SIFT `sansforensics`) : 20 caractères aléatoires | Vérifiés par reconnexion SSH ; stockés hors dépôt |
| Nouveau mot de passe `authd` (28 caractères), `/var/ossec/etc/authd.pass` 640 root:wazuh, `use_password=yes` | Enrôlements suivants protégés |
| Agents 001/002 supprimés, ré-enrôlés : **005 `server`** (linux-web), **006 `sift`** (forensic) | `agent_control -l` : Active |
| Historique Git rechargé (commit racine unique) + force-push ; branche distante `ceh-wazuh` supprimée | Dépôt public sans secrets ; résidu `refs/pull/1..3` documenté |

### 8.3 P2 — Déploiement et validation

- Règles (23+4), décodeur `secucorp-yara-ar`, listes CDB, `agent.conf` (linux-web), Active Response `secucorp-yara-scan` déployés ; `wazuh-analysisd -t` OK.
- **Corrections live** (committées) : déclaration XML refusée par analysisd ; CDB en LF strict ; `etc/lists` en 770 ; `100120` → `if_sid 5760` (renumérotation sshd 4.11.2) ; `timeframe` de 100103 retiré (refusé par wazuh-logtest) ; webroot réel `/usr/share/nginx/html` dans 100111/100203/AR ; agent.conf : + nginx access.log, /var/log/cron, journal AR ; copie de tous les `.xml` de `siem/rules/` ; commande AR déclarée dans `etc/shared/ar.conf`.
- YARA **4.5.2** installé sur le Server (rpm CRB + protobuf-c, sans Internet) ; `secucorp_malware.yar` corrigé (`$__POST` → `$_POST`, `$file_put_contents` référencé, regex bornées).
- `wazuh-logtest` : échantillons conformes → 100101/103/110/120/131/134/140/202/203 validés. FIM non testable via logtest (decodeur interne) → validé en live.

### 8.4 P3 — Simulation contrôlée (journal UTC dans `captures/SOC/ATT-*`)

| Règle | Compteur final | Démonstration |
|-------|----------------|---------------|
| 100120 (échec SSH) | 18 | hydra depuis Kali |
| 100101 (brute force corrélation) | 2 | 8 échecs/120 s depuis 10.10.0.40 |
| 100103 (succès après brute force) | 1 | SSH réussi de louki depuis Kali |
| 100110 (SQLi web) | 3 | curl UNION SELECT sur nginx |
| 100111 (nouveau PHP webroot) | 4 | info2.php ajouté (FIM realtime) |
| 100131/100139 (compte/groupe) | 1/1 | useradd backdoor ; gpasswd wheel |
| 100134 (crontab) | 1 | crontab -u louki |
| 100136 (authorized_keys) | 1 | clé d'attaque ajoutée |
| 100137 (effacement journal) | 1 | rm /var/log/secure (T1070.001) |
| 100140 (YARA via AR) | 3 | pipeline AR → syslog yara-ar → décodeur |
| 100201 (IoC IP) | 11 | 10.10.0.40 dans liste CDB |
| 100202 (IoC hash) | 9 | hashes EICAR/webshell dans liste CDB |
| 100203 (nom webshell) | 1 | cmd.php |

- **Active Response** : 2 exécutions automatiques (quarantaine cmd.php, test_shell.php) ; scans avec YAR bogué (error: documenté) ; après correction, chaîne complète validée (AR manuelle, pipeline identique) : quarantaine EICAR + `YARA DETECTION : eicar_test_file` + alerte 100140.
- Limites constatées et documentées : un seul type d'alerte par événement (les règles sœurs sur un même `if_sid` ne se déclenchent pas toutes) ; AR sur événements FIM `modified` inconstante (validée manuellement) ; FIM ne remonte pas les créations sous `/var/log` (effacement démontré sur `/var/log/secure`, suivi d'une régénération par rsyslog) ; Metasploitable2 sans agent (pas de paquet i386).

### 8.5 P4 — Acquisition, analyse, rapport

- Server et Kali **suspendus** puis acquisis par `03-phase-c-acquire.ps1` : disques + `.vmem` 2 Go + `.vmss` + nvram + vmx ; **manifestes SHA-256 source=copie OK** (`C:\Evidence\SecuCorp\{Server,kali}-ceh-blue\reports\`).
- SIFT : intégrité des copies de quarantaine revérifiée ; scan YARA → **eicar_test_file** confirmé ; contenu et journal AR archivés (`captures/FORENSIC/FOR-001`).
- Timeline réelle (`Timeline-UTC.csv`, EV-001..025), IoC réels (`IoC.csv`, IOC-101..106) ; listes CDB remplacées par les IoC observés puis redéployées ; rapport L1 final (LaTeX → PDF).
- Volatility 3 / Plaso / TSK sur les images complètes : **non réalisés** (hors budget de session) ; les `.vmem` et vmdks acquis restent disponibles dans `C:\Evidence\SecuCorp\`.

### 8.6 Écarts et hygiène

- Horloges : Server derrière d'environ 11 min pendant la première phase d'attaque (corrigé) ; après chaque reprise depuis suspension, l'horloge du Server repart figée (pas de NTP ni tools) — les horodatages de référence sont ceux du **Manager**.
- VMs hors lab observées allumées pendant la session (atl-vpn01, Debian 13) et SIFT/Kali parfois relancées en dehors des phases : non touchées, signalées ici.
- Fichiers temporaires contenant des secrets (locaux, hors dépôt) supprimés en fin de session ; les crédentials actifs restent dans le coffre local de l'opérateur.
