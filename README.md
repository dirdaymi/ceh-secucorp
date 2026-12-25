# SecuCorp — CEH Blue Team / Défensif (Wazuh) — INC-2026-001

Projet de fin de module — **Mundiapolis**, 3A CI-INFO-S — Semestre 9 — 2026-2027  
**Société fictive :** SecuCorp — **Équipe :** Abdel-hamid Mahamat LOUKI & Soufiane Majd — **Prof. Khalid Elfahsi** — **SIEM :** Wazuh

> [!warning] Statut du dépôt (2026-12-25) — **projet non validé, simulation non exécutée**
> Ce dépôt a été remis à plat après audit. Ce qui est **vérifié** : 5 clones liés `-ceh-blue` existent, Wazuh v4.11.2 est installé et actif sur le clone SIEM (`10.10.0.10`), 2 agents sont **déclarés** sur le Manager (ID 001 `server`, ID 002 `sift`, IP `any`, activation non prouvée). Ce qui **n'existe pas** : simulation Red/Blue exécutée, alertes Wazuh réelles, captures de dashboard, acquisition forensique, snapshot `J0-reference`, rapport final. Les règles, décodeurs et scripts ont été corrigés dans le dépôt mais **ne sont pas encore déployés ni validés sur le Manager**.
>
> - Registre d'audit et de remédiation fichier par fichier : [`AUDIT-REMEDIATION-2026-12-25.md`](AUDIT-REMEDIATION-2026-12-25.md)
> - Source unique des valeurs (réseau, IP, RAM, version, groupes) : [`01-Architecture/Valeurs-de-reference.md`](01-Architecture/Valeurs-de-reference.md)
> - État d'avancement du rapport L1 : [`docs/04-Livrables/latex/L1-etat-avancement-INC-2026-001.pdf`](docs/04-Livrables/latex/L1-etat-avancement-INC-2026-001.pdf) (brouillon non validé)

## Objectif principal

Déployer un **SOC défensif fonctionnel sous Wazuh** capable de **détecter, corréler, alerter et documenter** des intrusions, des attaques (phases de la méthodologie CEH) et des malwares via des **agents Wazuh** installés et enrôlés sur les machines cibles.

Complément forensique : rigueur d'investigation numérique sur copies de travail, empreintes SHA-256 avant/après analyse, timeline unifiée en **UTC**, registre d'indicateurs (IoC / IoA). Alignement double : chaque scénario simulé et chaque règle Wazuh sont mappés sur les **phases CEH** (Reconnaissance, Scanning, Gaining Access, Maintaining Access, Covering Tracks) et sur les **techniques MITRE ATT&CK**.

## Architecture réelle (relevée le 2026-12-25, lecture seule)

| Clone lié (`SecuCorp-Clones\`) | IP observée / cible | OS constaté | Rôle | RAM `.vmx` |
|-------------------------------|---------------------|-------------|------|------------|
| `siem-secucorp-ceh-blue` | `10.10.0.10` (observé) | Ubuntu | Wazuh 4.11.2 all-in-one (Manager, Indexer, Dashboard, Filebeat) | 4 Go |
| `sift-secucorp-ceh-blue` | `10.10.0.11` (observé) | SIFT | Station forensique (phase C uniquement) | 4 Go |
| `Server-ceh-blue` | `10.10.0.5` (**non confirmé**) | **AlmaLinux** (et non Windows) | Cible Linux, agent Wazuh groupe `linux-web` | 2 Go |
| `kali-ceh-blue` | `172.16.1.223` observé → `10.10.0.40` (**à corriger**) | Kali | Attaque contrôlée (phase B uniquement) | 2 Go |
| `Metasploitable2-Linux-ceh-blue` | `10.10.0.20` (**non confirmé**) | Linux vulnérable | Cible web/DVWA, agent groupe `linux-web` | 0,5 Go |

Réseau **VMnet10 host-only**, adressage `10.10.0.0/24` (adresses `.10`/`.11` observées) ; pas de passerelle, pas d'OPNsense, pas de `gw-secucorp`, pas de WireGuard, pas de DDNS, pas de sortie Internet hors fenêtre d'installation tracée. RAM cumulée des 4 VM allumées au relevé : 12 Go sur 16 Go. **Aucun snapshot** sur les 5 clones.

## Règles absolues

1. **Interdiction stricte sur ARTEX :** ne jamais démarrer, arrêter, cloner, modifier ni supprimer une VM nommée ou liée à `ARTEX`. Les scripts `scripts/vmware/` refusent tout chemin contenant `ARTEX`.
2. **Ne jamais travailler directement sur les VMs sources.** Clones liés obligatoires (suffixe `-ceh-blue`) dans `C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones\`.
3. **Réseau Host-Only isolé `10.10.0.0/24`** (voir `Valeurs-de-reference.md`) ; toute VM hors réseau (Kali sur `172.16.1.223` à ce jour) doit être corrigée avant test.
4. **RAM hôte :** 16 Go. Démarrage par phases (script `scripts/vmware/phase-a-siem.ps1`, plafond 10 Go configuré) ; ne jamais allumer Kali et SIFT simultanément.
5. **Preuves forensiques hors Git :** `C:\Evidence\SecuCorp\` ; `.gitignore` exclut disques, mémoire, secrets, captures brutes.
6. **Aucun secret, mot de passe, clé d'agent committé.** Le mot de passe d'enrôlement (`authd`) passe par `WAZUH_AUTHD_PASSWORD` ou un prompt masqué ; les secrets du labo restent dans le coffre KeePassXC.
7. **Aucune exécution live sans accord explicite de l'utilisateur** (démarrage/arrêt de VM, enrôlement, simulation, acquisition).

## Arborescence du dépôt

| Dossier | Contenu |
|---------|---------|
| `AUDIT-REMEDIATION-2026-12-25.md` | Registre d'audit et de remédiation (constats, fichier par fichier, actions restantes, plan live) |
| `00-INDEX.md` | Index du coffre |
| `01-Architecture/` | `Valeurs-de-reference.md` (source unique), `Dossier-architecture.md` et `Mapping-CEH-MITRE-Wazuh.md` (**hérités, partiellement obsolètes — voir bandeau**) |
| `02-Playbook/` | Playbook historique P0 → PC (**scénario Windows/AD non applicable au lab actuel : voir bandeau**) |
| `03-Equipe/` | Répartition des tâches, procédure dépôt GitHub |
| `04-Livrables/` | Modèles et anciens livrables (les anciens rapports PDF L1 contradictoires et `Rapport-incident.md` ont été retirés) |
| `05-Annexes/` | Registre d'écarts, checklist, journal de bord (**historique**) |
| `scripts/vmware/` | `01-clone-source-vms.ps1`, `phase-a-siem.ps1`, `03-phase-c-acquire.ps1`, `check-vms.ps1` |
| `scripts/wazuh/` | `deploy-wazuh-server.sh`, `setup-ceh-rules.sh`, `enroll-agent-linux.sh`, `active-response-yara.sh` |
| `siem/` | Règles 4.11.2 (`rules/secucorp_rules.xml` 1001xx, `rules/secucorp_ioc_rules.xml` 1002xx), décodeur `yara-ar`, `agents/agent.conf.example`, listes CDB, dashboard |
| `investigation/` | Requêtes SIEM documentées, pivots, triage (**à rejouer après collecte réelle**) |
| `forensics/` | Scripts d'analyse, kit YARA, modèles ; `forensics/evidence/Timeline-UTC.csv` (journal de vérification) et `IoC.csv` (indicateurs de test uniquement) |
| `docs/04-Livrables/` | `L2-doc-technique-siem.md`, `L6-fiches-tracabilite.md`, `L7-plan-soutenance.md`, `L1-rapport-incident.md` (brouillon), `latex/main.tex` + PDF d'état d'avancement |
| `captures/` | `INDEX.md` (inventaire honnête), `REAL/` (contenu requalifié), `ARCHI/` (schéma relevé) |

## Clones créés (P0)

Voir le tableau « Architecture réelle » ci-dessus et `Valeurs-de-reference.md`. Les 5 clones ont été créés par clonage lié (`vmrun clone ... linked`) à partir des sources `siem-secucorp`, `sift-secucorp`, `Server`, `Kali`, `Metasploitable2-Linux`. VMnet10 pour tous ; 0 snapshot.

## Livrables (L1 → L7) — état réel

| Livrable | Fichier | État au 2026-12-25 |
|----------|---------|--------------------|
| L1 | `docs/04-Livrables/latex/main.tex` + `L1-etat-avancement-INC-2026-001.pdf` ; `docs/04-Livrables/L1-rapport-incident.md` | **Brouillon non validé** (état d'avancement). Rapport d'incident final impossible tant que la simulation n'est pas exécutée |
| L2 | `docs/04-Livrables/L2-doc-technique-siem.md`, `01-Architecture/Valeurs-de-reference.md` | Aligné sur le lab réel (architecture, règles, limites) |
| L3 | `siem/rules/`, `siem/decoders/`, `siem/lists/`, `siem/dashboards/` | Fichiers réécrits/validés syntaxiquement ; **non déployés ni testés sur le Manager** |
| L4 | `forensics/evidence/Timeline-UTC.csv` | Journal de vérifications du 2026-12-25 uniquement (aucune timeline d'attaque) |
| L5 | `forensics/evidence/IoC.csv`, `siem/lists/` | Indicateurs de **fichiers de test SIFT** uniquement, signalés comme tels |
| L6 | `docs/04-Livrables/L6-fiches-tracabilite.md` | Registre requalifié : preuves non acquises, hashes de test seulement |
| L7 | `docs/04-Livrables/L7-plan-soutenance.md` | Plan de soutenance ; **contenu à produire après exécution** |

## Dépôt GitHub

Dépôt public cible : `https://github.com/dirdaymi/ceh-secucorp` — procédure : `03-Equipe/Depot-GitHub.md`.  
Aucun push n'a été effectué par la présente remédiation. Les secrets retirés de la branche restent dans l'historique : rotation et purge d'historique à faire (voir `AUDIT-REMEDIATION-2026-12-25.md`).

> [!note] Marqueurs `[A_COMPLETER_APRES_CAPTURE]` : ils signalent les données à produire après exécution réelle (agents actifs, simulation, captures, acquisition). Ils ne doivent pas être remplacés par des données fictives.
