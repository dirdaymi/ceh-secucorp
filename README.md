# SecuCorp — CEH Blue Team / Défensif (Wazuh) — INC-2026-001

Projet de fin de module — **Mundiapolis**, 3A CI-INFO-S — Semestre 9 — 2026-2027  
**Société fictive :** SecuCorp — **Équipe :** Abdel-hamid Mahamat LOUKI & Soufiane Majd — **Prof. Khalid Elfahsi** — **SIEM :** Wazuh

> [!important] Statut final du dépôt (2026-12-30) — **exécution terminée, rapport final disponible**
> La remédiation (audit du 2026-12-25), l'exécution live des phases P0 à P4 (2026-12-26/27) et la campagne de captures et d'analyses forensiques (2026-12-28/30) sont achevées.
> - **SOC Wazuh 4.11.2 opérationnel** (`10.10.0.10`) : agents **005 `server`** et **006 `sift`** `Active`, dashboard capturé (`SOC-004` Endpoints, `SOC-005-01..05` Threat Hunting, `SOC-006` MITRE ATT&CK).
> - **14 règles SecuCorp déclenchées en conditions réelles** (`captures/SOC/ATT-008`), corrélation brute force `100120 → 100101 → 100103`, IoC CDB `100201/100202/100203`, Active Response YARA → quarantaine de 4 artefacts et alerte `100140`.
> - **Forensique sur copies** : acquisitions Server + Kali (disque + mémoire, SHA-256 source = copie), Volatility 3 (`FOR-002`/`FOR-003`), Plaso 257 178 événements (`FOR-004`), listing disque ro (`FOR-005`), ClamAV `Eicar-Test-Signature FOUND` (`FOR-006`).
> - **Rapport d'incident L1 final** : [`docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf`](docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf) (95 pages, 40 figures, annexes A à H, 2026-12-30 ; projet final, encadrant Khalid ELFAHSI), source LaTeX `docs/04-Livrables/latex/main.tex`, copie Markdown `docs/04-Livrables/L1-rapport-incident.md`.
> - **Limites documentées** : Metasploitable2 sans agent (pas de paquet Wazuh 4.11.2 i386), aucune VM Windows (11 règles Windows/Sysmon non testables), pas de NTP dans le lab, VM-005 capturée à l'écran SDDM, `FOR-003` `linux.lsmod` en échec (ISF reconstruit), `FOR-004` dates 1999 (artefact de décodage XFS/syslog), `FOR-005` TSK 4.11.1 ne lit pas XFS (montage ro).
>
> - Registre d'audit et journal d'exécution live (§8) : [`AUDIT-REMEDIATION-2026-12-25.md`](AUDIT-REMEDIATION-2026-12-25.md)
> - Source unique des valeurs (réseau, IP, RAM, version, groupes) : [`01-Architecture/Valeurs-de-reference.md`](01-Architecture/Valeurs-de-reference.md)
> - Inventaire des preuves et limites : [`captures/INDEX.md`](captures/INDEX.md)
> - Exigences et tâches (statut final) : [`EXIGENCES_ET_TACHES.md`](EXIGENCES_ET_TACHES.md)

## Objectif principal

Déployer un **SOC défensif fonctionnel sous Wazuh** capable de **détecter, corréler, alerter et documenter** des intrusions, des attaques (phases de la méthodologie CEH) et des malwares via des **agents Wazuh** installés et enrôlés sur les machines cibles.

Complément forensique : rigueur d'investigation numérique sur copies de travail, empreintes SHA-256 avant/après analyse, timeline unifiée en **UTC**, registre d'indicateurs (IoC / IoA). Alignement double : chaque scénario simulé et chaque règle Wazuh sont mappés sur les **phases CEH** (Reconnaissance, Scanning, Gaining Access, Maintaining Access, Covering Tracks) et sur les **techniques MITRE ATT&CK**.

## Architecture réelle (état final)

| Clone lié (`SecuCorp-Clones\`) | IP | OS constaté | Rôle | RAM `.vmx` |
|-------------------------------|----|-------------|------|------------|
| `siem-secucorp-ceh-blue` | `10.10.0.10` | Ubuntu | Wazuh 4.11.2 all-in-one (Manager, Indexer, Dashboard, Filebeat) | 4 Go |
| `sift-secucorp-ceh-blue` | `10.10.0.11` | SIFT (Ubuntu 24.04.4 LTS) | Station forensique + agent 006 groupe `forensic` | 4 Go |
| `Server-ceh-blue` | `10.10.0.5` | AlmaLinux 9.5 (nginx 1.20.1, SSH) | Cible Linux + agent 005 groupe `linux-web` | 2 Go |
| `kali-ceh-blue` | `10.10.0.40` | Kali (`kali-ceh-blue`) | Attaquant contrôlé (équipe rouge) | 2 Go |
| `Metasploitable2-Linux-ceh-blue` | `10.10.0.20` | Linux vulnérable | Cible non supervisée (pas de paquet Wazuh 4.11.2 i386) | 0,5 Go |

Réseau **VMnet10 host-only**, adressage `10.10.0.0/24`, aucune route par défaut, pas de passerelle, pas de WireGuard, pas de sortie Internet. Snapshots `J0-reference` pris sur Server, Kali et Metasploitable2 avant l'attaque (`captures/VM/VM-006`). Consoles des 5 clones capturées (`captures/VM/VM-001..005`).

## Règles absolues

1. **Interdiction stricte sur ARTEX :** ne jamais démarrer, arrêter, cloner, modifier ni supprimer une VM nommée ou liée à `ARTEX`. Les scripts `scripts/vmware/` refusent tout chemin contenant `ARTEX`.
2. **Ne jamais travailler directement sur les VMs sources.** Clones liés obligatoires (suffixe `-ceh-blue`) dans `C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones\`.
3. **Réseau Host-Only isolé `10.10.0.0/24`** (voir `Valeurs-de-reference.md`).
4. **RAM hôte :** 16 Go. Démarrage par phases (script `scripts/vmware/phase-a-siem.ps1`) ; ne jamais allumer Kali et SIFT simultanément.
5. **Preuves forensiques hors Git :** `C:\Evidence\SecuCorp\` ; `.gitignore` exclut disques, mémoire, secrets, captures brutes.
6. **Aucun secret, mot de passe, clé d'agent committé.** Mots de passe OS et `authd` rotés, agents 001/002 révoqués ; les secrets du labo restent dans le coffre hors dépôt.
7. **Aucune exécution live sans accord explicite de l'utilisateur.**

## Arborescence du dépôt

| Dossier | Contenu |
|---------|---------|
| `AUDIT-REMEDIATION-2026-12-25.md` | Registre d'audit, de remédiation et journal d'exécution live (§8) |
| `EXIGENCES_ET_TACHES.md` | Exigences EX-01..EX-10 et tâches TR-00..TR-11 — statut final prouvé |
| `00-INDEX.md` | Index du coffre |
| `01-Architecture/` | `Valeurs-de-reference.md` (source unique), `Dossier-architecture.md` et `Mapping-CEH-MITRE-Wazuh.md` (hérités, bandeau) |
| `02-Playbook/` | Playbook historique P0 → PC (scénario Windows/AD non applicable au lab actuel : bandeau) |
| `03-Equipe/` | Répartition des tâches, procédure dépôt GitHub |
| `04-Livrables/` | Modèles et livrables L1 à L7 |
| `05-Annexes/` | Calque ATT&CK Navigator `attck-navigator-layer-INC-2026-001.json`, registre d'écarts, checklist, journal de bord |
| `scripts/vmware/` | `01-clone-source-vms.ps1`, `phase-a-siem.ps1`, `03-phase-c-acquire.ps1`, `check-vms.ps1` |
| `scripts/wazuh/` | `deploy-wazuh-server.sh`, `setup-ceh-rules.sh`, `enroll-agent-linux.sh`, `active-response-yara.sh` |
| `siem/` | Règles 4.11.2 (`rules/secucorp_rules.xml` 1001xx, `rules/secucorp_ioc_rules.xml` 1002xx), décodeur `yara-ar`, `agents/agent.conf.example`, listes CDB (IoC réels), dashboard |
| `investigation/` | Requêtes SIEM documentées (document hérité, bandeau ; preuves live dans `captures/SOC/`) |
| `forensics/` | Scripts d'analyse, kit YARA, modèles ; `evidence/Timeline-UTC.csv` (EV-001..EV-025 réels) et `IoC.csv` (IOC-101..IOC-109) |
| `docs/04-Livrables/` | `L1-rapport-incident-INC-2026-001.pdf` + `.md`, `latex/main.tex`, `L2-doc-technique-siem.md`, `L6-fiches-tracabilite.md`, `L7-plan-soutenance.md` |
| `captures/` | `INDEX.md` (inventaire complet + limites), `SOC/` (soc-001..003, ATT-001..008, SOC-004..006), `FORENSIC/` (FOR-001..006), `VM/` (VM-001..006), `REAL/`, `ARCHI/` (historique) |

## Livrables (L1 → L7) — état final au 2026-12-30

| Livrable | Fichier | État |
|----------|---------|-------|
| L1 | `docs/04-Livrables/L1-rapport-incident-INC-2026-001.pdf` (95 p., 40 figures, annexes A à H), `latex/main.tex`, `L1-rapport-incident.md` | **Final** — 14 sections, preuves citées, limites documentées |
| L2 | `docs/04-Livrables/L2-doc-technique-siem.md`, `01-Architecture/Valeurs-de-reference.md` | **Final** — architecture déployée et validée |
| L3 | `siem/rules/`, `siem/decoders/`, `siem/lists/`, `siem/dashboards/` | **Déployés et validés** (`wazuh-logtest`, live, dashboard `SOC-004..006`) |
| L4 | `forensics/evidence/Timeline-UTC.csv` | **Final** — chronologie d'attaque EV-001..EV-025 |
| L5 | `forensics/evidence/IoC.csv`, `siem/lists/` | **Final** — IOC-101..IOC-109, réinjectés dans les listes CDB |
| L6 | `docs/04-Livrables/L6-fiches-tracabilite.md` | **Final** — fiches ACQ-001..003, EV-001..025, SHA-256 |
| L7 | `docs/04-Livrables/L7-plan-soutenance.md` | **Final** — 16 diapositives adossées aux preuves réelles |

## Dépôt GitHub

Dépôt public : `https://github.com/dirdaymi/ceh-secucorp` (branche `main`) — procédure : `03-Equipe/Depot-GitHub.md`.  
Historique rechargé en commit racine unique **sans secrets** (clés d'agents et mots de passe révoqués/rotés, force-push, branche `ceh-wazuh` supprimée) ; les commits de remédiation, d'exécution live et de preuves sont poussés sur `origin/main`. Aucune image disque ni mémoire n'est versionnée.

> [!note] Les pages `02-Playbook/`, `01-Architecture/Dossier-architecture.md`, `Mapping-CEH-MITRE-Wazuh.md` et `investigation/requetes.md` sont des documents hérités du scénario Windows/AD historique ; elles portent un bandeau et ne constituent pas des preuves d'exécution. Les preuves réelles sont dans `captures/`, `forensics/evidence/` et `docs/04-Livrables/`.
