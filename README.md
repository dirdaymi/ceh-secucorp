# SecuCorp — CEH Blue Team / Défensif (Wazuh) — INC-2026-001

Projet de fin de module — **Mundiapolis**, 3A CI-INFO-S — Semestre 9 — 2026-2027  
**Société fictive :** SecuCorp — **Équipe :** Abdel-hamid Mahamat LOUKI & Soufiane Majd — **Prof. Khalid Elfahsi** — **SIEM :** Wazuh

Orientation du projet : **Certified Ethical Hacker (CEH) — Blue Team / Défensif**, plateforme centrale **Wazuh**.

## Objectif principal

Déployer un **SOC défensif fonctionnel sous Wazuh** capable de **détecter, corréler, alerter et documenter** des **intrusions**, des **attaques** (phases de la méthodologie CEH) et des **malwares** via des **agents Wazuh** installés et enrôlés sur les machines cibles.

Complément forensique : rigueur d'investigation numérique sur copies de travail (`_WORK`), empreintes SHA-256 avant/après analyse, timeline unifiée en **UTC**, registre d'indicateurs (**IoC / IoA**).

Alignement double : chaque scénario simulé et chaque règle Wazuh sont mappés à la fois sur les **phases CEH** (Reconnaissance, Scanning, Gaining Access, Maintaining Access, Covering Tracks) et sur les **techniques MITRE ATT&CK**.

## Arborescence du dépôt

| Dossier | Contenu | Livrable |
|---------|---------|----------|
| `README.md` | Ce fichier | - |
| `00-INDEX.md` | Index du coffre (style StegoCrypt-ZALS) | - |
| `01-Architecture/` | Schéma réseau Host-Only, valeurs de référence, documentation technique Wazuh | L2 |
| `02-Playbook/` | Ordre de construction (P0 → PA → PB → PC), conventions captures/commits | - |
| `03-Equipe/` | Répartition des tâches, procédure dépôt GitHub | - |
| `04-Livrables/` | Livrables L1 → L7 (modèles + rapport LaTeX L1) | L1-L7 |
| `05-Annexes/` | Registre d'écarts, checklist, journal de bord | - |
| `scripts/vmware/` | Scripts VMware sécurisés (clonage lié, démarrage par vagues, anti-ARTEX) | - |
| `scripts/wazuh/` | Déploiement Wazuh, enrôlement agents, Active Response, YARA, listes IoC | L2 / L3 |
| `siem/` | Configuration Wazuh : règles CEH↔MITRE, décodeurs, agents, dashboard, listes CDB | L3 |
| `investigation/` | Requêtes SIEM documentées, pivots, triage | B |
| `forensics/` | Kit forensique : acquisition, Volatility 3, Plaso, TSK, YARA, modèles | C / L4 / L5 / L6 |
| `docs/04-Livrables/` | Livrables rédigés L1 (LaTeX), L2, L6, L7 (marqueurs de capture) | L1, L2, L6, L7 |
| `captures/` | Références des captures réelles à intégrer (aucune image secrète) | - |

## Règles absolues (à respecter en toutes circonstances)

1. **Interdiction stricte sur ARTEX :** ne jamais démarrer, arrêter, cloner, modifier ni supprimer une VM nommée ou liée à `ARTEX`. Vérifier le nom de la VM avant toute commande `vmrun`/VMware.
2. **Ne jamais travailler directement sur les VMs sources.** Clones liés obligatoires (suffixe `-ceh-blue`) dans `C:\Users\amlou\Documents\Virtual Machines\SecuCorp-Clones\`.
3. **Réseau Host-Only isolé :** `10.10.10.0/24` (SIEM `.10`, cible Linux/Web `.20`, SIFT `.30`, Kali `.40`, Server `.50`). Pas de OPNsense, pas de `gw-secucorp`, pas de WireGuard, pas de DDNS, pas de sortie Internet.
4. **RAM hôte :** 16 Go. Vagues de 2 à 3 VMs max simultanées (plafond 8–10 Go cumulés). Arrêter proprement les clones d'une phase avant de lancer la suivante.
5. **Preuves forensiques hors Git :** `C:\Evidence\SecuCorp\` (`.gitignore` bloque `*.vmdk`, `*.vmem`, preuves, secrets).
6. **Aucun secret, mot de passe, clé privée committé.** Empreintes SHA-256 uniquement dans Git.

## Clones créés (phase P0)

| Clone | Source | Rôle | IP prévue | RAM | État |
|-------|--------|------|-----------|-----|------|
| `siem-secucorp-ceh-blue` | `siem-secucorp` | Wazuh Manager + Indexer + Dashboard | `10.10.10.10` | 4 Go | Créé (VMnet10, IP relevée `10.10.0.10`) |
| `kali-ceh-blue` | `Kali` | Attaque contrôlée (équipe rouge) | `10.10.10.40` | 2 Go | Créé |
| `sift-secucorp-ceh-blue` | `sift-secucorp` | Forensique (Volatility 3, Plaso, TSK, YARA) | `10.10.10.30` | 4 Go | Créé |
| `Server-ceh-blue` | `Server` | Cible Windows / Agents Wazuh + Sysmon | `10.10.10.50` | 2 Go | Créé |
| `Metasploitable2-Linux-ceh-blue` | `Metasploitable2-Linux` | Cible Linux vulnérable (web) | `10.10.10.20` | 2 Go | Créé (delta-disk présent) |

## Version Wazuh

À vérifier au premier démarrage du clone `siem-secucorp-ceh-blue` (commande : `wazuh-version` ou `/var/ossec/bin/manage_agents -V`). Les agents déployés doivent correspondre exactement à la version du Manager.

## Livrables (L1 → L7)

| Livrable | Fichier principal | Format | État |
|----------|-------------------|--------|------|
| L1 | `docs/04-Livrables/L1-rapport-incident.md` + `main.tex` | LaTeX / PDF | Structure prête, captures à insérer |
| L2 | `docs/04-Livrables/L2-doc-technique-siem.md` | Markdown | Architecture complète |
| L3 | `siem/rules/secucorp_rules.xml` + `siem/rules/secucorp_ioc_rules.xml` + `siem/dashboards/secucorp_dashboard.json` | XML + JSON | 12+ règles MITRE + dashboard |
| L4 | `forensics/templates/Timeline-UTC.csv` (+ XLSX) | CSV / XLSX | Modèle prêt, données à compléter |
| L5 | `forensics/templates/IoC.csv` + `siem/lists/` | CSV + CDB | Modèle prêt, données à compléter |
| L6 | `docs/04-Livrables/L6-fiches-tracabilite.md` + `forensics/templates/Chain-of-Custody.md` | Markdown + PDF | Registre EV-001..EV-020 |
| L7 | `docs/04-Livrables/L7-plan-soutenance.md` | Markdown (+ PPTX/PDF si dispo) | 20 min, 16 diapositives |

## Dépôt GitHub

Dépôt public cible : `https://github.com/dirdaymi/ceh-secucorp`  
Procédure : `03-Equipe/Depot-GitHub.md`

> [!note] Marqueurs `[A_COMPLETER_APRES_CAPTURE]` : présents dans L1 et L2, à remplacer par les vraies sorties/captures de VM après exécution des scripts `scripts/vmware/` et `scripts/wazuh/`.
