# Conflits, incohérences et corrections — Projet CEH Blue Team Wazuh (INC-2026-001)

Projet : SecuCorp — CEH Blue Team / Défensif — Plateforme centrale Wazuh  
Incident : INC-2026-001  
Dépôt GitHub : `https://github.com/dirdaymi/ceh-secucorp`

> [!warning] Document assaini le 2026-12-25
> La version précédente de ce fichier contenait des **mots de passe en clair** et des consignes d'« exécution immédiate » rédigées comme si la simulation avait été faite. Ces secrets ont été retirés ; ils restent dans l'historique Git et doivent être révoqués (voir `AUDIT-REMEDIATION-2026-12-25.md`). Ce document est désormais un **registre de conflits constatés et de traitement**, pas une autorisation d'exécuter quoi que ce soit sur les VM. Le registre détaillé fichier par fichier se trouve dans `AUDIT-REMEDIATION-2026-12-25.md`.

---

## 1. Conflits et incohérences constatés

| # | Problème constaté | Traitement dans la branche de remédiation | Reste à faire |
|---|-------------------|--------------------------------------------|---------------|
| C-01 | Trois à quatre architectures coexistent dans le dépôt : `tout-le-projet.txt` (10.20.0.x + WireGuard), `01-Architecture/Dossier-architecture.md`, le playbook et les anciens livrables (10.10.10.x, `srv-web`/`srv-ad`/`pc-user`/`attacker`/`forensic`), et `README`/`Valeurs-de-reference`/`main.tex` (mélange 10.10.10.x / 10.10.0.x). Le relevé réel donne 10.10.0.10 (SIEM), 10.10.0.11 (SIFT), 172.16.1.223 (Kali). | `Valeurs-de-reference.md`, `README.md`, `EXIGENCES_ET_TACHES.md`, `L2-doc-technique-siem.md`, `main.tex` alignés sur `10.10.0.0/24` et les 5 clones réels. `tout-le-projet.txt` supprimé. | Bandeaux « hérité » sur `Dossier-architecture.md` et `02-Playbook/` à maintenir ; reporter l'adressage dans `investigation/requetes.md` et les annexes au fil de la reprise. Corriger l'adresse réelle de Kali (2e carte) et confirmer Server/Metasploitable. |
| C-02 | Captures présentées comme preuves : écrans de login SIEM/Kali, doublons, PNG 1×1 SIFT, fichiers annoncés absents (`sift_terminal`, `server_terminal`, `captures/FORENSIC/`, `captures/SOC/`, `captures/VM/`). | `captures/INDEX.md` réécrit en inventaire honnête ; contenu réel décrit ; fichiers absents listés. | Produire de vraies captures (dashboard, alertes, terminaux) après exécution live. |
| C-03 | Machines citées non utilisées : `srv-web`, `srv-ad`, `pc-user`, `attacker` n'existent pas ; `Server` est annoncé Windows/Sysmon/PowerShell/AD alors que le `.vmx` est `almalinux-64`. | Docs alignées sur les 5 clones réels : `Server-ceh-blue` = AlmaLinux, groupe `linux-web` ; règles Windows/Sysmon conservées mais marquées inactives ; `agent.conf.example` limite aux groupes réels. | Décider du sort des règles Windows (extension future ou retrait) ; ne plus présenter Sysmon/PowerShell/AD comme collectés. |
| C-04 | Rapport et livrables non étayés : 3 PDF « L1 » contradictoires (30/9/6 pages), `04-Livrables/Rapport-incident.md` + PDF, `main.tex` de 30 pages affirmant un incident du 2026-12-14. | Anciens PDF L1 et `04-Livrables/Rapport-incident.md` supprimés ; `main.tex` réécrit en **brouillon d'état d'avancement non validé** + PDF recompilé ; `docs/04-Livrables/L1-rapport-incident.md` marqué brouillon. | Rédiger le rapport final uniquement après simulation et acquisition réelles. |
| C-05 | Agents non activés : 2 agents déclarés sur le Manager (ID 001 `server`, ID 002 `sift`), IP `any`, aucune preuve d'activation sur les cibles. | Énoncé sans ambiguïté dans tous les documents ; `enroll-agent-linux.sh` corrigé (groupe, mot de passe par variable d'environnement, gestion YARA/Active Response). | Installer/enrôler sur les cibles et vérifier `agent_control -l` → `Active`. |
| C-06 | Simulation Red/Blue jamais exécutée ; le dépôt contient pourtant des règles, des « preuves » EV-001..EV-025 et un scénario. | Documenté comme non exécuté. | Exécuter la simulation contrôlée après corrections réseau/agents. |
| C-07 | Pas de capture du dashboard Wazuh via navigateur. | Acté dans `captures/INDEX.md`. | Capturer après collecte réelle. |
| C-08 | Preuves non intégrées / inexistantes : `C:\Evidence\SecuCorp` ne contient que 3 dossiers vides ; timeline incohérente (preuves 08:59–09:00 avant démarrage SIEM 09:12 et agents 09:20 ; EV-025 avant EV-001 ; chemins de preuve inexistants). | `forensics/evidence/Timeline-UTC.csv` réécrit en journal de vérifications réel ; `IoC.csv` requalifié en indicateurs de test SIFT ; `L6-fiches-tracabilite.md` requalifié. | Acquérir les preuves réelles et remplir timeline/IoC/L6 à partir des copies. |
| C-09 | Règles non fonctionnelles : IDs dupliqués 100201–100204, champs `file.path`/`file.md5` inexistants en 4.11.2, parents faux (5732–5735, 31108 « Ignored URLs », 5710 seul pour les échecs, `win.eventdata` incorrects), `mitre` mal formé, « 8 règles » annoncées contre 27 réelles ; `secucorp_decoders.xml` XML invalide ; `agent.conf.example` groupes fictifs ; listes CDB avec commentaires `#` et adresse inversée. | Règles, décodeur, `agent.conf.example` et listes réécrits selon le ruleset Wazuh 4.11.2 ; XML/CDB validés. | Valider sur le Manager (`wazuh-analysisd -t`, `wazuh-logtest`). |
| C-10 | Scripts Wazuh défaillants : insertion `ossec.conf` après `</ossec_config>`, `sed` bancal, placeholders `<VAULT:…>`, `-a` avec placeholders, `agent-auth` sans mot de passe, Active Response lisant `$1..$4` au lieu du JSON stdin, chemins `/vagrant`/`~/ceh-secucorp`, mot de passe affiché dans le log. | 4 scripts réécrits (`setup-ceh-rules.sh`, `deploy-wazuh-server.sh`, `enroll-agent-linux.sh`, `active-response-yara.sh`) ; `enroll-agent-windows.ps1` supprimé (aucune VM Windows). | Relecture et exécution en phase live uniquement. |
| C-11 | Scripts VMware défaillants/doublons : `02-phase-a-siem.ps1` vs `phase-a-siem.ps1`, `phase-c-acquire.ps1` vs `03-phase-c-acquire.ps1`, chemins `C:\VMs\SecuCorp`, noms `*-clone-secucorp` et `srv-web/srv-ad/pc-user`, `vmrun` en x86, `J0-reference` créé pendant l'acquisition, `.vmem` copié sans vérifier l'état, `$LASTEXITCODE` non testé. | Doublons supprimés ; `01-clone-source-vms.ps1`, `phase-a-siem.ps1`, `03-phase-c-acquire.ps1` réécrits sur les 5 clones réels et l'acquisition à froid ; `check-vms.ps1` conservé. | Tester les scripts en phase P0/P4 avec accord. |
| C-12 | Secrets dans Git : `forensics/evidence/agent_keys.csv` (clés d'agents), mots de passe en clair dans `CONFLICTS_ET_CORRECTIONS.md`. | Fichier supprimé, document assaini, `.gitignore` corrigé (`forensique/evidence/` erroné remplacé par des motifs précis). | **Rotation** des clés/mots de passe et **purge d'historique** (non faites, non exécutables sans accord). |
| C-13 | `.gitignore` cassé : motif `forensique/evidence/` (faute de frappe), listes de secrets trop larges ou inefficaces. | Réécrit avec motifs précis (disques, mémoire, `agent_keys.csv`, `SHA256_*.txt`, secrets, `.env.local`). | Vérifier `git check-ignore` après fusion. |
| C-14 | Nommage « REAL »/« ARTEX »/« clones liés » : renommage des dossiers de captures et suppression des mentions « clone » demandés dans l'ancienne version. | Choix retenu : `captures/REAL/` **conservé** (chemins référencés ailleurs, le contenu est requalifié dans `captures/INDEX.md`) ; les mentions « clone lié » et « ARTEX » sont conservées car elles décrivent une contrainte de sécurité réelle (interdiction ARTEX, clones liés obligatoires). | Rien : décision documentée. |
| C-15 | L1/L6/L7 et annexes contiennent des références à des preuves ou livrables disparus (`Rapport-incident.md`, snapshots, `captures/FORENSIC/`). | `00-INDEX.md`, `README.md`, L1, L2, L6, L7 mis à jour ou marqués brouillon ; les documents hérités non réécrits portent un bandeau. | Nettoyage éditorial au fil de la rédaction finale. |

---

## 2. Ce qui est vérifié vs ce qui reste à faire (2026-12-25)

| Élément | Statut | Preuve |
|---------|--------|--------|
| Wazuh v4.11.2 sur le clone SIEM | ✅ vérifié | `captures/REAL/siem_terminal_20261225_093326.txt` |
| Services Wazuh actifs (manager, indexer, dashboard, filebeat) | ✅ vérifié | `siem_terminal_...txt`, `siem_wazuh_status_...txt` |
| Ports 1514, 1515, 443, 55000 en écoute | ✅ vérifié | `captures/REAL/siem_wazuh_status_20261225_095300.txt` |
| 2 agents déclarés sur le Manager (ID 001 `server`, ID 002 `sift`) | ✅ vérifié | sortie `manage_agents -l` |
| Agents actifs sur les cibles | ❌ non prouvé | aucune sortie `agent_control -l` / `Active` |
| 5 clones liés présents, VMnet10, 0 snapshot | ✅ vérifié (lecture seule) | `vmrun list`, `listSnapshots`, `.vmx` |
| Règles/décodeurs/listes corrigés dans le dépôt | ✅ fichiers réécrits, validés syntaxiquement | `siem/` |
| Règles chargées et testées sur le Manager | ❌ non fait | `wazuh-analysisd -t` / `wazuh-logtest` non joués |
| Fichiers de test SIFT et SHA-256 | 🟡 partiel | 5 hashes cohérents dans `IoC.csv` ; originaux non retrouvés dans `C:\Evidence\SecuCorp` (vide) |
| Scan ClamAV/YARA sur 5 fichiers de test SIFT | 🟡 partiel (résultats non re-vérifiés) | rapportés dans l'ancien `EXIGENCES_ET_TACHES.md`, sans fichier de sortie joint |
| Captures PNG de dashboard/alertes | ❌ non fait | `captures/INDEX.md` |
| Acquisition forensique | ❌ non fait | `C:\Evidence\SecuCorp` vide |
| Simulation Red/Blue | ❌ non faite | aucune trace |
| Rapport L1 final | ❌ non fait | brouillon `docs/04-Livrables/latex/L1-etat-avancement-INC-2026-001.pdf` |
| Rotation des secrets / purge d'historique | ❌ non fait | voir `AUDIT-REMEDIATION-2026-12-25.md` |
| Push de la remédiation | ❌ non fait (volontaire) | branche locale `audit/remediation` |

---

## 3. Ordre de correction retenu

1. Corriger d'abord les artefacts techniques et la sécurité dans le dépôt (fait dans `audit/remediation`).
2. Faire relire et valider ce patch ; fusionner localement ; ne pas pousser tant que les secrets n'ont pas été révoqués.
3. Planifier et faire valider l'exécution live (phases P0 à P4 de `AUDIT-REMEDIATION-2026-12-25.md`) : réseau, rotation, snapshots, agents, validation des règles, simulation contrôlée, acquisition, puis rédaction du rapport final.
