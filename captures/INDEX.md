# Index des captures — SecuCorp CEH Blue Team (INC-2026-001)

> [!warning] Inventaire honnête au 2026-12-25
> Aucune capture ne montre d'attaque, d'alerte Wazuh ni de tableau de bord exploitable. Les fichiers ci-dessous sont ce qui existe réellement dans `captures/REAL/` ; les fichiers annoncés dans d'anciens documents mais absents sont listés en bas. Aucun placeholder n'a été fabriqué.

| ID | Fichier | Taille | Contenu réel vérifié | Usage possible | État |
|----|---------|--------|----------------------|----------------|-------|
| CAP-001 | `captures/REAL/siem_20261225_093105.png` | 5 439 o | Écran de login texte Ubuntu (tty1) du clone SIEM — pas le dashboard | Preuve de démarrage de la console uniquement | ⚠️ non probant pour une détection |
| CAP-002 | `captures/REAL/siem_terminal_20261225_094945.png` | 5 439 o | **Identique octet pour octet** à CAP-001 (doublon) | — | ⚠️ doublon à ne pas réutiliser |
| CAP-003 | `captures/REAL/siem_dashboard_20261225_094945.png` | 5 433 o | Fichier de 5 Ko non exploitable ; **ne montre pas** le dashboard Wazuh | — | ❌ inutilisable |
| CAP-004 | `captures/REAL/kali_20261225_093105.png` | 595 075 o | Écran de login Kali (SDDM) | Preuve de démarrage du clone Kali | ⚠️ pas une attaque |
| CAP-005 | `captures/REAL/kali_terminal_20261225_094945.png` | 595 068 o | Écran de login Kali (SDDM), quasi identique à CAP-004 | — | ⚠️ pas une attaque |
| CAP-006 | `captures/REAL/sift_20261225_093105.png` | 69 o | PNG **1×1 pixel** | — | ❌ inutilisable |
| CAP-007 | `captures/REAL/sift_terminal_20261225_094945.png` | 69 o | PNG **1×1 pixel**, identique | — | ❌ inutilisable |
| CAP-008 | `captures/REAL/siem_terminal_20261225_093326.txt` | 508 o | Sortie texte réelle : Wazuh v4.11.2, 4 services `active`, 2 agents déclarés (ID 001 `server`, ID 002 `sift`, IP `any`) | Annexe technique (version, agents déclarés) — **pas** une preuve d'agent actif | ✅ sortie réelle |
| CAP-009 | `captures/REAL/siem_wazuh_status_20261225_095300.txt` | 813 o | Sortie texte réelle : 4 services `active`, ports 1515/1514/55000/443 en écoute, 2 agents déclarés | Annexe technique (services et ports) | ✅ sortie réelle |
| CAP-010 | `captures/ARCHI/architecture_reseau_20261225.txt` | 4 712 o | Relevé d'architecture réseau du 2026-12-25 | Source de `Valeurs-de-reference.md` | ✅ relevé réel |

## Fichiers annoncés dans d'anciens documents mais **absents** du dépôt

- `captures/REAL/sift_terminal_*.txt`, `captures/REAL/server_terminal_*.txt` (sorties texte SIFT/Server)
- `captures/FORENSIC/*` (ClamAV, YARA, TSK, acquisition, copie work)
- `captures/SOC/dashboard_20261225.md`
- `captures/VM/etat_vmware_20261225.md`
- `captures/SIEM/wazuh_version_20261225.md`, `captures/SIEM/agents_actifs_20261225.md`
- `forensics/evidence/SHA256_AVANT.txt`, `forensics/evidence/SHA256_APRES.txt`
- Snapshot `J0-reference` (aucun snapshot sur les 5 clones)
- `forensics/evidence/agent_keys.csv` (retiré du dépôt : secret)

## Captures à produire (après exécution réelle uniquement)

1. Tableau de bord Wazuh dans un navigateur (vue agents : statuts `Active`).
2. Alertes Wazuh déclenchées par la simulation (brute force 100101/100103, webshell 100111, FIM 100136/100137, YARA 100140, IoC 100201–100204).
3. Sorties terminal horodatées UTC de chaque étape (nmap, hydra, dépôt webshell, persistance, acquisition SHA-256 avant/après).
4. Manifestes d'acquisition produits par `03-phase-c-acquire.ps1`.
5. Sorties d'analyse sur copies (Volatility 3, TSK, Plaso, YARA, ClamAV) avec SHA-256 recalculés.

> [!note] Le dossier `captures/REAL/` garde son nom pour ne pas casser les références existantes ; « REAL » ne signifie plus « preuve validée » mais simplement « relevés du 2026-12-25 ». Chaque fichier est requalifié ci-dessus.
