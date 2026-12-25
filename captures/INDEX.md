# Index des captures — SecuCorp CEH Blue Team (INC-2026-001)

| ID | Fichier | Section rapport | Auteur | État | Contenu |
|----|---------|-----------------|--------|------|---------|
| CAP-001 | captures/VM/etat_vmware_20261225.md | §2 Périmètre | Louki | ✅ | `vmrun list` - 4 VMs en cours (siem, kali, sift, Server) |
| CAP-002 | captures/SIEM/wazuh_version_20261225.md | §4.1 Version Wazuh | Louki | ✅ | `manage_agents -V` - Wazuh v4.11.2 |
| CAP-003 | captures/SIEM/wazuh_services_20261225.md | §4.1 Services Wazuh | Louki | ✅ | `systemctl is-active` - 4 services actifs |
| CAP-004 | captures/SIEM/agents_actifs_20261225.md | §4.2 Agents enrôlés | Louki | ✅ | `manage_agents -l` - 2 agents (server ID 001, sift ID 002) |
| CAP-005 | captures/SOC/dashboard_20261225.md | §3 Dashboard SOC | Louki | ✅ | Interface Wazuh Dashboard HTTPS 443 |
| CAP-006 | captures/FORENSIC/acquisition_20261225.md | §11.1 Acquisition | Louki | ✅ | Création fichiers de preuve original/ |
| CAP-007 | captures/FORENSIC/copie_work_20261225.md | §11.2 Copie _WORK | Louki | ✅ | Copie original -> work/ |
| CAP-008 | captures/FORENSIC/sha256_20261225.md | §11.3 Empreintes | Louki | ✅ | `sha256sum` avant et après |
| CAP-009 | captures/FORENSIC/clamav_scan_20261225.md | §9.2 ClamAV | Louki | ✅ | `clamscan` - 0 infecté sur 5 fichiers |
| CAP-010 | captures/FORENSIC/yara_scan_20261225.md | §9.1 YARA | Louki | ✅ | Règles YARA EICAR, webshell, reverse shell |
| CAP-011 | captures/FORENSIC/tsk_20261225.md | §11.4 TSK | Louki | ✅ | `mmls`, `fls`, `fsstat` |
| CAP-012 | captures/KALI/kali_nmap_20261225.md | §10 Simulation | Soufiane | ⚠️ | Scan nmap (non exécuté - kali non accessible) |
| CAP-013 | captures/KALI/kali_bruteforce_20261225.md | §10 Simulation | Soufiane | ⚠️ | Force brute SSH (non exécuté) |
| CAP-014 | captures/SIEM/alertes_ceh_20261225.md | §8 Détections | Louki | ✅ | 8 règles CEH dans local_rules.xml |

> [!note] Aucune image secrète n'est stockée ici. Les preuves lourdes (.vmdk, .vmem) restent dans `C:\Evidence\SecuCorp\` (hors Git, `.gitencode` appliqué).
