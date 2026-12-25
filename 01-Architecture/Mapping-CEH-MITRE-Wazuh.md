titre: Mapping CEH <-> MITRE ATT&CK <-> Règles Wazuh (référence)
tags: [siem, reference, ceh, mitre, mapping, wazuh]

# Mapping CEH ↔ MITRE ATT&CK ↔ Règles Wazuh — SecuCorp INC-2026-001

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


Ce document établit l'alignement double exigé par le sujet : chaque scénario simulé et chaque règle Wazuh est mappé à la fois sur les **phases CEH** (Reconnaissance, Scanning, Gaining Access, Maintaining Access, Covering Tracks) et sur les **techniques MITRE ATT&CK**.

## 1. Phases CEH et techniques MITRE couvertes

| Phase CEH | Technique MITRE | ID MITRE | Règle(s) Wazuh | Niveau | Détection |
|-----------|----------------|----------|----------------|--------|-----------|
| Reconnaissance | Network Service Scanning | T1046 | (nmap via logs Zeek/IDS) | info | ports scan |
| Scanning | Vulnerability Scanning | T1190 | — | info | web fuzzing |
| Gaining Access | Exploit Public-Facing Application | T1190 | 100110, 100203 | 8-14 | SQLi, LFI, upload webshell |
| Gaining Access | Brute Force: Password Guessing | T1110.001 | 100101, 100102, 100103 | 10-13 | SSH / Windows |
| Execution | Command and Scripting Interpreter | T1059.004 | 100135 | 13 | www-data exécute programme |
| Execution | Command and Scripting Interpreter | T1059.001 | 100106, 100132 | 12 | PowerShell encodé / reconnaissance |
| Persistence | Create Account | T1136.001, T1136.002 | 100104, 100131 | 8 | création compte Linux / Windows |
| Persistence | Account Manipulation | T1098.004 | 100136 | 11 | authorized_keys SSH |
| Persistence | Scheduled Task/Job | T1053.003, T1053.005 | 100134, 100133 | 10 | crontab, tâche planifiée Windows |
| Privilege Escalation | Abuse Elevation Control Mechanism | T1548.003 | 100105 | 12 | ajout groupe privilégié |
| Privilege Escalation | Create or Modify System Process | T1543.003 | 100109 | 10 | installation service Windows |
| Defense Evasion | Indicator Removal on Host | T1070.002 | 100137 | 14 | effacement logs Linux |
| Defense Evasion | Indicator Removal on Host | T1070.001 | 100112 | 14 | effacement journal sécurité Windows |
| Defense Evasion | Disable or Modify Tools | T1562 | (rootcheck / agent stop) | 12 | arrêt agent / rootkit |
| Exfiltration | Exfiltration Over Network | T1048 | 100113, 100201 | 12 | volume sortant, IP IoC |
| Impact | Data Manipulation | — | (FIM syscheck) | 7-10 | modification fichiers critiques |

## 2. Détail des règles Wazuh avec phase CEH

### Règles de détection (plage 100100-100199)

| ID | Règle | Phase CEH | MITRE | Niveau | Groupe |
|----|-------|-----------|-------|--------|--------|
| 100101 | Brute force SSH (>=8 échecs/120s) | Gaining Access | T1110.001 | 10 | brute_force_ssh |
| 100102 | Brute force Windows-AD (>=8 échecs/120s) | Gaining Access | T1110.001, T1110.003 | 10 | brute_force_windows |
| 100103 | Connexion réussie après brute force | Gaining Access | T1110, T1078 | 13 | success_after_failure |
| 100104 | Création compte Windows (4720) | Persistence | T1136.002 | 8 | account_creation |
| 100105 | Ajout groupe privilégié Windows | Privilege Escalation | T1098 | 12 | privileged_group |
| 100106 | PowerShell encodé / IEX / DownloadString | Execution | T1059.001, T1027 | 12 | powershell_encoded |
| 100107 | Rafale reconnaissance (>=4 cmd/60s) | Reconnaissance | T1033, T1087.002, T1069.002 | 6 | recon_burst |
| 100108 | Exécution whoami | Reconnaissance | T1033 | 10 | whoami |
| 100109 | Installation service Windows (7045) | Privilege Escalation | T1543.003 | 10 | service_install |
| 100110 | Requête web suspecte (SQLi, LFI, cmd) | Gaining Access | T1190 | 8 | web_sqli |
| 100111 | Nouveau fichier PHP dans racine web | Gaining Access | T1505.003 | 13 | webshell_php |
| 100112 | Effacement journal sécurité Windows (1102) | Covering Tracks | T1070.001 | 14 | log_clearing |
| 100113 | Volume sortant anormal (>=10 Mo) | Exfiltration | T1048, T1041 | 12 | exfiltration_volume |
| 100120 | Échec auth Windows (brique) | Gaining Access | T1110 | 5 | brute_force_windows |
| 100122 | Échec auth SSH (brique) | Gaining Access | T1110.001 | 5 | brute_force_ssh |
| 100130 | Connexion Windows réussie après échecs | Gaining Access | T1078 | 13 | success_after_failure |
| 100131 | Création compte Linux (useradd) | Persistence | T1136.001 | 8 | account_creation |
| 100132 | Reconnaissance PowerShell (whoami/net) | Reconnaissance | T1059.001, T1033 | 12 | powershell_recon |
| 100133 | Création tâche planifiée Windows | Persistence | T1053.005 | 10 | scheduled_task |
| 100134 | Modification crontab Linux | Persistence | T1053.003 | 10 | cron |
| 100135 | www-data lance programme | Execution | T1505.003 | 13 | wwwdata_exec |
| 100136 | Modification authorized_keys SSH | Persistence | T1098.004 | 11 | ssh_keys |
| 100137 | Effacement/troncature logs Linux | Covering Tracks | T1070.001 | 14 | log_clearing_linux |

### Règles IoC (plage 100200-100299)

| ID | Règle | Phase CEH | MITRE | Niveau | Source |
|----|-------|-----------|-------|--------|--------|
| 100201 | Connexion vers IP IoC (CDB) | Exfiltration | T1048, T1071 | 12 | CDB secucorp-ioc-ip |
| 100202 | Fichier hash IoC (CDB) | Gaining Access | T1505.003 | 13 | CDB secucorp-ioc-hash |
| 100203 | Webshell potentiel (nom IoC) | Gaining Access | T1505.003 | 14 | FIM syscheck |
| 100204 | Commande persistance IoC | Persistence | T1053.005, T1547.001 | 12 | Sysmon |

## 3. Capacités Wazuh activées par phase CEH

| Phase CEH | Capacité Wazuh | Fichier de config |
|-----------|----------------|-------------------|
| Reconnaissance | Rootcheck, Syscollector (inventaire), auditd | ossec.conf `<rootcheck>`, `<sca>` |
| Scanning | syscheck FIM (détection nouveaux fichiers), logs Apache | ossec.conf `<syscheck>` |
| Gaining Access | Règles 100110, 100111, 100101, 100102 | secucorp_rules.xml |
| Maintaining Access | Règles 100104, 100131, 100134, 100136, 100133, 100135, 100109 | secucorp_rules.xml |
| Covering Tracks | Règles 100112, 100137, FIM sur /var/log | secucorp_rules.xml, ossec.conf |

## 4. Détection malwares (Couche 3)

| Outil | Cible | Règle / déclencheur | MITRE |
|-------|-------|---------------------|-------|
| YARA + Active Response | /var/www/html/uploads, /tmp, /root/Downloads | active-response-yara.sh sur alerte FIM | T1505.003, T1059 |
| ClamAV (Linux) | fichiers système | logs clamav-daemon collectés par agent | T1505.003 |
| Microsoft Defender (Windows) | événements Defender | Windows Event Log collectés par agent | T1505.003 |
| Listes IoC CDB | IP + hash SHA-256 | règles 100201, 100202 | T1048, T1505.003 |

## 5. Active Response

| Événement déclencheur | Action | Conséquence forensique |
|----------------------|--------|------------------------|
| FIM sur dossier critique (niveau >= 7) | Scan YARA + copie en quarantaine | Artefact préservé dans /var/ossec/quarantine (non détruit) |
| Règle IoC hash (niveau >= 13) | Alerte critique + blocage IP optionnel | Journal d'alerte conservé pour analyse |
| Webshell détecté (niveau >= 14) | Quarantaine contrôlée + alerte dashboard | Fichier copié, hash SHA-256 consigné |
