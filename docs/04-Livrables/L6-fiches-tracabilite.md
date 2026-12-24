---
titre: Fiches de chaîne de traçabilité (L6)
tags: [forensique, livrable-L6, chain-of-custody]
---

# Fiches de chaîne de traçabilité — SecuCorp INC-2026-001 (L6)

**Modèle :** `forensics/templates/Chain-of-Custody.md` (une fiche par preuve, export PDF).

---

## Registre des preuves (à remplir au fur et à mesure)

| ID | Machine | Type | Fichier | SHA-256 acquisition | SHA-256 après analyse | Identique ? | Statut |
|----|---------|------|---------|---------------------|-----------------------|-------------|--------|
| EV-001 | pc-user | mémoire | `EV-001_pc-user_mem_20261215.vmem` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-002 | pc-user | disque | `EV-002_pc-user_disk_20261215_WORK.raw` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-003 | srv-web | disque | `EV-003_srv-web_disk_20261215.vmdk` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-004 | srv-ad | journaux | `EV-004_srv-ad_logs_20261215.evtx` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-005 | srv-web | journaux | `EV-005_srv-web_auth.log_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-006 | réseau | capture | `EV-006_zeek_conn_20261215.pcap` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-007 | attacker | scan | `EV-007_nmap_20261215.txt` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-008 | srv-web | web | `EV-008_apache_access_20261215.log` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-009 | srv-web | fichier | `EV-009_cmd.php_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-010 | pc-user | processus | `EV-010_sysmon_proc_20261215.evtx` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-011 | srv-web | SSH | `EV-011_auth.log_ssh_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-012 | srv-web | SSH | `EV-012_auth.log_root_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-013 | pc-user | reconnaissance | `EV-013_powershell_4104_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-014 | pc-user | PowerShell | `EV-014_powershell_enc_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-015 | srv-ad | AD | `EV-015_security_4720_20261215.evtx` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-016 | srv-ad | AD | `EV-016_security_4728_20261215.evtx` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-017 | pc-user | persistance | `EV-017_scheduled_task_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-018 | pc-user | mémoire | `EV-018_lsass_creds_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-019 | srv-ad | impact | `EV-019_security_1102_20261215.evtx` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |
| EV-020 | réseau | exfiltration | `EV-020_zeek_exfil_20261215` | [A_COMPLETER_APRES_CAPTURE] | | ☐ oui ☐ non | acquis |

---

## Règles de remplissage (obligatoires)

1. **Une fiche par preuve** : copier `forensics/templates/Chain-of-Custody.md` → `forensics/custody/EV-nnn.md`, remplir, exporter en PDF.
2. **Toutes les heures en UTC** (fuseau d'origine précisé).
3. **SHA-256 à l'acquisition et après analyse** : doivent être identiques (sinon explication).
4. **Travail uniquement sur copies** (`_WORK`) ; originaux en lecture seule (`chattr +i`).
5. **Aucun secret, mot de passe ou clé privée** dans les fiches.

## Dossiers (non commités dans Git)

```
forensics/
  custody/          fiches EV-nnn.md + PDF exportés (L6)
  evidence/original/  originaux en lecture seule (hashés)
  evidence/work/      copies de travail (_WORK)
  evidence/reports/   sorties d'outils (Volatility, TSK, RegRipper…)
```

Les images disque/mémoire (`.vmdk`, `.vmem`, `.raw`, `.E01`) ne sont **pas commitées** dans Git : seuls leurs hashs et fiches sont versionnés.
