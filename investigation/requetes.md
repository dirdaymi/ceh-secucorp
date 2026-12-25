titre: Requêtes SIEM documentées (Investigation B)
tags: [siem, investigation, requetes, wazuh]
---

# Requêtes SIEM documentées — Investigation (Partie B)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


Toutes les requêtes sont exécutées dans **Wazuh Dashboard → Discover**, sur la plage de temps de l'attaque, heures en **UTC**.  
Chaque requête est accompagnée du résultat (capture `PB-*-01`…) et notée `Q-nn` pour être citée dans le rapport.

---

## Q-01 — Alertes par règle et machine (plage d'attaque)

```
index: wazuh-alerts-* AND @timestamp: [2026-12-14T08:00:00Z TO 2026-12-14T15:00:00Z]
| chart count() by rule.id, host.name
```

**Objectif :** lister toutes les alertes déclenchées pendant l'attaque, par règle et par machine.  
**Résultat attendu :** alertes 100110, 100111, 100101, 100103, 100106, 100104, 100105, 100133, 100112, 100113 sur `srv-web`, `pc-user`, `srv-ad`.  
**Preuve :** capture `PB-Triage-Q-001`.

---

## Q-02 — Processus suspects sur pc-user (Sysmon)

```
index: wazuh-alerts-* AND host.name: pc-user-secucorp AND rule.groups: sysmon
| chart count() by win.eventdata.image, win.eventdata.commandLine
```

**Objectif :** identifier les processus lancés sur `pc-user` pendant l'attaque (whoami, powershell, rundll32, outil de credential dumping).  
**Lien Volatility :** corréler avec `M-nn` (analyse mémoire).  
**Preuve :** capture `PB-Pivot-Q-002`.

---

## Q-03 — Création de compte et groupe privilégié (AD)

```
index: wazuh-alerts-* AND host.name: srv-ad-secucorp AND (rule.id: 100104 OR rule.id: 100105)
| table _time, rule.id, win.eventdata.targetUserName, win.eventdata.targetDomainName
```

**Objectif :** retrouver la création du compte `sec-backup` (4720) et son ajout aux Domain Admins (4728).  
**Preuve :** capture `PB-Pivot-Q-003`.

---

## Q-04 — Connexions réseau vers l'extérieur (Zeek)

```
index: wazuh-alerts-* AND rule.groups: exfiltration OR rule.id: 100113
| table _time, source.ip, destination.ip, connection.orig_bytes
```

**Objectif :** détecter le volume sortant anormal (≥ 10 Mo) vers l'IP attaquante `10.10.10.66`.  
**Preuve :** capture `PB-Pivot-Q-004`.

---

## Q-05 — Effacement de journaux

```
index: wazuh-alerts-* AND rule.id: 100112
| table _time, host.name, user.name
```

**Objectif :** confirmer l'effacement du journal de sécurité Windows (1102) sur `srv-ad`.  
**Preuve :** capture `PB-Pivot-Q-005`.

---

## Q-06 — Top IP sources d'alertes

```
index: wazuh-alerts-* AND @timestamp: [2026-12-14T08:00:00Z TO 2026-12-14T15:00:00Z]
| chart count() by source.ip
```

**Objectif :** identifier l'IP source principale de l'attaque (`10.10.10.66`). Alimente le tableau de bord SOC (top IP sources).  
**Preuve :** capture `PA4-Viz-Q-006`.

---

## Pivot multi-sources (chaîne documentée)

```
IP 10.10.10.66 (Zeek/alertes)
  → compte root sur srv-web (auth.log, alerte 100103)
    → processus sshd / cmd.exe (Sysmon, Q-02)
      → compte SECUCORP\a.benali sur pc-user (Security 4624)
        → PowerShell encodé (4104, Q-02)
          → création compte sec-backup sur srv-ad (4720, Q-03)
            → ajout Domain Admins (4728, Q-03)
              → tâche planifiée + vol credentials (mémoire, M-nn)
```

Chaque maillon est étayé par une capture et une requête copiée dans ce fichier (sujet : « capture d'écran + requête »).
