---
titre: PA4 — Tableau de bord SOC (A4)
tags: [siem, playbook, PA4, dashboard]
---

# PA4 — Tableau de bord SOC (partie A4, jalon J3)

> [!warning] Document hérité — audit du 2026-12-25
> Ce document décrit le scénario historique (réseau `10.10.10.0/24`, VM `srv-web`/`srv-ad`/`pc-user`, Server Windows) et non le lab réel. Source unique : `01-Architecture/Valeurs-de-reference.md` (VMnet10 `10.10.0.0/24`, 5 clones `-ceh-blue`, Server AlmaLinux, Kali hors réseau à corriger). Voir `AUDIT-REMEDIATION-2026-12-25.md`. Ne pas présenter ce document comme une preuve d'exécution.


**Responsable :** Louki · **Relecteur :** Soufiane
**Prérequis :** [[PA3-Regles-detection]] déployé, quelques alertes de test présentes (elles alimentent les graphiques).

Le sujet exige au moins **un** tableau de bord présentant : tentatives d'authentification, alertes par gravité, top IP sources, répartition par machine. On construit **« SOC SecuCorp »** avec 7 visualisations : les 4 exigées + 3 utiles à l'investigation.

Outil : **Explore → Visualize** de l'interface Wazuh (moteur OpenSearch Dashboards), index pattern `wazuh-alerts-*` ⚠ À VÉRIFIER (emplacement du menu selon la version).

---

## PA4-1 — Visualisations

| # | Nom (préfixe `SOC -`) | Exigé | Type | Configuration |
|---|---|---|---|---|
| V1 | Tentatives d'authentification | ✅ | Ligne (ou barres empilées) | Axe X : *Date histogram* `timestamp`, intervalle auto. Séries : *Filters* → `rule.groups:authentication_failed` (« Échecs ») et `rule.groups:authentication_success` (« Succès ») |
| V2 | Alertes par gravité | ✅ | Barres verticales | *Range* sur `rule.level` : 3-6 « Faible », 7-11 « Moyenne », 12-14 « Élevée », 15-16 « Critique » |
| V3a | Top IP sources (Linux, web, réseau) | ✅ | Tableau | *Terms* `data.srcip`, taille 10, + sous-colonne *Terms* `agent.name` |
| V3b | Top IP sources (Windows / AD) | ✅ | Tableau | *Terms* `data.win.eventdata.ipAddress`, taille 10, filtre `NOT data.win.eventdata.ipAddress:("-" or "127.0.0.1" or "::1")` |
| V4 | Événements par machine | ✅ | Secteurs (donut) | *Terms* `agent.name`, taille 10 |
| V5 | Détections SecuCorp par technique | ➕ | Barres horizontales | Filtre `rule.groups:secucorp` ; *Terms* `rule.mitre.id` puis `rule.id` |
| V6 | Alertes élevées récentes | ➕ | Recherche enregistrée (Discover) | `rule.level >= 10` ; colonnes `timestamp`, `agent.name`, `rule.id`, `rule.description`, `data.srcip`, `data.win.eventdata.ipAddress` |

> [!tip] Une seule IP source ?
> Les IP arrivent dans deux champs selon la source (`data.srcip` pour Linux, Apache et Zeek ; `data.win.eventdata.ipAddress` pour Windows). Deux tableaux côte à côte sont plus fiables qu'un champ calculé. Le dire dans le rapport : c'est une limite de normalisation des données, que connaît tout analyste SOC.

> [!warning] V4 et l'index
> Sur `wazuh-alerts-*`, V4 compte les **alertes** par machine. Pour compter **tous les événements**, dupliquer V4 sur `wazuh-archives-*` (« SOC - Événements bruts par machine »). Mettre les deux : l'écart entre volume brut et alertes montre le travail de filtrage du SIEM.

---

## PA4-2 — Assemblage

**Dashboards → Create new dashboard** → ajouter V1 à V6 :

```text
┌──────────────────────────────┬──────────────────┐
│ V1 Tentatives d'auth.        │ V2 Gravité        │
├──────────────┬───────────────┼──────────────────┤
│ V3a Top IP   │ V3b Top IP Win│ V4 Par machine    │
├──────────────┴───────────────┴──────────────────┤
│ V5 Détections SecuCorp par technique MITRE       │
├──────────────────────────────────────────────────┤
│ V6 Alertes élevées récentes                      │
└──────────────────────────────────────────────────┘
```

Enregistrer sous **SOC SecuCorp**, cocher « Store time with dashboard » avec la plage *Last 24 hours*.

> [!example] 📸 CAPTURE `PA4-2-01` — Tableau de bord après les tests
> **Quoi :** le tableau de bord complet, plage de temps couvrant la campagne de tests PA3-5.
> **Fichier :** `captures/PA4/PA4-2-01_siem_AAAAMMJJ_louki.png`
> **Rapport :** §3 Architecture du SIEM. Une **seconde** capture sur la plage de l'attaque ira en §5 Détection de l'incident.

---

## PA4-3 — Export (livrable L3)

**Dashboards Management → Saved objects** → cocher le tableau de bord **SOC SecuCorp** → **Export** avec « Include related objects » → fichier `.ndjson` ⚠ À VÉRIFIER (libellés selon la version).

```bash
# [PC de Louki]
sha256sum soc-secucorp.ndjson >> livrables/L3/SHA256SUMS
```

Test de restauration (preuve que l'export est utilisable) : supprimer une visualisation, réimporter le `.ndjson`, vérifier qu'elle revient.

> [!tip] 💾 COMMIT
> **Branche :** `louki/pa4-dashboard` · **Fichiers :** `siem/dashboard/soc-secucorp.ndjson`, `livrables/L3/soc-secucorp.ndjson`, `livrables/L3/SHA256SUMS`
> **Message :** `feat(dashboard): tableau de bord SOC SecuCorp et export`

Une fois PA3 et PA4 validés : instantané `siem-J3-regles-validees`, tag Git **`j3-siem-pret`**, et message à Soufiane : **feu vert pour l'attaque**.
