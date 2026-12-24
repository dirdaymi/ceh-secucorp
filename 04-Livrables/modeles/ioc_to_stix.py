#!/usr/bin/env python3
# ioc_to_stix.py — Conversion des IoC (CSV) en bundle STIX 2.1 (L5)
# Usage : python3 ioc_to_stix.py ioc.csv ioc_INC-2026-001_stix.json
# Genere un Bundle STIX 2.1 avec un Indicator par IoC, un AttackPattern par technique
# et des relations "indicates".

import csv
import json
import sys
import uuid
from datetime import datetime

MITRE_MAP = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force",
    "T1078": "Valid Accounts",
    "T1136": "Create Account",
    "T1098": "Account Manipulation",
    "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell",
    "T1027": "Obfuscated Files or Information",
    "T1033": "System Owner/User Discovery",
    "T1087": "Account Discovery",
    "T1069": "Permission Groups Discovery",
    "T1543": "Create or Modify System Process",
    "T1053": "Scheduled Task/Job",
    "T1190": "Exploit Public-Facing Application",
    "T1505": "Server Software Component",
    "T1070": "Indicator Removal on Host",
    "T1048": "Exfiltration Over Alternative Protocol",
    "T1003": "OS Credential Dumping",
}

def guid(ns, name):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"{ns}/{name}"))

def main(csv_path, json_path):
    marking_id = "marking-definition--" + guid("secucorp", "marking")
    bundle_id = "bundle--" + guid("secucorp", "bundle")
    now = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z")

    objects = []

    objects.append({
        "type": "marking-definition",
        "id": marking_id,
        "created": now,
        "definition_type": "statement",
        "definition": "Confidentiel — exercice pédagogique SecuCorp. Usage interne uniquement."
    })

    techniques = {}
    indicators = []

    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            ioc_id = row.get("id", "IOC-??")
            ioc_type = row.get("type", "").strip().lower()
            valeur = row.get("valeur", "").strip()
            source = row.get("source_preuve", "")
            preuve = row.get("preuve_ev", "")
            contexte = row.get("contexte", "")
            mitre = row.get("mitre", "")
            confiance = row.get("confiance", "moyenne").strip().lower()
            pv = row.get("premiere_vue_utc", now)
            dv = row.get("derniere_vue_utc", pv)

            conf_map = {"haute": 90, "moyenne": 60, "faible": 30}
            conf = conf_map.get(confiance, 50)

            # Construire le pattern STIX selon le type
            pattern = ""
            labels = ["malicious-activity"]
            indicator_type = "watchlist"
            name = f"{ioc_id} — {valeur}"

            if ioc_type == "ipv4":
                pattern = f"[ipv4-addr:value = '{valeur}']"
            elif ioc_type == "sha256":
                pattern = f"[file:hashes.'SHA-256' = '{valeur}']"
            elif ioc_type == "fichier":
                pattern = f"[file:name = '{valeur}']"
            elif ioc_type == "compte":
                pattern = f"[account:user_id = '{valeur}']"
            elif ioc_type == "registre":
                pattern = f"[windows-registry-key:key = '{valeur}']"
            elif ioc_type == "tache":
                pattern = f"[scheduled-task:name = '{valeur}']"
            elif ioc_type == "url":
                pattern = f"[url:value = '{valeur}']"
            elif ioc_type == "domaine":
                pattern = f"[domain-name:value = '{valeur}']"

            if ioc_type in ("sha256",):
                indicator_type = "file-hash-watchlist"

            indicator_id = "indicator--" + guid("secucorp", ioc_id)
            indicator = {
                "type": "indicator",
                "id": indicator_id,
                "created": now,
                "modified": now,
                "name": name,
                "pattern_type": "stix",
                "pattern": pattern,
                "valid_from": pv,
                "labels": labels,
                "confidence": conf,
                "external_references": [
                    {
                        "source_name": "secucorp",
                        "external_id": ioc_id,
                        "description": f"{contexte} | Source preuve: {source} | Preuve: {preuve}"
                    }
                ],
                "object_marking_refs": [marking_id],
                "indicator_types": [indicator_type]
            }
            indicators.append(indicator)
            objects.append(indicator)

            # Techniques MITRE associees
            for tech in [t.strip() for t in mitre.split(";") if t.strip()]:
                if tech not in techniques:
                    techniques[tech] = "attack-pattern--" + guid("secucorp", tech)
                    objects.append({
                        "type": "attack-pattern",
                        "id": techniques[tech],
                        "created": now,
                        "modified": now,
                        "name": MITRE_MAP.get(tech, tech),
                        "external_references": [
                            {"source_name": "mitre-attack", "external_id": tech}
                        ],
                        "kill_chain_phases": [
                            {"kill_chain_name": "mitre-attack", "phase_name": "command-and-control"}
                        ],
                        "object_marking_refs": [marking_id]
                    })
                # relation indicates
                rel_id = "relationship--" + guid("secucorp", f"{ioc_id}-{tech}")
                objects.append({
                    "type": "relationship",
                    "id": rel_id,
                    "created": now,
                    "modified": now,
                    "relationship_type": "indicates",
                    "source_ref": indicator_id,
                    "target_ref": techniques[tech],
                    "object_marking_refs": [marking_id]
                })

    bundle = {
        "type": "bundle",
        "id": bundle_id,
        "spec_version": "2.1",
        "name": "SecuCorp INC-2026-001 IoC STIX 2.1",
        "version": "1.0",
        "created": now,
        "modified": now,
        "objects": objects
    }

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2, ensure_ascii=False)

    print(f"[OK] STIX 2.1 bundle ecrit : {json_path}")
    print(f"    {len(indicants) if (indicants := indicators) else 0} indicateurs, {len(techniques)} techniques")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(f"Usage : {sys.argv[0]} <ioc.csv> <out_stix.json>")
        sys.exit(1)
    main(sys.argv[1], sys.argv[2])
