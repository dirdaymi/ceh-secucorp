#!/usr/bin/env python3
# forensics/yara_scan.py
# Scan YARA d'une copie de travail pour détecter fichiers malveillants.
# Usage : python3 yara_scan.py --rules <repertoire_regles> --target <dossier_ou_fichier>
# Recherche de réputation par HASH UNIQUEMENT (pas d'envoi de fichier).
import argparse, subprocess, os

def run(cmd):
    print(f"[CMD] {' '.join(cmd)}")
    subprocess.run(cmd)

def main():
    ap = argparse.ArgumentParser(description="YARA - Détection fichiers malveillants")
    ap.add_argument("--rules", required=True, help="Répertoire ou fichier de règles YARA")
    ap.add_argument("--target", required=True, help="Fichier ou dossier à scanner (copie _WORK)")
    ap.add_argument("--out", default="yara_results.txt", help="Rapport de sortie")
    args = ap.parse_args()

    run(["yara", "-r", args.rules, args.target])

    print("[A_COMPLETER_APRES_CAPTURE] Vérifier réputation des hashs détectés (par hash uniquement, navigateur hôte).")

if __name__ == "__main__":
    main()
