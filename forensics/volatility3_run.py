#!/usr/bin/env python3
# forensics/volatility3_run.py
# Exemple de commandes Volatility 3 pour analyse mémoire Windows (pc-user).
# Usage : python3 volatility3_run.py --mem <fichier.vmem> --symbols <repertoire_symboles>
# NE JAMAIS exécuter sur l'original : travailler sur la copie _WORK.
import argparse, subprocess, os

def run(cmd):
    print(f"[CMD] {' '.join(cmd)}")
    subprocess.run(cmd)

def main():
    ap = argparse.ArgumentParser(description="Volatility 3 - Analyse mémoire Windows")
    ap.add_argument("--mem", required=True, help="Fichier mémoire (copie _WORK .vmem/.raw)")
    ap.add_argument("--symbols", required=True, help="Répertoire des symboles Windows")
    ap.add_argument("--out", default="volatility_output", help="Répertoire de sortie")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    vol = ["python3", "vol.py", "-f", args.mem]

    plugins = [
        ("windows.pslist", "processus"),
        ("windows.pstree", "arborescence processus"),
        ("windows.netscan", "connexions réseau"),
        ("windows.dlllist", "DLL chargées"),
        ("windows.malfind", "injections mémoire"),
        ("windows.cmdline", "lignes de commande"),
        ("windows.credentials", "artefacts credentials"),
    ]

    for plugin, desc in plugins:
        out = os.path.join(args.out, f"{plugin.replace('.', '_')}.txt")
        run(vol + [plugin, "--output-file", out, "--output", "text"])
        print(f"[OK] {desc} -> {out}")

    print(f"\nTous les résultats dans : {args.out}")
    print("[A_COMPLETER_APRES_CAPTURE] Insérer les sorties réelles dans le rapport L1 (§6.2).")

if __name__ == "__main__":
    main()
