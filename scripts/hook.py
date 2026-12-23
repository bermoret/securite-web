#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Hook PostToolUse de Claude Code : passe controle.py sur le fichier écrit.

Lit l'événement sur l'entrée standard, écrit un additionalContext s'il y a
quelque chose à dire. Sort toujours en 0 : il informe, il ne bloque pas.
"""
import hashlib
import json
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.dont_write_bytecode = True
import controle  # noqa: E402

SUIVIS = controle.EXT_JS + (".py", ".sql")
WEB = re.compile(r"(^|/)(app|pages|src|api|routes?|server|actions?|supabase|migrations)(/|$)|\.(tsx|jsx|vue|svelte|astro)$")
MAX_INDICES = 8


def racine_de(chemin):
    d = os.path.dirname(chemin)
    while True:
        if os.path.exists(os.path.join(d, ".git")) or os.path.exists(os.path.join(d, "package.json")):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return os.path.dirname(chemin)
        d = parent


def premiere_fois(session):
    """Vrai une fois par session ; en cas de doute, se tait."""
    if not session:
        return False
    nom = "securite-web-" + hashlib.sha256(str(session).encode()).hexdigest()[:16]
    try:
        os.close(os.open(os.path.join(tempfile.gettempdir(), nom), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        return True
    except OSError:
        return False


def message(evenement):
    entree = evenement.get("tool_input") or {}
    chemin = entree.get("file_path")
    if not isinstance(chemin, str) or not chemin.endswith(SUIVIS):
        return ""
    chemin = os.path.realpath(os.path.join(evenement.get("cwd") or os.getcwd(), chemin))
    if not os.path.isfile(chemin):
        return ""
    racine = racine_de(chemin)
    relatif = os.path.relpath(chemin, racine).replace(os.sep, "/")
    if controle.TESTS.search(relatif):
        return ""
    p = controle.Projet(racine, [chemin], leger=True)
    controle.controler(p)
    lignes = []
    if WEB.search(relatif) and premiere_fois(evenement.get("session_id")):
        lignes.append("Le skill securite-web s'applique aux pages, routes, formulaires et migrations écrits dans cette session "
                      "(contrôle d'accès dans la route, secrets sans valeur de repli, limite de débit, codes à usage unique).")
    if p.trouves:
        lignes.append("securite-web : %d indice(s) dans %s, à relire à la source avant de conclure." % (len(p.trouves), relatif))
        for x in p.trouves[:MAX_INDICES]:
            lignes.append("- %s ligne %d (%s) : %s" % (x["regle"], x["ligne"], x["niveau"], x["message"]))
        if len(p.trouves) > MAX_INDICES:
            lignes.append("- et %d autres" % (len(p.trouves) - MAX_INDICES))
    return "\n".join(lignes)


def main():
    try:
        texte = message(json.load(sys.stdin))
    except Exception:  # un hook d'information ne doit jamais gêner l'édition
        return 0
    if texte:
        print(json.dumps({"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": texte}}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
