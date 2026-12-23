#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""securite-web : lit les en-têtes de sécurité qu'une page renvoie réellement.

Usage :
    python3 entetes.py https://exemple.ch [https://autre.ch ...] [--json] [--strict]

Une requête GET par adresse, redirections suivies (cinq au plus), comme un
navigateur qui ouvre la page. Rien n'est testé ni forcé : le script lit ce que
le serveur répond. Les valeurs des cookies ne sont jamais affichées. Bibliothèque standard seule, Python 3.9 ou plus.
"""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request

AGENT = "securite-web-entetes/1.0"


class SansRedirection(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def lire(url, delai=15):
    """Suit au plus cinq redirections, et garde chaque saut pour le rapport."""
    ouvreur = urllib.request.build_opener(SansRedirection)
    sauts = []
    for _ in range(6):
        req = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "text/html,*/*"})
        try:
            rep = ouvreur.open(req, timeout=delai)
        except urllib.error.HTTPError as e:
            rep = e
        entetes = [(k.lower(), v) for k, v in rep.headers.items()]
        sauts.append((url, rep.status, entetes))
        suite = dict(entetes).get("location")
        if rep.status in (301, 302, 303, 307, 308) and suite:
            url = urllib.request.urljoin(url, suite)
            continue
        break
    return sauts


def directive(csp, nom):
    m = re.search(r"(?:^|;)\s*%s\s+([^;]*)" % re.escape(nom), csp, re.I)
    return m[1].strip() if m else None


def juger(url, statut, entetes):
    """Rend une liste (niveau, sujet, message). Niveaux : écart, à juger, ok."""
    h = {}
    for k, v in entetes:
        h.setdefault(k, []).append(v)
    un = lambda k: ", ".join(h.get(k, []))
    L = []
    https = url.lower().startswith("https://")
    local = bool(re.match(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::|/|$)", url, re.I))

    csp, essai = un("content-security-policy"), un("content-security-policy-report-only")
    if not csp:
        L.append(("écart", "CSP", "aucune Content-Security-Policy" + (" appliquée : celle qui existe est en mode rapport seulement" if essai else "")))
    else:
        scripts = directive(csp, "script-src") or directive(csp, "default-src")
        if scripts is None:
            L.append(("écart", "CSP", "ni script-src ni default-src : les scripts ne sont pas bornés"))
        else:
            if "'unsafe-inline'" in scripts and not re.search(r"'nonce-|'sha(?:256|384|512)-|'strict-dynamic'", scripts):
                L.append(("écart", "CSP", "script-src accepte les scripts en ligne sans nonce ni empreinte"))
            if "'unsafe-eval'" in scripts:
                L.append(("à juger", "CSP", "script-src accepte eval"))
            if re.search(r"(?:^|\s)(?:\*|https?:)(?:\s|$)", scripts):
                L.append(("écart", "CSP", "script-src accepte n'importe quel site"))
        if directive(csp, "object-src") is None and directive(csp, "default-src") is None:
            L.append(("à juger", "CSP", "object-src non borné"))
        if directive(csp, "base-uri") is None:
            L.append(("à juger", "CSP", "base-uri absent : une balise <base> injectée détourne les adresses relatives"))
        if directive(csp, "form-action") is None:
            L.append(("à juger", "CSP", "form-action absent : un formulaire injecté peut poster ailleurs"))
        if not any(x[1] == "CSP" and x[0] == "écart" for x in L):
            L.append(("ok", "CSP", "présente, scripts bornés"))

    cadre = directive(csp, "frame-ancestors") if csp else None
    if cadre is None and not un("x-frame-options"):
        L.append(("écart", "Cadre", "ni frame-ancestors ni X-Frame-Options : la page s'affiche dans le cadre d'un autre site"))
    else:
        L.append(("ok", "Cadre", "frame-ancestors %s" % cadre if cadre is not None else "X-Frame-Options %s" % un("x-frame-options")))

    hsts = un("strict-transport-security")
    if https and not local:
        age = re.search(r"max-age=(\d+)", hsts or "")
        if not hsts:
            L.append(("écart", "HSTS", "Strict-Transport-Security absent"))
        elif not age or int(age[1]) < 15552000:
            L.append(("à juger", "HSTS", "durée courte (%s) : six mois au moins" % (age[1] if age else "illisible")))
        else:
            L.append(("ok", "HSTS", hsts))
    elif not https and not local:
        L.append(("écart", "HTTPS", "la page finale est servie en clair"))

    if un("x-content-type-options").lower() != "nosniff":
        L.append(("écart", "Type", "X-Content-Type-Options: nosniff absent"))
    else:
        L.append(("ok", "Type", "nosniff"))

    ref = un("referrer-policy").lower()
    if not ref:
        L.append(("à juger", "Referrer", "Referrer-Policy absente : le navigateur applique sa règle par défaut"))
    elif re.search(r"unsafe-url|no-referrer-when-downgrade", ref):
        L.append(("écart", "Referrer", "%s : l'adresse complète part vers les autres sites" % ref))
    else:
        L.append(("ok", "Referrer", ref))

    if not un("permissions-policy"):
        L.append(("à juger", "Permissions", "Permissions-Policy absente : caméra, micro et position restent ouverts aux cadres"))
    if not un("cross-origin-opener-policy"):
        L.append(("à juger", "COOP", "Cross-Origin-Opener-Policy absente"))

    for c in h.get("set-cookie", []):
        nom = c.split("=", 1)[0].strip()
        attrs = c.lower()
        manque = [a for a, r in (("HttpOnly", r";\s*httponly"), ("Secure", r";\s*secure"), ("SameSite", r";\s*samesite=")) if not re.search(r, attrs)]
        if local and "Secure" in manque:
            manque.remove("Secure")
        session = re.search(r"sess|token|auth|sid|jwt|admin|login", nom, re.I)
        if manque:
            L.append(("écart" if session and "HttpOnly" in manque else "à juger", "Cookie", "%s sans %s" % (nom, ", ".join(manque))))
        if re.search(r";\s*samesite=none", attrs):
            L.append(("à juger", "Cookie", "%s en SameSite=None : il part avec les requêtes des autres sites" % nom))
    if h.get("set-cookie") and re.search(r"public|s-maxage", un("cache-control"), re.I):
        L.append(("écart", "Cache", "une réponse qui pose un cookie est mise en cache public"))

    if un("access-control-allow-origin") == "*" and un("access-control-allow-credentials").lower() == "true":
        L.append(("écart", "CORS", "ouvert à tous les sites avec les identifiants"))
    for k in ("server", "x-powered-by", "x-aspnet-version"):
        if re.search(r"\d+\.\d+", un(k)):
            L.append(("à juger", "Version", "%s annonce sa version : %s" % (k, un(k)[:60])))
    return L


SIGNE = {"écart": "✗", "à juger": "△", "ok": "✓"}


def main():
    ap = argparse.ArgumentParser(description="Lit les en-têtes de sécurité renvoyés par une page, par une requête GET.")
    ap.add_argument("urls", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--strict", action="store_true", help="code de sortie 1 s'il reste un écart")
    a = ap.parse_args()
    sortie, ecart = [], False
    for url in a.urls:
        if not re.match(r"https?://", url):
            url = "https://" + url
        try:
            sauts = lire(url)
        except Exception as e:  # réseau, certificat, délai : on le dit et on passe à la suivante
            sortie.append(dict(url=url, erreur=str(e)[:200]))
            continue
        final, statut, entetes = sauts[-1]
        # les cookies posés en chemin (connexion, langue) comptent aussi
        entetes = entetes + [(k, v) for _, _, e in sauts[:-1] for k, v in e if k == "set-cookie"]
        constats = juger(final, statut, entetes)
        if url.lower().startswith("http://") and not final.lower().startswith("https://") and not re.match(r"http://(?:localhost|127\.)", url):
            constats.insert(0, ("écart", "HTTPS", "pas de redirection vers https"))
        ecart = ecart or any(n == "écart" for n, _, _ in constats)
        sortie.append(dict(url=url, final=final, statut=statut, sauts=[(u, s) for u, s, _ in sauts],
                           constats=[dict(niveau=n, sujet=s, message=m) for n, s, m in constats]))
    if a.json:
        print(json.dumps(sortie, ensure_ascii=False, indent=1))
    else:
        for r in sortie:
            print("## %s" % r["url"])
            if "erreur" in r:
                print("  non lu : %s\n" % r["erreur"])
                continue
            if r["final"] != r["url"]:
                print("  arrive sur %s (%d)" % (r["final"], r["statut"]))
            for c in sorted(r["constats"], key=lambda c: list(SIGNE).index(c["niveau"])):
                print("  %s %-11s %s" % (SIGNE[c["niveau"]], c["sujet"], c["message"]))
            print()
    return 1 if a.strict and ecart else 0


if __name__ == "__main__":
    sys.exit(main())
