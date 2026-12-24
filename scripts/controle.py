#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""securite-web : relève dans un ou plusieurs dossiers de code les indices de
20 attaques connues, des failles classiques du web (injection, session, envoi de
fichier, configuration, dépendances) et de celles des apps à IA, avec fichier:ligne.

Usage :
    python3 controle.py <dossier> [<dossier> ...] [--regle ATK-08,ATK-13]
                        [--fichiers a.ts b.ts] [--json] [--out rapport.md]
                        [--max 8] [--strict]
    python3 controle.py <dossier> --leger --fichiers a.ts   (lit ces fichiers seuls)
    python3 controle.py --liste-regles

Le script lit, il n'exécute rien et n'envoie rien sur le réseau. Il ne juge pas :
  sûr           écart quasi certain, à confirmer d'un coup d'oeil
  à confirmer   à relire à la source avant de compter un écart
  absence       une protection attendue n'apparaît nulle part dans le projet
Une règle sans indice n'est pas une règle respectée : voir « à la main » dans
SKILL.md. Bibliothèque standard seule, Python 3.9 ou plus.
"""
import argparse
import json
import os
import re
import subprocess
import sys

REGLES = [
    ("ATK-01", "Rapid Reset (HTTP/2)"),
    ("ATK-02", "Troncature bcrypt à 72 octets (identifiant de 52 caractères)"),
    ("ATK-03", "Assertion SAML forgée"),
    ("ATK-04", "Email usurpé (connexion Microsoft, expéditeur)"),
    ("ATK-05", "2FA forcée par alias ou lots GraphQL"),
    ("ATK-06", "Code 2FA rejoué"),
    ("ATK-07", "Regex qui bloque le serveur (ReDoS)"),
    ("ATK-08", "JWT signé avec la clé publique (confusion d'algorithme)"),
    ("ATK-09", "Requête passée en douce derrière le proxy (smuggling)"),
    ("ATK-10", "Cache empoisonné par un en-tête"),
    ("ATK-11", "Limite de débit contournée"),
    ("ATK-12", "RLS contournée par une vue"),
    ("ATK-13", "Jeton prévisible (Math.random)"),
    ("ATK-14", "Secret deviné par le temps de réponse"),
    ("ATK-15", "Cookie chiffré sans authentification (padding oracle)"),
    ("ATK-16", "Pollution de prototype"),
    ("ATK-17", "Code exécuté dans un gabarit (SSTI)"),
    ("ATK-18", "Lecture de fichiers par XML (XXE)"),
    ("ATK-19", "WebSocket détourné (CSWSH)"),
    ("ATK-20", "Identifiant cloné en Unicode"),
    ("BASE-01", "Route qui touche aux données sans contrôle d'accès"),
    ("BASE-02", "Secret écrit dans le code ou valeur de repli publique"),
    ("BASE-03", "Champs reçus écrits tels quels (affectation de masse)"),
    ("INJ-01", "Injection SQL"),
    ("INJ-02", "Script injecté dans la page (XSS)"),
    ("INJ-03", "Commande système construite avec une entrée"),
    ("INJ-04", "Fichier lu ou écrit hors du dossier prévu (traversée de chemin)"),
    ("INJ-05", "Requête du serveur vers une adresse choisie par l'appelant (SSRF)"),
    ("INJ-06", "Redirection ouverte"),
    ("SES-01", "Cookie de session mal posé, jeton rangé dans le navigateur"),
    ("SES-02", "Action déclenchée depuis un autre site (CSRF)"),
    ("UPL-01", "Fichier reçu sans borne ni contrôle"),
    ("CFG-01", "En-têtes de sécurité et CSP"),
    ("CFG-02", "CORS trop large"),
    ("CFG-03", "Secret envoyé au navigateur"),
    ("ERR-01", "Erreur bavarde, secret dans les journaux"),
    ("ERR-02", "Contrôle qui laisse passer quand il échoue, porte de développement"),
    ("DEP-01", "Chaîne d'approvisionnement (paquets)"),
    ("DEP-02", "GitHub Actions détournées"),
    ("OAU-01", "OAuth : state, PKCE, adresse de retour"),
    ("IA-01", "Injection de prompt vers un outil qui agit"),
    ("IA-02", "Sortie du modèle exécutée ou affichée brute"),
    ("IA-03", "Serveur MCP : jeton, audience, enregistrement"),
    ("IA-04", "Appels de modèle sans plafond"),
]
NOMS = dict(REGLES)

# Planchers relevés le 2026-12-23 (npm advisories, nextjs.org/blog). Ils vieillissent :
# npm audit fait foi. (paquet, règle, bornes) ; une borne = (depuis, corrigé en).
PLANCHERS = [
    ("next", "ATK-09", [("0", "15.5.31"), ("16.0.0", "16.5.2")],
     "version sous la mise à jour de sécurité Next.js de décembre 2026"),
    ("samlify", "ATK-03", [("0", "2.13.0")], "signature wrapping, injection XML"),
    ("xml-crypto", "ATK-03", [("4.0.0", "6.0.1")], "vérification de signature contournable"),
    ("@node-saml/node-saml", "ATK-03", [("0", "5.1.0")], "authentification contournable"),
    ("passport-saml", "ATK-03", [("0", "9999")], "paquet abandonné, voir @node-saml/passport-saml"),
    ("jsonwebtoken", "ATK-08", [("0", "9.0.0")], "algorithme par défaut non sûr"),
    ("ws", "ATK-19", [("8.0.0", "8.23.0")], "déni de service par épuisement mémoire"),
    ("fast-xml-parser", "ATK-18", [("0", "4.5.5"), ("5.0.0", "5.12.1")], "expansion d'entités, DoS"),
    ("handlebars", "ATK-17", [("0", "4.7.10")], "injection de JavaScript à la compilation"),
    ("ejs", "ATK-17", [("0", "3.1.10")], "pollution vers exécution de code"),
    ("lodash", "ATK-16", [("0", "4.17.21")], "pollution de prototype"),
]

IGNORES = {"node_modules", ".git", ".next", "dist", "build", "out", "coverage", ".turbo",
           ".vercel", "vendor", "__pycache__", ".venv", "venv", "Pods", ".expo"}
EXT_JS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte", ".astro")
EXT = EXT_JS + (".py", ".sql", ".prisma", ".graphql", ".toml", ".yml", ".yaml", ".conf")
NOMS_UTILES = {"package.json", "vercel.json", "Dockerfile", "Caddyfile", "Procfile"}
VERROUS = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "npm-shrinkwrap.json")
REGLAGES_PAQUETS = (".npmrc", "pnpm-workspace.yaml", ".yarnrc.yml", "bunfig.toml", "renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json", "dependabot.yml", "dependabot.yaml", "package.json")
TESTS = re.compile(r"(^|/)(design[_-](?:handoff|proposal)[^/]*|tests?|__tests__|e2e|spec|fixtures?|mocks?|examples?|docs)(/|$)|\.(test|spec|stories)\.", re.I)
OUTILS = re.compile(r"(^|/)(scripts?|seeds?|tools?|bin)(/|$)|(^|/)(prisma/)?seed", re.I)
SECRET = r"(?:secret|token|passw(?:or)?d|signature|hmac|digest|api_?key|apikey|otp|csrf|nonce|sig)"


def version(v):
    base, _, pre = v.partition("-")
    n = [int(x) for x in re.findall(r"\d+", base)[:3]]
    return tuple(n + [0] * (3 - len(n))) + ((0,) if pre else (1,))


def sous_plancher(v, bornes):
    choisi = None
    for depuis, corrige in bornes:
        if version(v) >= version(depuis):
            choisi = corrige
        elif choisi is None:
            return None
    return choisi if choisi and version(v) < version(choisi) else None


def lister(racine):
    try:
        out = subprocess.run(["git", "-C", racine, "ls-files", "-co", "--exclude-standard", "-z"],
                             capture_output=True, timeout=60)
        if out.returncode == 0 and out.stdout:
            chemins = [c for c in out.stdout.decode("utf-8", "replace").split("\0") if c]
        else:
            raise OSError
    except (OSError, subprocess.SubprocessError):
        chemins = []
        for d, ds, fs in os.walk(racine):
            ds[:] = [x for x in ds if x not in IGNORES]
            chemins += [os.path.relpath(os.path.join(d, f), racine) for f in fs]
    return [c.replace(os.sep, "/") for c in chemins
            if not (set(c.replace(os.sep, "/").split("/")[:-1]) & IGNORES)]


def lire(racine, rel, limite=1_500_000):
    p = os.path.join(racine, rel)
    try:
        if os.path.islink(p) or os.path.getsize(p) > limite:
            return None
        with open(p, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def sans_commentaires(t, ext):
    """Remplace les commentaires par des blancs, en gardant les positions."""
    blanc = lambda m: re.sub(r"[^\n]", " ", m.group(0))
    if ext == ".sql":
        return re.sub(r"--[^\n]*|/\*.*?\*/", blanc, t, flags=re.S)
    if ext in EXT_JS:
        t = re.sub(r"(?m)^[ \t]*/\*.*?\*/", blanc, t, flags=re.S)
        return re.sub(r"(?m)(^[ \t]*|[;{},)][ \t]+)//[^\n]*", blanc, t)
    if ext in (".py", ".toml", ".yml", ".yaml", ".conf"):
        return re.sub(r"(?m)^[ \t]*#[^\n]*", blanc, t)
    return t


def appel(t, debut, limite=2500):
    """Texte d'un appel, de la parenthèse ouvrante à sa fermante."""
    i = t.find("(", debut)
    if i < 0:
        return ""
    prof = 0
    for j in range(i, min(len(t), i + limite)):
        if t[j] == "(":
            prof += 1
        elif t[j] == ")":
            prof -= 1
            if prof == 0:
                return t[i:j + 1]
    return t[i:i + limite]


class Projet:
    def __init__(self, racine, seulement=None, leger=False):
        self.racine = os.path.abspath(racine)
        self.nom = os.path.basename(self.racine)
        self.trouves = []
        self.surface = {}
        self.leger = leger
        if leger:
            reel = os.path.realpath(self.racine)
            tous = [os.path.relpath(os.path.realpath(f), reel).replace(os.sep, "/") for f in seulement or []]
            tous = [c for c in tous if not c.startswith("../")]
            if os.path.isfile(os.path.join(self.racine, "package.json")):
                tous.append("package.json")
        else:
            tous = lister(self.racine)
        self.tous = tous
        self.textes = {}
        for c in tous:
            base = os.path.basename(c)
            if not (c.endswith(EXT) or base in NOMS_UTILES) or base.endswith((".min.js", "-lock.yaml")):
                continue
            if TESTS.search(c) and base != "package.json":
                continue
            t = lire(self.racine, c)
            if t is None or (len(t) > 5000 and t.count("\n") < len(t) / 2000):
                continue
            self.textes[c] = sans_commentaires(t, os.path.splitext(c)[1])
        self.seulement = None
        if seulement:
            self.seulement = {os.path.relpath(os.path.realpath(f), os.path.realpath(self.racine)).replace(os.sep, "/")
                              for f in seulement}
        self.js = {c: t for c, t in self.textes.items() if c.endswith(EXT_JS)}
        self.py = {c: t for c, t in self.textes.items() if c.endswith(".py")}
        self.sql = {c: t for c, t in self.textes.items() if c.endswith(".sql")}
        self.deps = {}
        for c, t in self.textes.items():
            if os.path.basename(c) == "package.json":
                try:
                    p = json.loads(t)
                except ValueError:
                    continue
                for bloc in ("dependencies", "devDependencies"):
                    if isinstance(p, dict) and isinstance(p.get(bloc), dict):
                        self.deps.update({k: str(v) for k, v in p[bloc].items()})
        self.code = "\n".join(list(self.js.values()) + list(self.py.values()))

    def a(self, *noms):
        return any(n in self.deps for n in noms)

    def note(self, regle, niveau, chemin, pos, message):
        if self.leger and niveau == "absence":
            return
        if self.seulement is not None and chemin not in self.seulement:
            return
        ligne, extrait = 0, ""
        if chemin and pos is not None and chemin in self.textes:
            t = self.textes[chemin]
            ligne = t.count("\n", 0, pos) + 1
            extrait = t.split("\n")[ligne - 1].strip()[:140]
            extrait = re.sub(r"(['\"`])([A-Za-z0-9_\-+/=.]{24,})\1",
                             lambda g: g[0] if re.fullmatch(r"[A-Za-z]+(?:[-_.][A-Za-z]+)*", g[2]) else "%s***%s" % (g[1], g[1]), extrait)
            if regle == "BASE-02":
                extrait = re.sub(r"(['\"`])[^'\"`]{4,}\1", r"\1***\1", extrait)
        cle = (regle, chemin, ligne, message)
        if cle in {(x["regle"], x["chemin"], x["ligne"], x["message"]) for x in self.trouves}:
            return
        if niveau == "sûr" and chemin and OUTILS.search(chemin):
            niveau = "à confirmer"
        self.trouves.append(dict(regle=regle, niveau=niveau, chemin=chemin or "", ligne=ligne,
                                 extrait=extrait, message=message))

    def cherche(self, regle, niveau, motif, message, ou=None, drap=re.I, sauf=None):
        for c, t in (self.js if ou is None else ou).items():
            for m in re.finditer(motif, t, drap):
                if sauf and sauf(t, m):
                    continue
                self.note(regle, niveau, c, m.start(), message)


def versions_installees(p):
    vues = {}
    for c in p.tous:
        b = os.path.basename(c)
        if b not in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock"):
            continue
        t = lire(p.racine, c, 30_000_000) or ""
        if b == "package-lock.json":
            try:
                paquets = json.loads(t).get("packages", {})
            except ValueError:
                continue
            for k, v in paquets.items():
                if "node_modules/" in k and isinstance(v, dict) and v.get("version"):
                    vues.setdefault((k.split("node_modules/")[-1], c), set()).add(v["version"])
        elif b == "pnpm-lock.yaml":
            for m in re.finditer(r"(?m)^  '?/?((?:@[\w.-]+/)?[\w.-]+)@(\d[\w.+-]*)", t):
                vues.setdefault((m[1], c), set()).add(m[2])
        else:
            for m in re.finditer(r'(?m)^"?((?:@[\w.-]+/)?[\w.-]+)@[^\n]*:\n\s+version:? "?(\d[\w.+-]*)', t):
                vues.setdefault((m[1], c), set()).add(m[2])
    return vues


def controler(p):
    S = p.surface
    J = p.js

    # Versions, rattachées à la règle qu'elles ouvrent
    if p.seulement is None:
        for (nom, verrou), vs in sorted(versions_installees(p).items()):
            for paquet, regle, bornes, raison in PLANCHERS:
                if paquet == nom:
                    for v in sorted(vs):
                        cible = sous_plancher(v, bornes)
                        if cible:
                            suite = "" if cible == "9999" else " ; corrigé en %s" % cible
                            p.note(regle, "sûr", verrou, None, "%s@%s : %s%s" % (nom, v, raison, suite))

    # ATK-01
    serveurs = [c for c in p.textes if os.path.basename(c) in ("Dockerfile", "Caddyfile", "fly.toml", "render.yaml", "Procfile")
                or c.endswith("nginx.conf") or os.path.basename(c).startswith("docker-compose")]
    S["ATK-01"] = bool(serveurs) or "http2" in p.code
    p.cherche("ATK-01", "à confirmer", r"\bhttp2\.create(?:Secure)?Server\s*\(", "serveur HTTP/2 maison : version de Node et plafond de flux à vérifier")
    for c in serveurs:
        p.note("ATK-01", "à confirmer", c, 0, "service hors Vercel possible : le proxy devant lui doit être protégé")

    # ATK-02
    S["ATK-02"] = bool(re.search(r"\bbcrypt", p.code)) or p.a("bcrypt", "bcryptjs", "@node-rs/bcrypt")
    if S["ATK-02"]:
        borne = re.search(r"\btruncates\s*\(|byteLength[^\n]{0,60}72|(?:pass|mdp|motDePasse)\w*\s*:[^\n]{0,80}\.max\(\s*(?:[1-6]?\d|7[0-2])\s*[,)]|(?:MAX|max)\w*(?:PASS|Pass)\w*\s*=\s*(?:[1-6]?\d|7[0-2])\b", p.code)
        for c, t in J.items():
            for m in re.finditer(r"\b(?:bcrypt(?:js)?|bcryptjs)\s*\.\s*(hash|hashSync|compare|compareSync)\s*\(", t):
                arg = re.split(r",", appel(t, m.start())[1:], maxsplit=1)[0].strip()
                if re.search(r"\+|\$\{|\.concat\(|\.join\(", arg):
                    p.note("ATK-02", "sûr", c, m.start(), "bcrypt reçoit une concaténation : la fin peut être ignorée au-delà de 72 octets")
                elif m[1].startswith("hash") and not borne and not re.match(r"['\"]", arg):
                    p.note("ATK-02", "à confirmer", c, m.start(), "aucune borne à 72 octets sur ce qui est haché")

    # ATK-03
    S["ATK-03"] = p.a("samlify", "saml2-js", "passport-saml", "@node-saml/node-saml", "@node-saml/passport-saml", "@boxyhq/saml-jackson") or bool(re.search(r"SAMLResponse|python3-saml|onelogin\.saml2", p.code))
    p.cherche("ATK-03", "sûr", r"(?:want(?:Assertions|Authn\w*|Message|LogoutRequest)\w*Signed|validateSignature|strict)\s*:\s*false", "signature SAML non exigée",
              sauf=lambda t, m: "saml" not in t.lower())
    p.cherche("ATK-03", "à confirmer", r"SAMLResponse", "traitement d'une réponse SAML : signature, audience, expiration et rejeu à vérifier")

    # ATK-04
    S["ATK-04"] = bool(re.search(r"azure-ad|microsoft-entra-id|AzureAD|login\.microsoftonline|allowDangerousEmailAccountLinking", p.code)) or p.a("nodemailer", "resend", "postmark", "@sendgrid/mail")
    p.cherche("ATK-04", "à confirmer", r"allowDangerousEmailAccountLinking\s*:\s*true", "comptes reliés sur la seule foi de l'email du fournisseur")
    p.cherche("ATK-04", "à confirmer", r"login\.microsoftonline\.com/(?:common|organizations|consumers)\b", "connexion Microsoft ouverte à tous les tenants : l'email n'y est pas une identité")
    for c, t in J.items():
        for m in re.finditer(r"\b(?:AzureAD(?:Provider)?|MicrosoftEntraID(?:Provider)?)\s*\(", t):
            a = appel(t, m.start())
            if not re.search(r"tenantId|issuer", a):
                p.note("ATK-04", "à confirmer", c, m.start(), "fournisseur Microsoft sans tenant ni issuer : tous les tenants acceptés")

    # ATK-05 et ATK-06 : vérification de code
    S["ATK-05"] = p.a("graphql", "@apollo/server", "graphql-yoga", "apollo-server", "mercurius", "@graphql-yoga/node")
    if S["ATK-05"] and not re.search(r"maxAliases|graphql-armor|allowBatchedHttpRequests\s*:\s*false|costLimit|aliasLimit", p.code):
        p.note("ATK-05", "absence", None, None, "GraphQL sans limite d'alias ni de lots")
    otp = r"\b(?:verif(?:y|ier)\w*(?:Otp|OTP|Totp|TOTP|Code|Pin|2fa|TwoFactor)\w*|(?:totp|authenticator|speakeasy\.totp|otplib)\.(?:verify|check|validate)\w*)\s*\("
    maison = {c: t for c, t in J.items() if re.search(otp, t)
              and not re.search(r"^\s*['\"]use client['\"]|from\s+['\"]react-native", t)
              and not re.search(r"auth\s*\.\s*verifyOtp\s*\(", t)}
    S["ATK-06"] = bool(maison) or p.a("otplib", "speakeasy", "otpauth", "@otplib/preset-default")
    for c, t in maison.items():
        m = re.search(otp, t)
        if not re.search(r"attempt|tentative|essais|rate_?limit|lockout|tooMany|throttle", t, re.I):
            p.note("ATK-05", "à confirmer", c, m.start(), "vérification de code sans compteur d'essais visible dans ce fichier")
        if not re.search(r"used_?At|consum|lastUsed|last_?step|last_?counter|\.delete\(|delete\(|deleteMany|deleteOne|updateMany|utilis[ée]|invalidat", t, re.I):
            p.note("ATK-06", "à confirmer", c, m.start(), "code vérifié sans trace d'usage unique dans ce fichier")
    if maison:
        S["ATK-05"] = True

    # ATK-07
    S["ATK-07"] = bool(J or p.py)
    imbrique = r"\((?:\?:)?(?:[^()\\\n]|\\.){0,60}[+*](?:[^()\\\n]|\\.){0,3}\)[+*]"
    for c, t in J.items():
        for m in re.finditer(r"(?<![\w)\]/*<])/(?![/*\s])((?:\\.|\[(?:\\.|[^\]\\\n])*\]|[^/\\\n\[])+)/[dgimsuvy]*(?=\s*[.,;)\]\n:}])", t):
            corps = m[1]
            n = re.search(imbrique, corps)
            if n and ambigu(n.group(0)):
                p.note("ATK-07", "à confirmer", c, m.start(), "quantificateurs imbriqués : à mesurer avec une entrée longue")
        for m in re.finditer(r"new RegExp\s*\(", t):
            a = appel(t, m.start())
            trous = re.findall(r"\$\{([^}]*)\}", a)
            if trous and all(re.fullmatch(r"\s*(?:[A-Z][A-Z0-9_]*|[\w.]+\.source)\s*", x) for x in trous):
                continue
            if re.fullmatch(r"\(\s*(?:[A-Z][A-Z0-9_]*|[\w.]+\.source)\s*(?:,\s*['\"]\w*['\"]\s*)?\)", a):
                continue
            if re.match(r"\(\s*(?:['\"][^'\"]*['\"]|/)", a) and "+" not in a.split(",")[0]:
                continue
            if re.match(r"\(\s*`[^`$]*`", a):
                continue
            if re.search(r"escape|echapp|échapp", t[max(0, m.start() - 300):m.end() + len(a)], re.I) or r"\\$&" in t:
                continue
            p.note("ATK-07", "à confirmer", c, m.start(), "regex construite avec une variable non échappée")

    # ATK-08
    S["ATK-08"] = p.a("jsonwebtoken", "jose", "jwt-simple", "@auth/core", "next-auth") or bool(re.search(r"\bjwt\b", p.code, re.I))
    for c, t in J.items():
        for m in re.finditer(r"\b(?:jwt|jsonwebtoken|JWT)\s*\.\s*verify\s*\(|\bjwtVerify\s*(?:<[^>]*>)?\s*\(", t):
            a = appel(t, m.start())
            algs = re.search(r"algorithms\s*:\s*\[([^\]]*)\]", a)
            if not algs:
                p.note("ATK-08", "à confirmer", c, m.start(), "vérification sans liste d'algorithmes explicite")
            elif re.search(r"none", algs[1], re.I):
                p.note("ATK-08", "sûr", c, m.start(), "algorithme « none » accepté")
            elif re.search(r"HS\d", algs[1]) and re.search(r"(?:RS|PS|ES|EdDSA)", algs[1]):
                p.note("ATK-08", "sûr", c, m.start(), "HMAC et clé publique acceptés ensemble : confusion d'algorithme")
        for m in re.finditer(r"\bjwt\.decode\s*\(|\bdecodeJwt\s*\(|\bjwtDecode\s*(?:<[^>]*>)?\s*\(|split\(\s*['\"]\.['\"]\s*\)\s*\[\s*1\s*\]", t):
            if "split" in m[0] and not re.search(r"atob|base64|jwt", t[m.start() - 200 if m.start() > 200 else 0:m.end() + 200], re.I):
                continue
            p.note("ATK-08", "à confirmer", c, m.start(), "JWT lu sans vérifier la signature : ne doit rien autoriser")

    # ATK-09
    S["ATK-09"] = True
    p.cherche("ATK-09", "sûr", r"insecureHTTPParser\s*:\s*true|--insecure-http-parser", "analyse HTTP laxiste activée")
    p.cherche("ATK-09", "à confirmer", r"\bfetch\s*\([^;]{0,300}?headers\s*:\s*(?:req|request)\.headers\s*[,}\n]", "relais qui recopie tous les en-têtes entrants", drap=re.S)
    for c, t in p.textes.items():
        if re.search(r"(^|/)(next\.config\.\w+|vercel\.json)$", c):
            for m in re.finditer(r"destination['\"]?\s*:\s*(?:['\"`]https?://|`\$\{)", t):
                ctx = t[max(0, m.start() - 400):m.start()]
                if "rewrites" in t and not re.search(r"redirects?['\"]?\s*[:(](?!.*rewrites)", ctx, re.S):
                    p.note("ATK-09", "à confirmer", c, m.start(), "réécriture vers un serveur externe : qui interprète la requête derrière ?")

    # ATK-10
    S["ATK-10"] = bool(J)
    hote = r"\.get\(\s*['\"](?:x-forwarded-host|x-forwarded-proto|x-original-url|x-rewrite-url|x-forwarded-scheme|host)['\"]\s*\)|headers\s*\[\s*['\"](?:x-forwarded-host|x-original-url|x-rewrite-url|host)['\"]\s*\]"
    for c, t in J.items():
        for m in re.finditer(hote, t, re.I):
            if re.search(r"origin", t[max(0, m.start() - 400):m.end() + 400], re.I) and re.search(r"new URL\([^)]*\)\.host|\.host\s*[!=]==|[!=]==\s*(?:host|hote)|ALLOWED|includes\(|\.has\(", t[max(0, m.start() - 400):m.end() + 600]):
                continue  # comparaison d'origine : usage légitime
            cache = re.search(r"s-maxage|revalidate\s*=\s*[1-9]|unstable_cache|['\"]use cache|public,\s*max-age", t)
            p.note("ATK-10", "à confirmer", c, m.start(),
                   "en-tête du client repris dans une réponse mise en cache" if cache else "hôte pris dans un en-tête : lien d'email, redirection ou cache ?")
        m = re.search(r"['\"`]public,[^'\"`]*(?:max-age|s-maxage)|['\"`][^'\"`]*s-maxage=\d", t)
        if m and re.search(r"\b(?:getServerSession|cookies\(\)|auth\(\)|getUser\(\)|req(?:uest)?\.cookies|requireUser|requireSession|requireAdmin)", t):
            p.note("ATK-10", "à confirmer", c, m.start(), "cache public dans un fichier qui lit une session")

    # ATK-11
    limite = r"verrouEnCours|checkBotId|rate_?-?limit|@upstash/ratelimit|throttle\w*\(|tooManyRequests|status:\s*429|\b429\b"
    sensibles = [c for c in J if re.search(r"(^|/)(api|routes?|actions?|server)(/|\.)", c, re.I)
                 and re.search(r"login|sign-?in|signup|register|inscription|forgot|reset|otp|magic|verify|contact|password|passe", c, re.I)]
    S["ATK-11"] = bool(sensibles) or bool(re.search(limite, p.code, re.I)) or bool(re.search(r"CredentialsProvider|Credentials\(|anthropic|openai", p.code, re.I))
    if S["ATK-11"] and not re.search(limite, p.code, re.I):
        p.note("ATK-11", "absence", None, None, "connexion, email ou IA sans aucune limite de débit dans le code (pare-feu de l'hébergeur ?)")
    p.cherche("ATK-11", "à confirmer", r"x-forwarded-for['\"][^\n]{0,80}split\(\s*['\"],['\"]\s*\)\s*(?:\[0\]|\.at\(0\)|\?\.\[0\])", "première adresse de X-Forwarded-For : fiable sur Vercel, falsifiable derrière un autre proxy")
    for c, t in J.items():
        if re.search(limite, c, re.I) or re.search(r"function\s+\w*(?:rate_?limit|limiteur|throttle|tooMany|attempt|tentative)\w*", t, re.I):
            m = re.search(r"(?:const|let)\s+\w+\s*(?::[^=\n]+)?=\s*new Map\b", t)
            if m and not re.search(r"redis|upstash|prisma|supabase|drizzle", t, re.I):
                p.note("ATK-11", "à confirmer", c, m.start(), "compteur en mémoire : chaque instance a le sien, la limite se contourne")

    # ATK-12
    sql_total = "\n".join(p.sql.values())
    rls = re.search(r"enable\s+row\s+level\s+security", sql_total, re.I)
    S["ATK-12"] = bool(rls) or p.a("@supabase/supabase-js", "@supabase/ssr")
    if S["ATK-12"]:
        q = r"(?:\"?[\w]+\"?\.)?\"?([\w]+)\"?"
        for c in sorted(p.sql):
            t = p.sql[c]
            for m in re.finditer(r"create\s+(?:or\s+replace\s+)?(materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?" + q + r"(.{0,200}?)\bas\b", t, re.I | re.S):
                nom = m[2]
                if re.search(r"security_invoker\s*(?:=\s*['\"]?(?:on|true|1))?", m[3], re.I):
                    continue
                if re.search(r"alter\s+view\s+(?:if\s+exists\s+)?(?:\"?\w+\"?\.)?\"?%s\"?\s+set\s*\(\s*security_invoker" % re.escape(nom), sql_total, re.I):
                    continue
                suite = "\n".join(p.sql[d] for d in sorted(p.sql) if d > c) + t[m.end():]
                if re.search(r"drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?(?:\"?\w+\"?\.)?\"?%s\"?" % re.escape(nom), suite, re.I) and not re.search(r"create\s+(?:or\s+replace\s+)?view\s+(?:\"?\w+\"?\.)?\"?%s\"?" % re.escape(nom), suite, re.I):
                    continue
                if re.search(r"revoke\s+[^;]*\b%s\b[^;]*from[^;]*anon" % re.escape(nom), sql_total, re.I | re.S):
                    p.note("ATK-12", "à confirmer", c, m.start(), "vue %s sans security_invoker, accès anon retiré : reste-t-il « authenticated » ?" % nom)
                    continue
                p.note("ATK-12", "sûr", c, m.start(), ("vue matérialisée %s : la RLS ne s'y applique pas" if m[1] else "vue %s sans security_invoker : elle lit avec les droits de son propriétaire") % nom)
            for m in re.finditer(r"create\s+(?:or\s+replace\s+)?function\s+" + q + r".*?(?=create\s+(?:or\s+replace\s+)?function|\Z)", t, re.I | re.S):
                if re.search(r"security\s+definer", m[0], re.I) and not re.search(r"set\s+search_path", m[0], re.I) \
                        and not re.search(r"alter\s+function\s+[^;]*%s[^;]*search_path" % re.escape(m[1]), sql_total, re.I | re.S):
                    p.note("ATK-12", "à confirmer", c, m.start(), "fonction %s en security definer sans search_path fixé" % m[1])
        for c, t in p.sql.items():
            for m in re.finditer(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.|\"public\"\.)?\"?(\w+)\"?\s*\(", t, re.I):
                if not re.search(r"alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:\"?\w+\"?\.)?\"?%s\"?\s+(?:enable|force)\s+row" % re.escape(m[1]), sql_total, re.I):
                    if p.a("@supabase/supabase-js", "@supabase/ssr"):
                        p.note("ATK-12", "à confirmer", c, m.start(), "table %s sans RLS dans les migrations" % m[1])

    # ATK-13
    S["ATK-13"] = "Math.random" in p.code or bool(re.search(r"\brandom\.(?:choice|randint|random)", "\n".join(p.py.values())))
    for c, t in J.items():
        lignes = t.split("\n")
        for i, l in enumerate(lignes):
            if "Math.random" not in l:
                continue
            pos = sum(len(x) + 1 for x in lignes[:i]) + l.index("Math.random")
            autour = "\n".join(lignes[max(0, i - 6):i] + [l[:l.index("Math.random")]])
            if re.search(r"(?:token|secret|passw|motdepasse|otp|session|invite|invitation|reset|nonce|csrf|api_?key|access_?code|codeAcces|pin\b|verification|magic)", l, re.I) \
                    or re.search(r"function\s+\w*(?:token|secret|password|motdepasse|otp|code|invite|pin)\w*|const\s+\w*(?:token|secret|password|otp|code|invite)\w*\s*=(?:(?!\bconst\b|\blet\b|;)[\s\S])*$", autour, re.I):
                p.note("ATK-13", "sûr", c, pos, "valeur secrète tirée de Math.random")
            elif re.search(r"toString\(\s*(?:36|16)\s*\)", l) and re.search(r"(^|/)(api|server|lib|actions?)(/|\.)", c):
                p.note("ATK-13", "à confirmer", c, pos, "identifiant tiré de Math.random côté serveur : donne-t-il un accès ?")
    p.cherche("ATK-13", "à confirmer", r"\brandom\.(?:choices?|randint|random|randrange)\([^\n]*(?:ascii|digits|letters)|(?:token|secret|password|code)\w*\s*=[^\n]*\brandom\.", "module random de Python : prendre secrets", ou=p.py)
    p.cherche("ATK-13", "à confirmer", r"(?:token|secret|reset\w*|invite\w*)\s*[:=]\s*[^\n;,()]{0,40}(?:Date\.now\(\)|uuidv?1\()", "jeton tiré de l'heure")

    # ATK-14
    S["ATK-14"] = False
    env = r"process\.env(?:\.\w*|\[['\"]\w*)(?:SECRET|TOKEN|KEY|PASSWORD|PASS|PIN|CODE)\w*(?:['\"]\])?!?"
    for c, t in J.items():
        cote_serveur = not re.search(r"^\s*['\"]use client['\"]", t)
        if not cote_serveur:
            continue
        for m in re.finditer(r"(?:!==?|===?)\s*`Bearer \$\{\s*([^}]+)\}`|`Bearer \$\{\s*([^}]+)\}`\s*(?:!==?|===?)", t):
            S["ATK-14"] = True
            nom = (m[1] or m[2]).strip()
            var = nom.split(".")[-1].rstrip("!")
            autour = t[max(0, m.start() - 500):m.start()]
            garde = re.search(r"!\s*(?:process\.env\.|env\.)?%s\b|(?:%s)\s*(?:===?|==)\s*(?:undefined|null|['\"]{2})|typeof\s+%s" % ((re.escape(var),) * 3), autour) \
                or re.search(r"\b(?:%s)\b\s*&&[^;\n]*$" % re.escape(var), autour)
            p.note("ATK-14", "à confirmer", c, m.start(), "comparaison ordinaire d'un secret" if garde else
                   "comparaison ordinaire, et « Bearer undefined » passe si la variable manque")
        for m in re.finditer(r"%s\s*(?:!==?|===?)\s*(?!undefined|null|['\"]|true|false)[\w$.(]|[\w$.)\]]\s*(?:!==?|===?)\s*%s" % (env, env), t):
            S["ATK-14"] = True
            p.note("ATK-14", "à confirmer", c, m.start(), "secret comparé avec un opérateur ordinaire")
        for m in re.finditer(r"\b(\w*(?:signature|hmac|digest|expected|computed|tokenHash|sig|hash))\s*(?:!==?|===?)\s*(\w[\w.]*)", t, re.I):
            if re.match(r"(?:undefined|null|true|false|\d)", m[2]) or re.search(r"(?:git|commit|content|file|image)\w*hash|location", m[0], re.I):
                continue
            if re.search(r"createHmac|createHash|subtle|timingSafe", t):
                S["ATK-14"] = True
                p.note("ATK-14", "à confirmer", c, m.start(), "signature ou empreinte comparée avec un opérateur ordinaire")
        for m in re.finditer(r"if\s*\(\s*(%s|\w*(?:SECRET|Secret|secret)\w*)\s*&&\s*[^)\n]*(?:!==?)" % env, t):
            S["ATK-14"] = True
            p.note("ATK-14", "à confirmer", c, m.start(), "contrôle sauté quand le secret n'est pas configuré")
    if "timingSafeEqual" in p.code:
        S["ATK-14"] = True

    # ATK-15
    S["ATK-15"] = bool(re.search(r"createCipher|createDecipher|AES[-_.]?(?:CBC|ECB|CTR|GCM)|CryptoJS", p.code, re.I))
    for c, t in J.items():
        for m in re.finditer(r"['\"`]aes-?(?:128|192|256)?-?(cbc|ecb|ctr|cfb|ofb)['\"`]|\bCryptoJS\.AES\.|name\s*:\s*['\"]AES-(CBC|CTR)['\"]", t, re.I):
            mac = re.search(r"createHmac|timingSafeEqual", t)
            p.note("ATK-15", "à confirmer" if mac else "sûr", c, m.start(), "chiffrement sans authentification" + (" : le HMAC est-il vérifié avant de déchiffrer ?" if mac else " : prendre AES-256-GCM"))
        for m in re.finditer(r"createDecipheriv\s*\(\s*['\"`]aes-\d+-gcm", t, re.I):
            if "setAuthTag" not in t:
                p.note("ATK-15", "sûr", c, m.start(), "GCM déchiffré sans vérifier le tag")
            elif "authTagLength" not in t and not re.search(r"(?:tag|TAG)\w*\.(?:length|byteLength)\s*[!=]==?|subarray|slice", t):
                p.note("ATK-15", "à confirmer", c, m.start(), "longueur du tag GCM non fixée (authTagLength: 16)")
        for m in re.finditer(r"\bcreate(?:Cipher|Decipher)\s*\(", t):
            p.note("ATK-15", "sûr", c, m.start(), "createCipher : clé dérivée sans sel, API retirée de Node")

    # ATK-16
    S["ATK-16"] = bool(J)
    for c, t in J.items():
        for m in re.finditer(r"(?:function\s+|const\s+)(deep_?merge|merge_?deep|deepAssign|deepExtend|setNested\w*|setByPath|setDeep|setPath|setIn|unflatten\w*)\b", t, re.I):
            if not re.search(r"__proto__|hasOwn|Object\.create\(null\)|structuredClone", t):
                p.note("ATK-16", "à confirmer", c, m.start(), "fusion ou écriture par chemin sans refus de __proto__ et constructor")
        for m in re.finditer(r"(?:lodash\.|_\.|\b)(merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep)\s*\([^)\n]*(?:body|payload|input|json|query)", t):
            if re.search(r"from\s+['\"]lodash", t):
                p.note("ATK-16", "à confirmer", c, m.start(), "lodash.%s nourri par une entrée" % m[1])

    # ATK-17
    S["ATK-17"] = p.a("ejs", "handlebars", "nunjucks", "pug", "mustache", "eta", "liquidjs", "doT") or bool(re.search(r"\bnew Function\s*\(|\beval\s*\(|render_template_string|jinja2", p.code))
    p.cherche("ATK-17", "à confirmer", r"(?<![\w.$])eval\(|\bnew Function\s*\(|\bvm\.(?:runIn\w+|compileFunction)\s*\(|new vm\.Script\s*\(", "exécution de code à partir d'une chaîne")
    p.cherche("ATK-17", "à confirmer", r"\b(?:ejs\.(?:render|compile)|[Hh]andlebars\.compile|nunjucks\.renderString|pug\.(?:render|compile)|_\.template|eta\.renderString)\s*\(\s*(?!['\"])", "gabarit compilé depuis une variable : d'où vient-il ?")
    p.cherche("ATK-17", "à confirmer", r"render_template_string\s*\(|\bTemplate\s*\(\s*(?!['\"])[^)\n]*(?:request|input|body)", "gabarit Python construit avec une entrée", ou=p.py)

    # ATK-18
    S["ATK-18"] = p.a("libxmljs", "libxmljs2", "fast-xml-parser", "xml2js", "@xmldom/xmldom", "xmldom", "sax", "xpath") or bool(re.search(r"\blxml\b|xml\.(?:etree|dom|sax)|\bminidom\b", "\n".join(p.py.values())))
    p.cherche("ATK-18", "sûr", r"\bnoent\s*:\s*true|\bdtdload\s*:\s*true", "entités externes résolues")
    p.cherche("ATK-18", "à confirmer", r"new XMLParser\s*\((?:(?!processEntities\s*:\s*false).){0,400}?\)", "entités internes traitées par défaut : processEntities: false si elles ne servent pas", drap=re.S,
              sauf=lambda t, m: "processEntities" in appel(t, m.start()))
    p.cherche("ATK-18", "à confirmer", r"resolve_entities\s*=\s*True|etree\.(?:parse|fromstring|XML|iterparse)\s*\(|minidom\.parse|xml\.sax", "XML lu sans defusedxml : la source est-elle de confiance ?", ou=p.py,
              sauf=lambda t, m: "defusedxml" in t or "resolve_entities=False" in t)

    # ATK-19
    S["ATK-19"] = bool(re.search(r"WebSocketServer|WebSocket\.Server|socket\.io['\"]|handleUpgrade|upgradeWebSocket", p.code))
    for c, t in J.items():
        for m in re.finditer(r"new\s+(?:WebSocketServer|WebSocket\.Server|WebSocketLib\.Server)\s*\(|\bupgradeWebSocket\s*\(", t):
            if not re.search(r"\borigin\b|verifyClient", t, re.I):
                p.note("ATK-19", "sûr", c, m.start(), "serveur WebSocket sans contrôle de l'en-tête Origin")
        if re.search(r"from\s+['\"]socket\.io['\"]|require\(\s*['\"]socket\.io['\"]", t):
            for m in re.finditer(r"origin\s*:\s*(?:['\"]\*['\"]|true)", t):
                p.note("ATK-19", "sûr", c, m.start(), "socket.io ouvert à toutes les origines")

    # ATK-20
    comptes = [c for c in J if re.search(r"(^|/)(api|actions?|server|lib|app)(/|\.)", c) and re.search(r"signup|sign-up|register|inscription|create-?user|create-?account", c, re.I)]
    pseudo = re.search(r"\b(?:username|pseudo|handle|nickname)\b\s*[:?]", p.code)
    S["ATK-20"] = bool(comptes or pseudo)
    if S["ATK-20"] and not re.search(r"\.normalize\(\s*['\"]NFK?C", p.code) and (p.seulement is None):
        c = comptes[0] if comptes else None
        p.note("ATK-20", "absence", c, 0 if c else None, "création de compte sans normalisation Unicode (NFKC) de l'identifiant")


    # BASE-01
    routes = {c: t for c, t in J.items() if re.search(r"(^|/)app/(?:.*/)?route\.[jt]sx?$|(^|/)pages/api/", c)}
    S["BASE-01"] = bool(routes)
    garde = re.compile(r"[Ss]ession|\b\w*[Aa]uth\w*\s*[(:]|[Aa]uthoriz|/auth(?:/|['\"])|getToken|getUser|currentUser|\bcookies\s*\("
                       r"|\b(?:require|exige|garde|guard|refus|utilisateur|with|check|assert|ensure|verif)\w*(?:User|Auth|Admin|Access|Role|Api|Acces|Cron)\w*\s*\("
                       r"|\b(?:exige|garde|guard|refus|utilisateur|verif)\w*\s*\(|\w*Gate\s*\(|constructEvent|timingSafeEqual|checkBotId|\bjwt\b"
                       r"|(?:CRON|WEBHOOK|API|ADMIN)_(?:SECRET|KEY|TOKEN)|params[^\n]*\btoken\b")
    donnees = r"\bprisma\b|\bdb\s*[`.(]|\bsql\s*[`(]|supabase|\.query\s*\(|\bstripe\b|\bkysely\b|\bdrizzle\b"
    for c, t in routes.items():
        if garde.search(t) or not re.search(donnees, t):
            continue
        if re.search(r"(register|signup|sign-up|login|contact|health)(/|\.)", c, re.I):
            continue
        m = re.search(r"export\s+(?:async\s+)?(?:function|const)\s+(?:GET|POST|PUT|PATCH|DELETE)\b", t) or re.search(r"export\s+(?:default\s+)?(?:async\s+)?(?:function|const)\s+\w+", t)
        p.note("BASE-01", "à confirmer", c, m.start() if m else 0, "route qui lit ou écrit des données sans contrôle d'accès visible : publique à dessein ?")

    # BASE-02
    S["BASE-02"] = bool(J)
    cle = r"(?:sk_live_|sk-ant-|sk-proj-|ghp_|github_pat_|xox[bap]-|AKIA|re_|whsec_|sa_)[A-Za-z0-9_\-]{16,}"
    p.cherche("BASE-02", "sûr", r"['\"`]" + cle + r"['\"`]", "clé écrite en dur : à révoquer, le dépôt la garde dans son historique", drap=0)
    for c, t in J.items():
        for m in re.finditer(r"process\.env\.(\w*(?:SECRET|TOKEN|PASSWORD|PASS|PRIVATE_KEY|API_KEY)\w*)\s*(?:\|\||\?\?)\s*['\"`]([^'\"`$]+)['\"`]", t):
            if re.search(cle, m[2]) or re.search(r"^(?:unset|dummy|placeholder|build|test|.*(?:_only|for_build))$", m[2], re.I):
                continue
            p.note("BASE-02", "à confirmer", c, m.start(), "%s a une valeur de repli lisible dans le code : si la variable manque, tout le monde la connaît" % m[1])

    if p.seulement is None:
        for c in p.tous:
            b = os.path.basename(c)
            if re.fullmatch(r"\.env(?:\.(?:local|production|prod|development|dev|staging|preview))?", b) and not TESTS.search(c):
                p.note("BASE-02", "sûr", c, None, "fichier %s suivi par git : ses valeurs sont dans l'historique, à révoquer" % b)

    classiques(p, routes, garde, donnees, limite)


# Ce qu'une requête apporte : le point de départ de presque toutes les injections.
REQ = r"(?:searchParams|req(?:uest)?\.(?:query|body|params|nextUrl|url|headers)|\.json\(\)|formData|\bparams\b|\bquery\b|\bbody\b|\binput\b|\bpayload\b|\bargs\b)"
CLIENT = re.compile(r"^\s*['\"]use client['\"]")
CONSTANTE = r"\s*(?:[A-Z][A-Z0-9_]*|['\"][^'\"]*['\"]|\d+)\s*"


def premier_argument(a):
    return a[1:].lstrip() if a else ""


def decoupe(t, separateurs):
    """Découpe t aux séparateurs de premier niveau, hors chaînes et parenthèses."""
    morceaux, prof, i, debut, guillemet = [], 0, 0, 0, ""
    while i < len(t):
        ch = t[i]
        if guillemet:
            if ch == "\\":
                i += 1
            elif t.startswith(guillemet, i):
                i += len(guillemet) - 1
                guillemet = ""
        elif ch in "'\"`":
            guillemet = ch * 3 if t.startswith(ch * 3, i) else ch
            i += len(guillemet) - 1
        elif ch in "([{":
            prof += 1
        elif ch in ")]}":
            prof -= 1
        elif ch in separateurs and prof == 0:
            morceaux.append(t[debut:i])
            debut = i + 1
        i += 1
    morceaux.append(t[debut:])
    return [x.strip() for x in morceaux]


def argument_entier(a):
    """Premier argument d'un appel, jusqu'à la virgule de premier niveau."""
    return decoupe(a[1:-1] if a.endswith(")") else a[1:], ",")[0]


LITTERAL = r"""(?:[rRbBuU]{0,2})(?:\"\"\"(?:\\.|[^\\])*?\"\"\"|'''(?:\\.|[^\\])*?'''|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')"""


def fragment_du_depot(x):
    """Vrai pour un morceau de requête qui ne peut pas venir d'un appelant : constante,
    fonction appelée avec des littéraux, liste de points d'interrogation."""
    x = x.strip()
    if not x or re.fullmatch(r"[A-Z_][A-Z0-9_]*|\d+|(?:%s\s*)+" % LITTERAL, x):
        return True
    if re.search(r"['\"]\?['\"]|placeholder|qmarks?|\bmarks\b|\bbinds?\b|\btrous\b|\bpoints\b", x):
        return True
    if re.fullmatch(r"[\w.]+\(\s*len\([\w.\[\]]+\)\s*\)", x):
        return True  # une fonction qui ne reçoit qu'un nombre rend des points d'interrogation
    return bool(re.fullmatch(r"[\w.]+\(\s*(?:(?:%s|[A-Z_][A-Z0-9_]*|\d+)\s*,?\s*)*\)" % LITTERAL, x))


def sql_python(arg):
    """Morceaux variables d'une requête SQL assemblée en Python (f-string, %, format, +)."""
    if re.match(r"[rR]?[fF][rR]?['\"]", arg):
        return [b for b in re.findall(r"(?<!\{)\{([^{}]+)\}(?!\})", arg) if not fragment_du_depot(b.split("!")[0].split(":")[0])]
    if not re.match(LITTERAL, arg):
        return []
    f = re.match(r"((?:%s\s*)+)\.\s*format\s*\((.*)\)\s*$" % LITTERAL, arg, re.S)
    operandes = decoupe(f[2], ",") if f else decoupe(arg, "+%")[1:]
    variables = []
    for o in operandes:
        dedans = decoupe(o[1:-1], ",") if o.startswith("(") and o.endswith(")") else [o]
        variables += [x for x in dedans if not fragment_du_depot(x)]
    return variables


def classiques(p, routes, garde, donnees, limite):
    """Injection, session, fichiers, configuration, dépendances, OAuth, IA et MCP."""
    S, J = p.surface, p.js
    serveur = {c: t for c, t in J.items() if not CLIENT.search(t)}
    tout = "\n".join(p.textes.values())
    py = "\n".join(p.py.values())

    # BASE-01, suite : une action serveur est une route publique
    for c, t in serveur.items():
        if not re.match(r"\s*['\"]use server['\"]", t) or garde.search(t) or not re.search(donnees, t):
            continue
        S["BASE-01"] = True
        m = re.search(r"export\s+(?:async\s+)?function\s+\w+|export\s+const\s+\w+\s*=\s*async", t)
        p.note("BASE-01", "à confirmer", c, m.start() if m else 0, "action serveur qui touche aux données sans contrôle d'accès visible : elle s'appelle sans passer par la page")

    # BASE-03
    S["BASE-03"] = bool(re.search(donnees, p.code))
    recu = r"(?:body|json|payload|input|data|req\.body|request\.body|await\s+req(?:uest)?\.json\(\)|Object\.fromEntries\([^)]*\))"
    for c, t in serveur.items():
        for m in re.finditer(r"\.(?:create|update|upsert|insert|updateMany|createMany|values|set|findOneAndUpdate|updateOne|findByIdAndUpdate)\s*\(", t):
            a = appel(t, m.start(), 400)
            direct = re.match(r"\(\s*(?:[\w.]+\s*,\s*)?(?:\{\s*(?:where\s*:[^,]+,\s*)?data\s*:\s*)?%s\s*[,})]" % recu, a)
            etale = re.search(r"\{\s*\.\.\.\s*%s\s*[,}]" % recu, a)
            if not (direct or etale):
                continue
            brut = re.search(r"req(?:uest)?\.body|await\s+req(?:uest)?\.json\(\)|fromEntries", a)
            if not brut and re.search(r"safeParse|\.parse\(|\.strict\(|\.pick\(|allow(?:ed)?(?:Fields|Keys)|z\.object|valibot|yup\.", t):
                continue
            if not brut and not re.search(r"\.json\(\)|req\.body|formData|request\.body", t):
                continue
            p.note("BASE-03", "à confirmer", c, m.start(), "champs reçus écrits tels quels : un champ rôle, prix ou propriétaire passerait avec")
        for m in re.finditer(r"Object\.assign\(\s*[\w.]+\s*,\s*(?:req\.body|body|payload|input)\s*\)", t):
            p.note("BASE-03", "à confirmer", c, m.start(), "objet en base complété par tout ce que la requête apporte")

    # INJ-01
    S["INJ-01"] = bool(re.search(donnees + r"|\bpg\b|mysql|sqlite|postgres", p.code)) or bool(p.sql)
    mot_sql = r"\b(?:select\b[^`]*\bfrom|insert\s+into|update\b[^`]*\bset|delete\s+from|where|order\s+by)\b"
    for c, t in serveur.items():
        if OUTILS.search(c):
            continue  # scripts lancés à la main par l'équipe
        for m in re.finditer(r"\.(?:query|execute|run|all|get|prepare|unsafe|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(", t):
            arg = premier_argument(appel(t, m.start(), 1500))
            gab = re.match(r"`(?:\\.|[^`\\])*`", arg)
            if gab and "${" in gab[0] and re.search(mot_sql, gab[0], re.I):
                trous = re.findall(r"\$\{([^}]*)\}", gab[0])
                if all(fragment_du_depot(x) for x in trous):
                    continue
                p.note("INJ-01", "sûr" if any(re.search(REQ, x) for x in trous) else "à confirmer", c, m.start(),
                       "requête SQL assemblée avec une variable : la passer en paramètre")
            elif re.match(r"(['\"])(?:(?!\1).)*\1\s*\+", arg) and re.search(mot_sql.replace("[^`]*", "[^'\"]*"), arg[:300], re.I):
                p.note("INJ-01", "à confirmer", c, m.start(), "requête SQL concaténée : passer les valeurs en paramètres")
        for m in re.finditer(r"\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(|\bsql\.(?:raw|unsafe)\s*\(|\bknex\.raw\s*\(|\bdb\.unsafe\s*\(", t):
            if re.search(r"(^|/)(?:schema|migrations?|drizzle)(/|\.)", c):
                continue  # schéma et migrations : des constantes du dépôt
            arg = premier_argument(appel(t, m.start(), 600))
            if re.match(r"(['\"`])[^'\"`$]*\1\s*[,)]", arg) or re.fullmatch(r"[A-Z][A-Z0-9_]*\s*\)", arg):
                continue
            p.note("INJ-01", "à confirmer", c, m.start(), "requête brute, hors des paramètres : d'où vient la chaîne ?")
    for c, t in p.py.items():
        if OUTILS.search(c):
            continue
        for m in re.finditer(r"\.execute(?:many|script)?\s*\(", t):
            variables = sql_python(argument_entier(appel(t, m.start(), 3000)))
            if variables:
                p.note("INJ-01", "à confirmer", c, m.start(), "requête SQL assemblée en Python avec une variable : passer les valeurs en paramètres")

    # INJ-02
    S["INJ-02"] = bool(J)
    assaini = r"sanitiz|purify|DOMPurify|escapeHtml|escape_html|xss\(|assaini|nettoy"
    for c, t in J.items():
        for m in re.finditer(r"dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}\n]{0,200})", t):
            v = m[1].strip()
            if re.fullmatch(r"(['\"`])[^$]*\1,?", v) or re.fullmatch(r"[A-Z][A-Z0-9_]*,?", v) or re.search(assaini, v, re.I):
                continue
            if (re.match(r"['\"`]", v) and "${" not in v and v.count(v[0]) == 1) or re.fullmatch(r"JSON\.stringify\(\s*[A-Z][A-Z0-9_]*\s*\),?", v):
                continue  # chaîne du dépôt sur plusieurs lignes, ou constante
            balise = t[max(0, m.start() - 200):m.start()].rsplit("<", 1)[-1]
            if "JSON.stringify" in v or "ld+json" in balise:
                if not re.search(r"u003c|replace\(\s*/<", p.code):
                    p.note("INJ-02", "à confirmer", c, m.start(), "JSON écrit dans une balise script : un </script> dans une valeur en sort, échapper <")
                continue
            if re.match(r"style\b", balise):
                p.note("INJ-02", "à confirmer", c, m.start(), "CSS écrit dans une balise style : une valeur venue d'une saisie en sortirait par </style>")
                continue
            p.note("INJ-02", "à confirmer", c, m.start(), "HTML injecté dans la page : d'où vient-il, est-il assaini ?" if not re.search(assaini, t, re.I)
                   else "HTML injecté dans la page : vérifier que cette valeur passe bien par l'assainissement")
        for m in re.finditer(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*(?!\s*(?:['\"`]{2}|null))|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\(|\bv-html\s*=|\{@html\s|\bset:html\s*=", t):
            suite = t[m.end():m.end() + 120]
            if re.match(r"\s*(['\"`])[^'\"`$<>]*\1\s*[;\n]", suite) or re.search(assaini, suite, re.I):
                continue
            p.note("INJ-02", "à confirmer", c, m.start(), "HTML écrit dans la page sans passer par le moteur de rendu : d'où vient-il ?")
        for m in re.finditer(r"\brehypeRaw\b|allowDangerousHtml\s*:\s*true|\bhtml\s*:\s*true\s*[,}][^\n]{0,80}(?:linkify|typographer)|skipHtml\s*:\s*false", t):
            p.note("INJ-02", "à confirmer", c, m.start(), "HTML brut accepté dans du markdown : qui écrit ce markdown ?")

    # INJ-03
    S["INJ-03"] = bool(re.search(r"child_process|\bexeca\b|shelljs", p.code)) or bool(re.search(r"\bsubprocess\b|os\.system", py))
    for c, t in serveur.items():
        if not re.search(r"child_process|\bexeca\b|shelljs", t):
            continue
        for m in re.finditer(r"(?<![\w.$])(?:exec|execSync)\s*\(", t):
            arg = premier_argument(appel(t, m.start(), 600))
            if re.match(r"(['\"])(?:(?!\1).)*\1\s*[,)]", arg) or re.match(r"`[^`$]*`\s*[,)]", arg):
                continue
            p.note("INJ-03", "sûr" if re.match(r"`[^`]*\$\{[^}]*" + REQ, arg) else "à confirmer", c, m.start(),
                   "commande passée à un shell avec une variable : execFile et une liste d'arguments")
        for m in re.finditer(r"\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(", t):
            if re.search(r"shell\s*:\s*true", appel(t, m.start(), 600)):
                p.note("INJ-03", "à confirmer", c, m.start(), "shell: true : les arguments redeviennent une ligne de commande")
    p.cherche("INJ-03", "à confirmer", r"\bos\.(?:system|popen)\s*\(\s*(?!['\"][^'\"\n]*['\"]\s*\))|subprocess\.\w+\([^)\n]*shell\s*=\s*True", "commande passée à un shell en Python : liste d'arguments, shell=False", ou=p.py)

    # INJ-04
    S["INJ-04"] = bool(re.search(r"node:fs|['\"]fs(?:/promises)?['\"]|sendFile", p.code)) or bool(re.search(r"\bopen\s*\(|send_file", py))
    for c, t in serveur.items():
        if OUTILS.search(c) or not re.search(r"node:fs|['\"]fs(?:/promises)?['\"]|sendFile|createReadStream", t):
            continue
        if not re.search(r"searchParams|req(?:uest)?\.|\bparams\b|formData|\.json\(\)", t):
            continue
        if re.search(r"\.startsWith\(|basename\(|\.includes\(\s*['\"]\.\.['\"]\s*\)|\^\[\\w|\[a-z0-9|isAbsolute\(|relative\(", t):
            continue
        for m in re.finditer(r"\bpath\.(?:join|resolve)\s*\(|\bjoin\s*\(|\bresolve\s*\(", t):
            a = appel(t, m.start(), 300)
            morceaux = [x.strip() for x in a[1:-1].split(",")]
            if any(re.search(r"params|searchParams|query|body|\breq\b|request|filename|fileName|\bslug\b|\bname\b|\bkey\b|\bid\b|\bfile\b|\bnom\b|chemin", x) and not re.fullmatch(CONSTANTE, x) for x in morceaux[1:]):
                p.note("INJ-04", "à confirmer", c, m.start(), "chemin construit avec une valeur reçue : « .. » sort du dossier (resolve, puis vérifier le préfixe)")
    for c, t in list(serveur.items()) + list(p.py.items()):
        for m in re.finditer(r"\.extractall\s*\(|\.extractAllTo\s*\(|\bunzipper\.Extract\s*\(|\bextract\s*\(\s*\w+\s*,\s*\{\s*dir\s*:", t):
            p.note("INJ-04", "à confirmer", c, m.start(), "archive extraite : un nom d'entrée en ../ écrit hors du dossier (zip slip)")
    p.cherche("INJ-04", "à confirmer", r"\bopen\s*\(\s*(?:os\.path\.join\([^)\n]*(?:request|filename|name)|f['\"][^'\"\n]*\{[^}\n]*(?:request|filename|name))|send_file\s*\(\s*(?!['\"])[^)\n]*request", "fichier ouvert avec un nom reçu, en Python : « .. » sort du dossier", ou=p.py)

    # INJ-05
    S["INJ-05"] = bool(re.search(r"\bfetch\b|\baxios\b|\bgot\s*\(|undici", "\n".join(serveur.values()))) or bool(re.search(r"\brequests\.|\bhttpx\.|urlopen", py))
    borne_hote = r"ALLOW|allow(?:ed)?Hosts?|permis|autoris|\.hostname\b|\.host\b\s*[!=]|isPrivate|ipaddr|ssrf|\.origin\s*[!=]==|\.origin\b[^\n]{0,40}(?:includes|has)\("
    for c, t in serveur.items():
        if OUTILS.search(c):
            continue
        for m in re.finditer(r"(?<![\w.$])(?:fetch|axios(?:\.(?:get|post|put|request))?|got(?:\.\w+)?)\s*\(\s*(?:new URL\(\s*)?([A-Za-z_$][\w$]*)((?:\.\w+)*)\s*[,)]", t):
            v, suite = m[1], m[2]
            direct = v in ("args", "input", "body", "payload", "params", "query") and suite
            src = re.search(r"(?:const|let|var)\s+(?:\{[^}=]*\b%s\b[^}=]*\}|%s)\s*(?::[^=\n]+)?=\s*([^\n;]*)" % (re.escape(v), re.escape(v)), t)
            if not direct and not (src and re.search(r"searchParams|\.json\(\)|formData|req(?:uest)?\.(?:query|body|nextUrl|url)|\bbody\b|\binput\b|\bpayload\b|\bargs\b|\bparams\b", src[1])):
                continue
            if re.search(borne_hote, t):
                continue
            p.note("INJ-05", "à confirmer", c, m.start(), "adresse prise dans la requête puis appelée par le serveur : liste d'hôtes, pas d'adresse privée, pas de redirection suivie")
    for c, t in p.textes.items():
        if re.search(r"(^|/)next\.config\.\w+$", c):
            for m in re.finditer(r"hostname\s*:\s*['\"]\*\*?['\"]", t):
                p.note("INJ-05", "à confirmer", c, m.start(), "optimiseur d'images ouvert à tous les hôtes : le serveur va chercher n'importe quelle adresse")
            for m in re.finditer(r"dangerouslyAllowSVG\s*:\s*true", t):
                p.note("INJ-02", "à confirmer", c, m.start(), "SVG servi par l'optimiseur d'images : un SVG porte du script (contentSecurityPolicy et contentDispositionType)")
    p.cherche("INJ-05", "à confirmer", r"\b(?:requests|httpx)\.(?:get|post|put|head|request)\s*\(\s*(?:request\.|\w*url\w*\s*[,)])|urlopen\s*\(\s*(?!['\"])", "adresse appelée par le serveur en Python : d'où vient-elle ?", ou=p.py,
              sauf=lambda t, m: not re.search(r"request\.(?:args|form|json|GET|POST|query_params|data)", t))

    # INJ-06
    cle = r"(?:next|redirect\w*|return\w*|callback\w*|continue|dest\w*|url|to|from|suite|retour|back)"
    S["INJ-06"] = False
    for c, t in J.items():
        m = re.search(r"(?:searchParams|query|params|sp)\s*\.\s*get\(\s*['\"]%s['\"]\s*\)|\b(?:query|searchParams)\.(?:next|redirect\w*|returnTo|returnUrl|callbackUrl)\b" % cle, t)
        if not m or not re.search(r"\bredirect\s*\(|\.redirect\s*\(|location\.(?:href|assign|replace)|window\.location\s*=|router\.(?:push|replace)\s*\(", t):
            continue
        S["INJ-06"] = True
        if re.search(r"\b\w*(?:safe|sanitiz|valid|clean|interne|sure?|local)\w*(?:Next|Redirect|Return|Path|Url|Chemin|Retour)\w*\s*\(|\b(?:safe|sur|interne)\w*\s*\(", t, re.I):
            continue
        lectures = list(re.finditer(r"(?:searchParams|query|params|sp)\s*\.\s*get\(\s*['\"]%s['\"]\s*\)" % cle, t))
        confie = lambda g: (lambda f: bool(f) and f[1] not in ("redirect", "push", "replace", "assign", "URL", "String", "decodeURIComponent"))(
            re.search(r"\b(\w+)\(\s*(?:[^()]*,\s*)?(?:\w+\.)*$", t[max(0, g.start() - 120):g.start()].replace("nextUrl.", "").replace("url.", "")))
        if lectures and all(confie(g) for g in lectures):
            continue  # la valeur part dans une fonction nommée : la relire là-bas
        barre = re.search(r"startsWith\(\s*['\"]/['\"]\s*\)|\^\\?/", t)
        double = re.search(r"startsWith\(\s*['\"]//['\"]\s*\)|['\"]//['\"]|\\\\\\\\|\[/\\\\\]|\(\?!\\?/\)|\(\?!\[/\\\\\]\)|\.origin\s*[!=]==|\.host\s*[!=]==", t)
        if not barre and not double:
            p.note("INJ-06", "à confirmer", c, m.start(), "adresse de retour prise dans l'URL sans contrôle : redirection vers un autre site")
        elif barre and not double:
            p.note("INJ-06", "à confirmer", c, m.start(), "seule la barre initiale est vérifiée : //autre-site.ch et /\\autre-site.ch passent")

    # SES-01
    S["SES-01"] = bool(re.search(r"cookies\(\)|\.cookies\.set|res\.cookie\(|Set-Cookie|setCookie", p.code))
    for c, t in J.items():
        if CLIENT.search(t) or re.search(r"\blocalStorage\b", t):
            for m in re.finditer(r"(?:localStorage|sessionStorage)\.setItem\(\s*['\"`][^'\"`]*(?:token|jwt|session|access|refresh|auth|secret)[^'\"`]*['\"`]", t, re.I):
                p.note("SES-01", "à confirmer", c, m.start(), "jeton rangé dans le stockage du navigateur : tout script de la page le lit")
        if CLIENT.search(t):
            continue
        for m in re.finditer(r"\.cookies\.set\s*\(|cookies\(\)\s*\)?\s*\.set\s*\(|\b(?:cookieStore|jar|store)\.set\s*\(|\bres(?:ponse)?\.cookie\s*\(|\bsetCookie\s*\(", t):
            a = appel(t, m.start(), 700)
            nom = re.match(r"\(\s*(?:\w+\s*,\s*)?(?:\{\s*name\s*:\s*)?(['\"`]?)([\w.$-]+)", a)
            if not nom or ("cookie" not in t.lower()):
                continue
            if re.match(r"\(\s*name\s*,\s*value\b", a) or re.search(r"req(?:uest)?\.cookies\.set\s*\($", t[max(0, m.start() - 8):m.end()]):
                continue  # adaptateur qui recopie les cookies d'une bibliothèque : ses réglages sont ailleurs
            if nom[1] and not re.search(r"sess|token|auth|sid\b|jwt|admin|access|refresh|login|user|state|verifier|nonce", nom[2], re.I):
                continue
            if re.search(r"maxAge\s*:\s*0\b|expires\s*:\s*new Date\(\s*0\s*\)", a):
                continue
            ou_lire = a if re.search(r"httpOnly|sameSite", a) else (t if re.search(r"\.\.\.\s*\w+|,\s*[A-Za-z_]\w*\s*\)$", a) else a)
            manque = [k for k, r_ in (("httpOnly", r"httpOnly\s*:\s*true|httpOnly\s*[,}]"), ("secure", r"\bsecure\s*[:,}]"), ("sameSite", r"sameSite\s*[:,}]")) if not re.search(r_, ou_lire)]
            if manque:
                p.note("SES-01", "à confirmer", c, m.start(), "cookie posé sans %s" % ", ".join(manque))
            if re.search(r"sameSite\s*:\s*['\"]none['\"]", ou_lire, re.I):
                p.note("SES-01", "à confirmer", c, m.start(), "SameSite=None : le cookie part avec les requêtes des autres sites")
        for m in re.finditer(r"['\"`]set-cookie['\"`]\s*[,:]\s*[`'\"]([^\n]{0,300})", t, re.I):
            v = m[1]
            if re.search(r"sess|token|auth|sid|jwt|admin", v, re.I) and "Max-Age=0" not in v:
                manque = [k for k in ("HttpOnly", "Secure", "SameSite") if k.lower() not in v.lower()]
                if manque:
                    p.note("SES-01", "à confirmer", c, m.start(), "cookie posé à la main sans %s" % ", ".join(manque))

    # SES-02
    S["SES-02"] = bool(routes)
    ecrit = r"\.(?:insert|update|delete|upsert|create|createMany|updateMany|deleteMany|destroy|remove|save)\s*\(|\b(?:insert\s+into|update\s+\w+\s+set|delete\s+from)\b"
    for c, t in routes.items():
        m = re.search(r"export\s+(?:async\s+)?function\s+GET\b|export\s+const\s+GET\b", t)
        if not m or re.search(r"cron|webhook|callback|oauth|unsubscribe|desabonn|verif|confirm|logout|deconnexion|tracking|pixel", c, re.I):
            continue
        fin = re.search(r"\nexport\s", t[m.end():])
        corps = t[m.end():m.end() + fin.start()] if fin else t[m.end():]
        for w in re.finditer(ecrit, corps, re.I):
            if re.search(r"(?:[cC]ookies(?:\(\))?\)?|[sS]earchParams|[hH]eaders|[pP]arams|Map|Set|cache|url|form|store|jar)\s*$", corps[max(0, w.start() - 24):w.start()]):
                continue
            p.note("SES-02", "à confirmer", c, m.end() + w.start(), "un GET qui écrit : un lien, une image ou un préchargement suffit à le déclencher")
            break
    if p.seulement is None and re.search(r"\bcookies\s*\(", p.code) and any(re.search(r"export\s+(?:async\s+)?(?:function|const)\s+(?:POST|PUT|PATCH|DELETE)\b", t) for t in routes.values()):
        if not re.search(r"['\"]origin['\"]|csrf|sec-fetch-site|sameSite\s*:\s*['\"]strict['\"]", p.code, re.I):
            p.note("SES-02", "absence", None, None, "routes d'écriture sous cookie sans contrôle d'Origin ni jeton : SameSite=Lax ne couvre ni un sous-domaine voisin ni un GET qui écrit")
    for c, t in p.textes.items():
        if re.search(r"(^|/)next\.config\.\w+$", c):
            for m in re.finditer(r"allowedOrigins\s*:\s*\[[^\]]*['\"]\*", t):
                p.note("SES-02", "à confirmer", c, m.start(), "actions serveur ouvertes à des origines génériques")

    # UPL-01
    S["UPL-01"] = False
    for c, t in serveur.items():
        m = re.search(r"\.get(?:All)?\(\s*['\"]\w*(?:file|fichier|image|upload|document|photo|avatar|piece|pdf|attachment|logo|contrat)\w*['\"]\s*\)|instanceof\s+(?:File|Blob)\b|\bmulter\s*\(|\bformidable\s*\(|\bbusboy\s*\(", t, re.I)
        if not m or not re.search(r"formData\s*\(|FormData\b|multer|formidable|busboy|multipart", t):
            continue
        S["UPL-01"] = True
        if not re.search(r"\.size\b|maxFileSize|fileSize|limits\s*:|MAX_\w*(?:SIZE|BYTES|OCTETS|TAILLE)|content-length|byteLength|\.length\s*>", t, re.I):
            p.note("UPL-01", "à confirmer", c, m.start(), "fichier reçu sans taille bornée dans ce fichier")
        if not re.search(r"\.type\b|mime|magic|file-type|fileTypeFrom|%PDF|allowed\w*Types|ACCEPT|\.endsWith\(|extension|signature|octets", t, re.I):
            p.note("UPL-01", "à confirmer", c, m.start(), "fichier reçu sans contrôle de type : lire les premiers octets, pas le type annoncé")
        n = re.search(r"(?:path\.join|\bjoin|\bput|\bupload|writeFile|pathname\s*[:=]|key\s*[:=])[^\n]{0,100}\.name\b", t)
        if n and not re.search(r"basename\(|replace\(\s*/\[\^|slugify|sanitize|randomUUID", t):
            p.note("UPL-01", "à confirmer", c, n.start(), "nom fourni par l'appelant repris dans le chemin ou la clé de stockage")
    p.cherche("UPL-01", "à confirmer", r"addRandomSuffix\s*:\s*false", "fichier public à l'adresse devinable")

    # CFG-01
    web = p.a("next", "react", "vue", "svelte", "astro", "express", "hono", "fastify", "@remix-run/node", "nuxt", "@sveltejs/kit")
    S["CFG-01"] = bool(web)
    if web:
        if not re.search(r"content-security-policy", tout, re.I):
            p.note("CFG-01", "absence", None, None, "aucune Content-Security-Policy dans le code (posée par l'hébergeur ?)")
        for c, t in p.textes.items():
            for m in re.finditer(r"script-src(?:-elem)?\b[^;\n]{0,300}", t):
                seg, voisin = m[0], t[max(0, m.start() - 300):m.end() + 300]
                if "'unsafe-inline'" in seg and not re.search(r"nonce|strict-dynamic|sha(?:256|384|512)-", voisin):
                    p.note("CFG-01", "à confirmer", c, m.start(), "script-src accepte les scripts en ligne sans nonce : la CSP n'arrête plus une injection")
                if "'unsafe-eval'" in seg and not re.search(r"\bdev\b|development|NODE_ENV|isDev", voisin):
                    p.note("CFG-01", "à confirmer", c, m.start(), "script-src accepte eval en production")
        if not re.search(r"frame-ancestors|x-frame-options", tout, re.I):
            p.note("CFG-01", "absence", None, None, "ni frame-ancestors ni X-Frame-Options : la page s'affiche dans le cadre d'un autre site")
        if not re.search(r"x-content-type-options", tout, re.I):
            p.note("CFG-01", "absence", None, None, "X-Content-Type-Options: nosniff absent")
        if not re.search(r"referrer-policy", tout, re.I):
            p.note("CFG-01", "absence", None, None, "Referrer-Policy absente : l'adresse complète des pages part vers les sites liés")
    p.cherche("CFG-01", "à confirmer", r"productionBrowserSourceMaps\s*:\s*true", "code source complet servi au navigateur en production", ou=p.textes)

    # CFG-02
    S["CFG-02"] = bool(re.search(r"access-control-allow|\bcors\s*\(", tout, re.I))
    for c, t in p.textes.items():
        if OUTILS.search(c):
            continue
        identifiants = re.search(r"access-control-allow-credentials['\"]?\s*(?:,\s*['\"]?value['\"]?\s*)?[,:]\s*['\"`]?true|credentials\s*:\s*true", t, re.I)
        for m in re.finditer(r"access-control-allow-origin['\"]?\s*(?:,\s*['\"]?value['\"]?\s*)?[,:]\s*(['\"`])\*\1", t, re.I):
            p.note("CFG-02", "sûr" if identifiants else "à confirmer", c, m.start(),
                   "CORS ouvert à tous les sites avec les identifiants" if identifiants else "CORS ouvert à tous les sites : la réponse ne doit rien porter de personnel")
        for m in re.finditer(r"access-control-allow-origin['\"]?\s*[,:]\s*(?:req(?:uest)?\.headers\.get\(\s*['\"]origin['\"]\s*\)|\w*[Oo]rigin\w*\s*(?:\?\?|\|\||[,)}]))", t, re.I):
            if not re.search(r"ALLOW|allowed|autoris|permis|\.includes\(|\.has\(|===", t[max(0, m.start() - 800):m.end() + 200]):
                p.note("CFG-02", "à confirmer", c, m.start(), "origine de l'appelant recopiée dans la réponse : une liste fermée est attendue")
        if re.search(r"from\s+['\"](?:cors|@fastify/cors|hono/cors|@elysiajs/cors)['\"]|require\(\s*['\"]cors['\"]", t):
            for m in re.finditer(r"\bcors\s*\(\s*\)|\borigin\s*:\s*true\b|\borigin\s*:\s*['\"]\*['\"]", t):
                p.note("CFG-02", "sûr" if identifiants else "à confirmer", c, m.start(), "CORS ouvert à toutes les origines" + (" avec les identifiants" if identifiants else ""))

    # CFG-03
    S["CFG-03"] = bool(re.search(r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY)_", tout))
    public = r"\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY)_\w*(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD|TOKEN|API_KEY|APIKEY)\w*"
    public_admis = r"PUBLISHABLE|ANON|PUBLIC_KEY|SITE_?KEY|POSTHOG|SENTRY|MAPS|MAPBOX|FIREBASE|ALGOLIA_SEARCH|TURNSTILE|RECAPTCHA|TOKEN_URL|TOKEN_ENDPOINT"
    vus = set()
    for c, t in p.textes.items():
        for m in re.finditer(public, t):
            if re.search(public_admis, m[0]) or m[0] in vus:
                continue
            vus.add(m[0])
            p.note("CFG-03", "sûr" if re.search(r"SECRET|PRIVATE|SERVICE_ROLE|PASSWORD|PASSWD", m[0]) else "à confirmer", c, m.start(),
                   "%s : une variable à préfixe public part dans le code envoyé au navigateur" % m[0])
    for c, t in J.items():
        if CLIENT.search(t):
            m = re.search(r"SERVICE_ROLE|service_role|supabaseAdmin\b|createAdminClient", t)
            if m:
                p.note("CFG-03", "sûr", c, m.start(), "clé de service utilisée dans un composant client")

    # ERR-01
    S["ERR-01"] = bool(J or p.py)
    for c, t in serveur.items():
        if OUTILS.search(c):
            continue
        for m in re.finditer(r"(?:Response\.json|NextResponse\.json|\.json|\.send|new (?:Next)?Response)\s*\(", t):
            a = appel(t, m.start(), 400)
            x = re.search(r"\b(?:err|error|e|ex|erreur|cause)\s*\??\.\s*(stack|message)\b|String\(\s*(?:err|error|e|erreur)\s*\)|\$\{\s*(?:err|error|e|erreur)\s*\}", a)
            if x and x[1] != "stack" and re.search(r"instanceof\s+(?!Error\b)\w+", t[max(0, m.start() - 160):m.start()]):
                continue  # erreur du domaine, écrite pour l'appelant
            if x:
                p.note("ERR-01", "sûr" if x[1] == "stack" else "à confirmer", c, m.start(), "détail d'une erreur interne renvoyé à l'appelant : message générique dehors, détail dans les journaux")
        for m in re.finditer(r"console\.(?:log|info|debug|warn|error)\s*\(", t):
            a = appel(t, m.start(), 400)
            code = re.sub(r"(['\"])(?:\\.|(?!\1).)*\1", "''", a)
            code = re.sub(r"`((?:\\.|[^`\\])*)`", lambda g: " ".join(re.findall(r"\$\{([^}]*)\}", g[1])), code)
            if re.search(r"\b(?:password|passwd|motDePasse|secret|token|authorization|cookie|apiKey|api_key|clientSecret|accessToken|refreshToken|idToken)\b(?!\s*[.]\s*length)", code, re.I) \
                    or re.search(r"\b(?:req|request)\.(?:headers|body)\b(?!\.get)|\bprocess\.env\b\s*[,)]", code):
                p.note("ERR-01", "à confirmer", c, m.start(), "secret ou corps de requête possible dans les journaux")
    p.cherche("ERR-01", "à confirmer", r"traceback\.format_exc\(\)|\.run\([^)\n]*debug\s*=\s*True|^DEBUG\s*=\s*True", "trace ou mode debug en Python : à couper en production", ou=p.py, drap=re.M)

    # ERR-02
    S["ERR-02"] = bool(serveur)
    portes = set()
    for c, t in serveur.items():
        for m in re.finditer(r"catch\s*(?:\([^)]*\))?\s*\{\s*(?:return\s+(?:true\b|next\(\)|NextResponse\.next\(\)|\{\s*(?:ok|allowed|success)\s*:\s*true)|next\(\)\s*;?\s*\})", t):
            if re.search(r"auth|session|verif|token|permission|allow|guard|garde|limit|signature|proxy|middleware|acces|access", t[max(0, m.start() - 900):m.start()] + c, re.I):
                p.note("ERR-02", "sûr", c, m.start(), "le contrôle laisse passer quand il échoue : refuser par défaut")
        for m in re.finditer(r"\b(?:process\.env|env|ENV)\s*(?:\.|\[\s*['\"])((?:SKIP|DISABLE|BYPASS|NO|IGNORE)_\w*(?:AUTH|CHECK|VERIF|CSRF|SIGNATURE|GUARD|LOGIN|SECURITY)\w*|\w*(?:AUTH_DEV|DEV_AUTH|DEV_LOGIN|DEV_USER|DEV_EMAIL|FAKE_USER|FAKE_AUTH|MOCK_USER|MOCK_AUTH|E2E_BYPASS|E2E_USER|TEST_USER|AUTH_BYPASS|BYPASS_AUTH|IMPERSONAT)\w*)", t):
            if m[1] not in portes:
                portes.add(m[1])
                p.note("ERR-02", "à confirmer", c, m.start(), "%s : porte de développement, que se passe-t-il si la variable existe en production ?" % m[1])

    # DEP-01
    paquets = [c for c in p.tous if os.path.basename(c) == "package.json" and not TESTS.search(c)]
    S["DEP-01"] = bool(paquets)
    if paquets and p.seulement is None:
        racines = sorted(paquets, key=len)
        if not any(os.path.basename(c) in VERROUS for c in p.tous):
            p.note("DEP-01", "sûr", racines[0], 0, "aucun fichier de verrouillage suivi : chaque installation peut tirer d'autres versions")
        delai = any(re.search(r"min-release-age|minimum-?release-?age|minimumReleaseAge|npmMinimalAgeGate|cooldown\s*:", lire(p.racine, c) or "", re.I)
                    for c in p.tous if os.path.basename(c) in REGLAGES_PAQUETS)
        if not delai:
            p.note("DEP-01", "absence", None, None, "aucun délai avant d'installer une version tout juste publiée (min-release-age, minimumReleaseAge, cooldown)")
        lus = {}
        for c in paquets:
            try:
                pk = json.loads(p.textes.get(c) or "{}")
            except ValueError:
                continue
            if isinstance(pk, dict):
                lus[c] = pk
        locaux = {str(pk.get("name")) for pk in lus.values()}
        for c, pk in lus.items():
            t = p.textes[c]
            for bloc in ("dependencies", "devDependencies", "optionalDependencies"):
                for nom, v in (pk.get(bloc) or {}).items() if isinstance(pk.get(bloc), dict) else ():
                    if nom not in locaux and re.match(r"^(?:\*|latest|next|x)$|^(?:git\+|git:|github:|https?:)", str(v)):
                        p.note("DEP-01", "à confirmer", c, max(0, t.find('"%s"' % nom)), "%s : version libre ou tirée hors du registre" % nom)
            for k, v in (pk.get("scripts") or {}).items() if isinstance(pk.get("scripts"), dict) else ():
                if k in ("preinstall", "install", "postinstall", "prepare") and re.search(r"\bcurl\b|\bwget\b|\|\s*(?:sh|bash)\b|node\s+-e|base64", str(v)):
                    p.note("DEP-01", "à confirmer", c, max(0, t.find('"%s"' % k)), "script %s qui télécharge ou exécute à l'installation" % k)
    for c, t in p.textes.items():
        if re.search(r"(^|/)\.github/workflows/|(^|/)Dockerfile$|\.gitlab-ci\.ya?ml$", c):
            for m in re.finditer(r"(?m)\bnpm\s+(?:install|i)\s*(?:$|&&|\\|--(?!global|package-lock-only)[\w-]+\s*(?:$|&&))", t):
                p.note("DEP-01", "à confirmer", c, m.start(), "npm install en intégration continue : npm ci installe le verrou tel quel")

    # DEP-02
    flux = {c: t for c, t in p.textes.items() if re.search(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", c)}
    S["DEP-02"] = bool(flux)
    for c, t in flux.items():
        m = re.search(r"\bpull_request_target\b", t)
        if m:
            code_pr = re.search(r"ref\s*:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)|refs/pull/|github\.head_ref", t)
            p.note("DEP-02", "sûr" if code_pr else "à confirmer", c, m.start(),
                   "pull_request_target récupère le code de la PR : il tourne avec les secrets du dépôt" if code_pr else "pull_request_target : ne jamais y lancer le code de la PR")
        for m in re.finditer(r"\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|review_comment|discussion|head_commit|commits|workflow_run)[\w.\[\]*]*\.(?:title|body|message|name|email|label|ref|head_ref|default_branch)|head_ref)\s*\}\}", t):
            cles = re.findall(r"(?m)^\s*(?:-\s+)?([\w-]+)\s*:", t[:m.start()])
            if cles and cles[-1] in ("run", "script"):
                p.note("DEP-02", "sûr", c, m.start(), "texte écrit par un tiers recopié dans un script : passer par une variable d'environnement")
        tierces = sorted({m[1] for m in re.finditer(r"uses\s*:\s*['\"]?((?!actions/|github/|\./)[\w.-]+/[\w./-]+)@(?![0-9a-f]{40}\b)[\w.-]+", t)})
        if tierces:
            m = re.search(r"uses\s*:\s*['\"]?" + re.escape(tierces[0]), t)
            p.note("DEP-02", "à confirmer", c, m.start(), "%d action(s) tierce(s) suivie(s) par étiquette, pas par empreinte de commit : %s" % (len(tierces), ", ".join(tierces[:4])))
        if re.search(r"permissions\s*:\s*write-all", t):
            p.note("DEP-02", "sûr", c, re.search(r"permissions\s*:\s*write-all", t).start(), "jeton avec tous les droits d'écriture")
        elif not re.search(r"(?m)^\s*permissions\s*:", t):
            p.note("DEP-02", "à confirmer", c, 0, "aucun bloc permissions : le jeton garde les droits par défaut du dépôt")
        if re.search(r"(?m)^\s*(?:-\s*)?pull_request\s*:|^on\s*:.*\bpull_request\b(?!_)|^\s*-\s*pull_request\s*$", t) \
                and not re.search(r"(?m)^\s*if\s*:[^\n]*github\.event_name", t.split("steps:", 1)[0]):
            m = re.search(r"(?m)^\s*contents\s*:\s*write\b", t)
            if m:
                p.note("DEP-02", "à confirmer", c, m.start(), "jeton d'écriture donné aussi aux pull requests : le code de la branche peut pousser")
            m = re.search(r"\$\{\{\s*secrets\.(?!GITHUB_TOKEN\b)\w+", t)
            if m:
                p.note("DEP-02", "à confirmer", c, m.start(), "secret donné à un workflow lancé sur pull request : le code de la branche peut le lire")
        for m in re.finditer(r"\becho\b[^\n]*\$\{\{\s*secrets\.", t):
            p.note("DEP-02", "à confirmer", c, m.start(), "secret écrit dans une commande : il peut finir dans les journaux")

    # OAU-01
    oauth = {c: t for c, t in serveur.items() if re.search(r"redirect_uri|code_verifier|code_challenge|response_type|authorization_code", t)}
    code_oauth = "\n".join(oauth.values())
    S["OAU-01"] = bool(oauth)
    for c, t in oauth.items():
        for m in re.finditer(r"\bredirect_?[uU]ri\b\s*\??\.\s*(?:startsWith|includes|endsWith|match|indexOf|search)\s*\(\s*([^)\n]{0,60})", t):
            if re.match(r"['\"`](?:https?:|/)", m[1].strip()) or re.search(r"localhost|127\.0\.0\.1", m[1]):
                continue
            p.note("OAU-01", "à confirmer", c, m.start(), "adresse de retour comparée en partie : comparaison exacte avec la valeur enregistrée")
        if re.search(r"searchParams\.get\(\s*['\"]code['\"]\s*\)", t) and not re.search(r"\bstate\b", t):
            p.note("OAU-01", "à confirmer", c, re.search(r"searchParams\.get\(\s*['\"]code['\"]\s*\)", t).start(), "retour OAuth lu sans vérifier state")
        for m in re.finditer(r"['\"]plain['\"]", t):
            if "code_challenge" in t:
                p.note("OAU-01", "à confirmer", c, m.start(), "PKCE « plain » accepté : S256 seulement")
    if oauth and p.seulement is None:
        if re.search(r"response_type['\"]?\s*[:=,]\s*['\"]?code\b|response_type=code", code_oauth):
            if not re.search(r"\bstate\b", code_oauth):
                p.note("OAU-01", "absence", None, None, "demande d'autorisation sans paramètre state")
            if not re.search(r"code_challenge", code_oauth):
                p.note("OAU-01", "absence", None, None, "demande d'autorisation sans PKCE (code_challenge)")
        if re.search(r"grant_type", code_oauth) and re.search(r"code_challenge", code_oauth) and not re.search(r"S256", code_oauth):
            p.note("OAU-01", "absence", None, None, "PKCE sans S256")

    # IA-01, IA-02, IA-04
    modele = r"@anthropic-ai/sdk|anthropic\.messages|\bopenai\b|\bgenerateText\b|\bstreamText\b|\bgenerateObject\b|ChatOpenAI|ChatAnthropic|messages\.create|chat\.completions|responses\.create|from\s+['\"]ai['\"]|api\.anthropic\.com|api\.openai\.com|import anthropic"
    ia = {c: t for c, t in list(serveur.items()) + list(p.py.items()) if re.search(modele, t)}
    S["IA-01"] = S["IA-02"] = S["IA-04"] = bool(ia) or p.a("@anthropic-ai/sdk", "openai", "ai", "langchain", "@langchain/core", "llamaindex", "@google/generative-ai")
    for c, t in ia.items():
        for m in re.finditer(r"\bsystem\s*[:=]\s*`[^`]*\$\{([^}]*)\}", t):
            if not re.fullmatch(CONSTANTE, m[1]):
                p.note("IA-01", "à confirmer", c, m.start(), "variable dans le prompt système : un texte venu d'ailleurs (page, email, document, saisie) y devient une consigne")
        outils = re.search(r"\btools\s*:\s*[\[{\w]", t)
        effet = re.search(r"(?:name|description)\s*:\s*['\"`][^'\"`\n]{0,80}(?:send|delete|remove|create|update|write|pay|transfer|exec|run_|email|post_|envo[iy]|supprim|cré[eé]|modifi|pai)", t, re.I)
        if outils and effet and not re.search(r"confirm|approv|needsApproval|human|validation", t, re.I):
            p.note("IA-01", "à confirmer", c, outils.start(), "le modèle peut appeler un outil qui agit, sans confirmation visible dans ce fichier")
        for m in re.finditer(r"dangerouslySetInnerHTML|(?<![\w.$])eval\s*\(|new Function\s*\(|\.unsafe\s*\(|(?<![\w.$])exec(?:Sync)?\s*\(", t):
            p.note("IA-02", "à confirmer", c, m.start(), "sortie de modèle et exécution ou HTML brut dans le même fichier : une sortie de modèle se traite comme une saisie")
        for m in re.finditer(r"(?:messages\.create|chat\.completions\.create|responses\.create|\bgenerateText|\bstreamText|\bgenerateObject|\bstreamObject)\s*\(", t):
            a = appel(t, m.start(), 6000)
            if not re.search(r"max_?(?:output_?|completion_?)?tokens|maxOutputTokens|maxTokens", a, re.I) and not re.search(r"\.\.\.\w+", a) and not re.fullmatch(r"\(\s*\w+\s*\)", a):
                p.note("IA-04", "à confirmer", c, m.start(), "appel de modèle sans plafond de sortie")
        m = re.search(r"while\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\)", t)
        if m and not re.search(r"max\w*(?:Steps|Turns|Iter|Tours|Rounds)|MAX_\w*(?:STEPS|TURNS|ITER|TOURS|ROUNDS)|stopWhen|stepCountIs", t):
            p.note("IA-04", "à confirmer", c, m.start(), "boucle d'agent sans nombre de tours borné")
        if (c in routes or re.match(r"\s*['\"]use server['\"]", t)) and not re.search(limite, t, re.I) and not re.search(r"budget|quota|credit|crédit|plafond", t, re.I):
            p.note("IA-04", "à confirmer", c, 0, "route qui appelle un modèle sans limite ni budget par utilisateur visible ici")
    if ia and p.seulement is None and p.a("react-markdown", "marked", "markdown-it", "streamdown", "remark") and not re.search(r"img-src", tout):
        p.note("IA-02", "absence", None, None, "du markdown de modèle est rendu et aucune CSP ne borne img-src : une image vers un autre site emporte des données dans son adresse")

    # IA-03
    mcp = {c: t for c, t in list(serveur.items()) + list(p.py.items()) if re.search(r"@modelcontextprotocol/sdk|mcp-handler|\bMcpServer\b|\bFastMCP\b|createMcpHandler|['\"]tools/(?:call|list)['\"]", t)}
    S["IA-03"] = bool(mcp) or p.a("@modelcontextprotocol/sdk", "mcp-handler", "fastmcp")
    if mcp:
        code_mcp = "\n".join(mcp.values())
        premier = sorted(mcp)[0]
        if not re.search(r"authorization|bearer|withMcpAuth|verifyToken|authInfo|\bauth\s*=|TokenVerifier|requireAuth|session", code_mcp, re.I):
            p.note("IA-03", "à confirmer", premier, 0, "serveur MCP sans jeton vérifié visible : tout outil est appelable par qui connaît l'adresse")
        elif p.seulement is None and not re.search(r"\baud(?:ience)?\b|\bresource\b", code_mcp + code_oauth):
            p.note("IA-03", "absence", None, None, "rien ne vérifie que le jeton reçu a été émis pour ce serveur (audience, RFC 8707)")
        for c, t in mcp.items():
            for m in re.finditer(r"(?<![\w.$])fetch\s*\(", t):
                a = appel(t, m.start(), 700)
                if re.search(r"[Aa]uthorization['\"]?\s*:\s*(?:req(?:uest)?\.headers\.get\(\s*['\"]authorization|headers\(\)\.get\(\s*['\"]authorization|authHeader\b|\w*[iI]ncoming\w*|`Bearer \$\{\s*(?:authInfo|extra\.authInfo)\.token)", a):
                    p.note("IA-03", "sûr", c, m.start(), "jeton reçu du client MCP renvoyé à un autre service : ce service ne sait plus pour qui il agit")
    for c, t in serveur.items():
        if re.search(r"(^|/)register/route\.[jt]s$", c) and re.search(r"redirect_uris", t):
            S["IA-03"] = True
            ici = re.search(r"redirect_uris", t).start()
            if not re.search(limite, t, re.I) and not re.search(r"limit|quota|plafond|MAX_|\.hit\(", t):
                p.note("IA-03", "à confirmer", c, ici, "enregistrement de client ouvert à tous sans limite visible ici")
            if not re.search(r"https|localhost|127\.0\.0\.1|loopback|protocol", t):
                p.note("IA-03", "à confirmer", c, ici, "redirect_uris acceptées sans contrôle de schéma visible ici (https ou boucle locale) : suivre la fonction appelée")


def alphabet(atome):
    try:
        x = re.compile(atome)
    except re.error:
        return None
    return {chr(i) for i in range(32, 127) if x.fullmatch(chr(i))} | ({"\n"} if x.fullmatch("\n") else set())


def bornes_nettes(corps):
    """Vrai si le premier ou le dernier atome, obligatoire et unique, est étranger à tout le reste."""
    if re.search(r"(?<!\\)[()|]", corps):
        return False
    atomes = re.findall(r"(\\.|\[\^?(?:\\.|[^\]\\])*\]|[^\\\[])([*+?]|\{\d*,?\d*\})?\??", corps)
    if len(atomes) < 2:
        return False
    jeux = [alphabet(a) for a, _ in atomes]
    if None in jeux:
        return False
    for i in (0, len(atomes) - 1):
        autres = set().union(*(j for k, j in enumerate(jeux) if k != i))
        if not atomes[i][1] and jeux[i] and not jeux[i] & autres:
            return True
    return False


def ambigu(groupe):
    """Écarte (?:-[a-z]+)* : le répété commence par un séparateur fixe obligatoire."""
    corps = re.sub(r"^\((?:\?:)?", "", groupe)
    corps = re.sub(r"\)[+*]$", "", corps)
    if bornes_nettes(corps):
        return False
    m = re.match(r"(\\[.\-/_\s]|\\s|[-_./:@,;&=# ])(?![*?+{])", corps)
    if m:
        sep = m[1][-1] if m[1].startswith("\\") and m[1] != "\\s" else m[1]
        reste = corps[m.end():]
        if sep == "\\s":
            return bool(re.search(r"\.[+*]|\\S?s|\[\^", reste))
        if re.search(r"(?<!\\)\.[+*]", reste):
            return True
        for cl in re.findall(r"\[(\^?)([^\]]*)\]", reste):
            if cl[0] and sep not in cl[1]:
                return True
            if not cl[0] and sep in cl[1] and not (sep == "-" and re.fullmatch(r"(?:\w-\w)+\w*", cl[1])):
                return True
        return False
    return True


ORDRE = {"sûr": 0, "à confirmer": 1, "absence": 2}


def rendre(p, regles, maxi):
    L = ["## %s" % p.nom, ""]
    for r in regles:
        xs = sorted((x for x in p.trouves if x["regle"] == r), key=lambda x: (ORDRE[x["niveau"]], x["chemin"], x["ligne"]))
        if not xs:
            continue
        L.append("### %s · %s" % (r, NOMS[r]))
        for x in xs[:maxi]:
            lieu = "`%s%s`" % (x["chemin"], ":%d" % x["ligne"] if x["ligne"] else "") if x["chemin"] else "projet entier"
            L.append("- **%s** %s : %s%s" % (x["niveau"], lieu, x["message"], "\n  `%s`" % x["extrait"].replace("`", "'") if x["extrait"] else ""))
        if len(xs) > maxi:
            L.append("- … et %d autres (--max pour tout voir)" % (len(xs) - maxi))
        L.append("")
    vus = {x["regle"] for x in p.trouves}
    calmes = [r for r in regles if r not in vus and p.surface.get(r)]
    sans = [r for r in regles if r not in vus and not p.surface.get(r)]
    if calmes:
        L.append("Surface présente, aucun indice (à vérifier à la main) : " + ", ".join(calmes))
    if sans:
        L.append("Surface non détectée : " + ", ".join(sans))
    return "\n".join(L + [""])


def main():
    ap = argparse.ArgumentParser(description="Repérage de 20 attaques connues, des failles classiques du web et de celles des apps à IA.")
    ap.add_argument("dossiers", nargs="*")
    ap.add_argument("--regle", help="limiter à ces règles, séparées par des virgules")
    ap.add_argument("--fichiers", nargs="+", help="ne montrer que les indices de ces fichiers")
    ap.add_argument("--leger", action="store_true", help="avec --fichiers : ne lire que ces fichiers (rapide, sans les absences)")
    ap.add_argument("--max", type=int, default=8)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--strict", action="store_true", help="code de sortie 1 s'il reste un indice « sûr »")
    ap.add_argument("--liste-regles", action="store_true")
    a = ap.parse_args()
    if a.liste_regles:
        print("\n".join("%s  %s" % r for r in REGLES))
        return 0
    if not a.dossiers:
        ap.error("donne au moins un dossier")
    if a.leger and not a.fichiers:
        ap.error("--leger demande --fichiers")
    regles = [r for r, _ in REGLES]
    if a.regle:
        voulu = {x.strip().upper() for x in a.regle.split(",")}
        inconnu = voulu - set(regles)
        if inconnu:
            ap.error("règle inconnue : " + ", ".join(sorted(inconnu)))
        regles = [r for r in regles if r in voulu]
    projets = []
    for d in a.dossiers:
        if not os.path.isdir(d):
            ap.error("dossier introuvable : " + d)
        p = Projet(d, a.fichiers, a.leger)
        controler(p)
        p.trouves = [x for x in p.trouves if x["regle"] in regles]
        projets.append(p)
    if a.json:
        texte = json.dumps([dict(projet=p.nom, surface=p.surface, indices=p.trouves) for p in projets], ensure_ascii=False, indent=1)
    else:
        L = ["# Contrôle securite-web", "", "Indices, pas verdicts. Chaque ligne se relit à la source.", ""]
        if len(projets) > 1:
            L += ["| Projet | sûr | à confirmer | absence |", "|---|---|---|---|"]
            L += ["| %s | %s |" % (p.nom, " | ".join(str(sum(x["niveau"] == n for x in p.trouves)) for n in ORDRE)) for p in projets]
            L.append("")
        texte = "\n".join(L) + "\n" + "\n".join(rendre(p, regles, a.max) for p in projets)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(texte + "\n")
    else:
        print(texte)
    return 1 if a.strict and any(x["niveau"] == "sûr" for p in projets for x in p.trouves) else 0


if __name__ == "__main__":
    sys.exit(main())
