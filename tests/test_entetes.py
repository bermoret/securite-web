# -*- coding: utf-8 -*-
"""Le jugement des en-têtes, sans réseau."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
import entetes  # noqa: E402

BON = [("content-security-policy", "default-src 'self'; script-src 'self' 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"),
       ("strict-transport-security", "max-age=63072000; includeSubDomains"), ("x-content-type-options", "nosniff"),
       ("referrer-policy", "strict-origin-when-cross-origin"), ("permissions-policy", "camera=()"), ("cross-origin-opener-policy", "same-origin"),
       ("set-cookie", "__Host-session=abc; Path=/; HttpOnly; Secure; SameSite=Lax")]


def ecarts(entetes_, url="https://exemple.ch/"):
    return [(s, m) for n, s, m in entetes.juger(url, 200, entetes_) if n == "écart"]


class Entetes(unittest.TestCase):
    def test_site_bien_regle(self):
        self.assertEqual(ecarts(BON), [])

    def test_site_nu(self):
        sujets = {s for s, _ in ecarts([])}
        self.assertEqual(sujets, {"CSP", "Cadre", "HSTS", "Type"})

    def test_scripts_en_ligne(self):
        e = ecarts([(k, v.replace("'nonce-abc' 'strict-dynamic'", "'unsafe-inline'")) for k, v in BON])
        self.assertEqual([s for s, _ in e], ["CSP"])

    def test_cookie_sans_httponly_et_valeur_jamais_affichee(self):
        e = ecarts(BON[:-1] + [("set-cookie", "session=valeur-secrete; Path=/")])
        self.assertEqual([s for s, _ in e], ["Cookie"])
        self.assertNotIn("valeur-secrete", str(e))

    def test_local_sans_https(self):
        self.assertNotIn("HSTS", {s for s, _ in ecarts(BON, "http://localhost:3000/")})
        self.assertIn("HTTPS", {s for s, _ in ecarts(BON, "http://exemple.ch/")})


if __name__ == "__main__":
    unittest.main()
