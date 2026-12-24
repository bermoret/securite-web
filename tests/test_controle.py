# -*- coding: utf-8 -*-
"""Un exemple vulnérable et un exemple sûr par règle. Aucune dépendance."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

ICI = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(ICI, "..", "scripts")
sys.path.insert(0, SCRIPTS)
import controle  # noqa: E402

R = "app/api/x/route.ts"
PG = lambda **d: json.dumps({"dependencies": d})
FAUSSE_CLE = "sk_" + "live_" + "a1B2c3D4e5F6g7H8i9J0"

# règle: (fichiers vulnérables, fichiers sûrs)
CAS = {
    "ATK-01": ({"srv.ts": "import http2 from 'http2'\nhttp2.createSecureServer({})"}, {"srv.ts": "export const a = 1"}),
    "ATK-02": ({"lib/a.ts": "await bcrypt.hash(userId + username + password, 12)"},
               {"lib/a.ts": "const s = z.object({ password: z.string().min(12).max(72) })\nawait bcrypt.hash(password, 12)"}),
    "ATK-03": ({"lib/saml.ts": "const saml = new SAML({ wantAssertionsSigned: false })"},
               {"lib/saml.ts": "const saml = new SAML({ wantAssertionsSigned: true })"}),
    "ATK-04": ({"auth.ts": "providers: [AzureADProvider({ clientId, clientSecret })]"},
               {"auth.ts": "providers: [AzureADProvider({ clientId, clientSecret, tenantId })]"}),
    "ATK-05": ({"package.json": PG(graphql="16"), "lib/g.ts": "const s = createYoga({ schema })"},
               {"package.json": PG(graphql="16"), "lib/g.ts": "const s = createYoga({ schema, plugins: [maxAliasesPlugin({ n: 1 })] })"}),
    "ATK-06": ({"lib/o.ts": "if (await verifyOtpCode(code)) ok(attempts)"},
               {"lib/o.ts": "if (attempts < 5 && await verifyOtpCode(code)) await db.update({ usedAt: now })"}),
    "ATK-07": ({"lib/r.ts": "const re = /^(\\w+\\s?)*$/;"},
               {"lib/r.ts": "const re = /^[a-z]+(?:-[a-z]+)*$/;\nconst b = new RegExp(`^${MOTIF}$`)"}),
    "ATK-08": ({"lib/j.ts": "jwt.verify(t, key, { algorithms: ['RS256', 'HS256'] })"},
               {"lib/j.ts": "jwt.verify(t, key, { algorithms: ['RS256'] })"}),
    "ATK-09": ({"package-lock.json": json.dumps({"packages": {"node_modules/next": {"version": "16.4.6"}}})},
               {"package-lock.json": json.dumps({"packages": {"node_modules/next": {"version": "16.5.2"}}})}),
    "ATK-10": ({"lib/u.ts": "const lien = `https://${h.get('x-forwarded-host')}/reset`"},
               {"lib/u.ts": "const lien = `${process.env.SITE_URL}/reset`"}),
    "ATK-11": ({"lib/rate-limit.ts": "const hits = new Map<string, number>()\nexport function rateLimit() {}"},
               {"lib/rate-limit.ts": "import { Ratelimit } from '@upstash/ratelimit'\nexport const rateLimit = new Ratelimit({ redis })"}),
    "ATK-12": ({"supabase/migrations/1.sql": "alter table t enable row level security;\ncreate view v as select * from t;"},
               {"supabase/migrations/1.sql": "alter table t enable row level security;\ncreate view v with (security_invoker = on) as select * from t;"}),
    "ATK-13": ({"lib/t.ts": "const resetToken = Math.random().toString(36)"},
               {"lib/t.ts": "const resetToken = randomBytes(32).toString('hex')\nconst couleur = Math.random()"}),
    "ATK-14": ({R: "if (h !== `Bearer ${process.env.CRON_SECRET}`) return non()"},
               {R: "if (!attendu || !timingSafeEqual(a, b)) return non()"}),
    "ATK-15": ({"lib/c.ts": "createCipheriv('aes-256-cbc', cle, iv)"},
               {"lib/c.ts": "const d = createDecipheriv('aes-256-gcm', cle, iv, { authTagLength: 16 }); d.setAuthTag(tag)"}),
    "ATK-16": ({"lib/m.ts": "export function deepMerge(a, b) { for (const k in b) a[k] = b[k] }"},
               {"lib/m.ts": "export function deepMerge(a, b) { for (const k in b) if (k !== '__proto__') a[k] = b[k] }"}),
    "ATK-17": ({"lib/h.ts": "Handlebars.compile(corps)({})"}, {"lib/h.ts": "Handlebars.compile('Bonjour {{nom}}')({ nom })"}),
    "ATK-18": ({"lib/x.ts": "libxmljs.parseXml(s, { noent: true })"}, {"lib/x.ts": "new XMLParser({ processEntities: false })"}),
    "ATK-19": ({"lib/w.ts": "const w = new WebSocketServer({ port: 8080 })"},
               {"lib/w.ts": "const w = new WebSocketServer({ verifyClient: (i) => permis.has(i.origin) })"}),
    "ATK-20": ({"app/api/signup/route.ts": "create({ email })"},
               {"app/api/signup/route.ts": "create({ email: email.normalize('NFKC').toLowerCase() })"}),
    "BASE-01": ({R: "export async function GET() { return Response.json(await prisma.booking.findMany()) }"},
                {R: "export async function GET() { const s = await getServerSession(); if (!s) return non(); return Response.json(await prisma.booking.findMany()) }"}),
    "BASE-02": ({"lib/k.ts": "const cle = '%s'" % FAUSSE_CLE}, {"lib/k.ts": "const cle = process.env.STRIPE_SECRET_KEY"}),
    "BASE-03": ({R: "export async function POST(req) { const s = await getServerSession(); const body = await req.json(); await prisma.user.update({ where: { id: s.id }, data: body }) }"},
                {R: "export async function POST(req) { const s = await getServerSession(); const d = schema.parse(await req.json()); await prisma.user.update({ where: { id: s.id }, data: { name: d.name } }) }"}),
    "INJ-01": ({"lib/q.ts": "export const f = (id) => db.query(`select * from users where id = ${id}`)"},
               {"lib/q.ts": "export const f = (id) => db.query('select * from users where id = $1', [id])\nexport const g = (id) => sql`select * from users where id = ${id}`"}),
    "INJ-02": ({"app/p.tsx": "export default function P({ html }) { return <div dangerouslySetInnerHTML={{ __html: html }} /> }"},
               {"app/p.tsx": "export default function P({ html }) { return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} /> }"}),
    "INJ-03": ({"lib/c.ts": "import { exec } from 'child_process'\nexec(`convert ${name} out.png`)"},
               {"lib/c.ts": "import { execFile } from 'child_process'\nexecFile('convert', [name, 'out.png'])\nconst m = /a/.exec(name)"}),
    "INJ-04": ({R: "import fs from 'node:fs'\nimport path from 'node:path'\nexport async function GET(req) { const s = await getServerSession(); const name = req.nextUrl.searchParams.get('name'); return new Response(fs.readFileSync(path.join(DIR, name))) }"},
               {R: "import fs from 'node:fs'\nimport path from 'node:path'\nexport async function GET(req) { const s = await getServerSession(); const name = path.basename(req.nextUrl.searchParams.get('name')); return new Response(fs.readFileSync(path.join(DIR, name))) }"}),
    "INJ-05": ({R: "export async function GET(req) { const s = await getServerSession(); const url = req.nextUrl.searchParams.get('url'); const r = await fetch(url); return new Response(r.body) }"},
               {R: "export async function GET(req) { const s = await getServerSession(); const url = req.nextUrl.searchParams.get('url'); if (!ALLOWED_HOSTS.has(new URL(url).hostname)) return non(); const r = await fetch(url, { redirect: 'error' }); return new Response(r.body) }"}),
    "INJ-06": ({"app/login/route.ts": "export async function GET(req) { const next = req.nextUrl.searchParams.get('next'); return NextResponse.redirect(new URL(next, req.url)) }"},
               {"app/login/route.ts": "export async function GET(req) { const n = req.nextUrl.searchParams.get('next') ?? '/'; const next = n.startsWith('/') && !n.startsWith('//') && !n.includes('\\\\') ? n : '/'; return NextResponse.redirect(new URL(next, req.url)) }"}),
    "SES-01": ({"lib/s.ts": "res.cookies.set('session', jeton, { path: '/' })"},
               {"lib/s.ts": "res.cookies.set('session', jeton, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' })\nres.cookies.set('theme', 'sombre')"}),
    "SES-02": ({R: "export async function GET(req) { const s = await getServerSession(); await prisma.post.delete({ where: { id: s.id } }); return ok() }"},
               {R: "export async function GET(req) { const s = await getServerSession(); const res = ok(); res.cookies.delete('flux'); return res }\nexport async function POST(req) { const s = await getServerSession(); if (req.headers.get('origin') !== SITE) return non(); await prisma.post.delete({ where: { id: s.id } }); return ok() }"}),
    "UPL-01": ({R: "export async function POST(req) { const s = await getServerSession(); const f = (await req.formData()).get('file'); await put(f.name, f) }"},
               {R: "export async function POST(req) { const s = await getServerSession(); const f = (await req.formData()).get('file'); if (f.size > MAX_SIZE || f.type !== 'application/pdf') return non(); await put(randomUUID() + '.pdf', f) }"}),
    "CFG-01": ({"package.json": PG(next="16.5.3"), "next.config.ts": "export default { headers: async () => [{ source: '/(.*)', headers: [{ key: 'Content-Security-Policy', value: \"default-src 'self'; script-src 'self' 'unsafe-inline'\" }] }] }"},
               {"package.json": PG(next="16.5.3"), "next.config.ts": "export default { headers: async () => [{ source: '/(.*)', headers: [{ key: 'Content-Security-Policy', value: \"default-src 'self'; script-src 'self' 'nonce-abc'; frame-ancestors 'none'\" }, { key: 'X-Content-Type-Options', value: 'nosniff' }, { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' }] }] }"}),
    "CFG-02": ({R: "export async function GET() { return Response.json({}, { headers: { 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true' } }) }"},
               {R: "export async function GET() { return Response.json({}, { headers: { 'Access-Control-Allow-Origin': 'https://app.exemple.ch' } }) }"}),
    "CFG-03": ({"lib/e.ts": "const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY"}, {"lib/e.ts": "const k = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY"}),
    "ERR-01": ({R: "export async function GET() { try { await f() } catch (e) { return Response.json({ error: e.stack }, { status: 500 }) } }"},
               {R: "export async function GET() { try { await f() } catch (e) { console.error('[api] token refusé', e); return Response.json({ error: 'server_error' }, { status: 500 }) } }"}),
    "ERR-02": ({"proxy.ts": "export async function proxy(req) { try { await verifySession(req) } catch (e) { return NextResponse.next() } }"},
               {"proxy.ts": "export async function proxy(req) { try { await verifySession(req) } catch (e) { return NextResponse.redirect(new URL('/login', req.url)) } }"}),
    "DEP-01": ({"package.json": PG(next="latest")},
               {"package.json": json.dumps({"name": "app", "dependencies": {"next": "16.5.3", "@local/ui": "*"}}), "packages/ui/package.json": json.dumps({"name": "@local/ui"}),
                "package-lock.json": json.dumps({"packages": {"node_modules/next": {"version": "16.5.3"}}}), ".npmrc": "min-release-age=7\n"}),
    "DEP-02": ({".github/workflows/ci.yml": "on: pull_request_target\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n      - run: echo \"${{ github.event.pull_request.title }}\"\n"},
               {".github/workflows/ci.yml": "on: pull_request\npermissions:\n  contents: read\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - name: ${{ github.event.pull_request.title }}\n        run: npm ci\n"}),
    "OAU-01": ({"lib/oauth.ts": "export const ok = (client, redirect_uri) => redirect_uri.startsWith(client.base)\nconst g = 'authorization_code'"},
               {"lib/oauth.ts": "export const ok = (client, redirect_uri) => client.redirectUris.includes(redirect_uri) && redirect_uri.startsWith('https://')\nconst g = 'authorization_code'"}),
    "IA-01": ({"lib/agent.ts": "import Anthropic from '@anthropic-ai/sdk'\nconst r = await client.messages.create({ model, max_tokens: 1024, system: `Tu es un assistant. Voici la page : ${pageHtml}`, messages })"},
              {"lib/agent.ts": "import Anthropic from '@anthropic-ai/sdk'\nconst r = await client.messages.create({ model, max_tokens: 1024, system: SYSTEM, messages: [{ role: 'user', content: pageHtml }] })"}),
    "IA-02": ({"lib/gen.tsx": "import { generateText } from 'ai'\nconst { text } = await generateText({ model, prompt, maxOutputTokens: 500 })\nexport const V = () => <div dangerouslySetInnerHTML={{ __html: text }} />"},
              {"lib/gen.tsx": "import { generateText } from 'ai'\nconst { text } = await generateText({ model, prompt, maxOutputTokens: 500 })\nexport const V = () => <div>{text}</div>"}),
    "IA-03": ({"app/api/mcp/route.ts": "import { createMcpHandler } from 'mcp-handler'\nconst handler = createMcpHandler((server) => { server.tool('liste', {}, async () => ({ content: [] })) })\nexport { handler as GET, handler as POST }"},
              {"app/api/mcp/route.ts": "import { createMcpHandler, withMcpAuth } from 'mcp-handler'\nconst handler = createMcpHandler((server) => { server.tool('liste', {}, async () => ({ content: [] })) })\nconst verifyToken = async (req, token) => verifier(token, { audience: RESOURCE })\nexport const POST = withMcpAuth(handler, verifyToken, { required: true })"}),
    "IA-04": ({"lib/a.ts": "import OpenAI from 'openai'\nconst r = await client.chat.completions.create({ model, messages })"},
              {"lib/a.ts": "import OpenAI from 'openai'\nconst r = await client.chat.completions.create({ model, messages, max_tokens: 800 })"}),
}


def ecrire(d, fichiers):
    for c, t in fichiers.items():
        p = os.path.join(d, c)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(t)


def indices(fichiers, leger=None):
    with tempfile.TemporaryDirectory() as d:
        ecrire(d, fichiers)
        p = controle.Projet(d, [os.path.join(d, leger)], True) if leger else controle.Projet(d)
        controle.controler(p)
        return p.trouves


class Regles(unittest.TestCase):
    def test_chaque_regle_a_son_cas(self):
        self.assertEqual(set(CAS), {r for r, _ in controle.REGLES})

    def test_vulnerable_et_sur(self):
        for regle, (mauvais, bon) in CAS.items():
            with self.subTest(regle, cas="vulnérable"):
                self.assertIn(regle, {x["regle"] for x in indices(mauvais)})
            with self.subTest(regle, cas="sûr"):
                self.assertNotIn(regle, {x["regle"] for x in indices(bon)})

    def test_cles_masquees(self):
        x = [i for i in indices(CAS["BASE-02"][0]) if i["regle"] == "BASE-02"]
        self.assertTrue(x)
        self.assertNotIn(FAUSSE_CLE, json.dumps(x))

    def test_valeur_de_repli(self):
        x = indices({"lib/c.ts": "const s = process.env.CRON_SECRET || 'change-moi'"})
        self.assertIn("BASE-02", {i["regle"] for i in x})
        self.assertNotIn("change-moi", json.dumps(x))

    def test_cle_stripe_ne_vaut_pas_controle_d_acces(self):
        t = "const stripe = new Stripe(process.env.STRIPE_SECRET_KEY!)\nexport async function GET() { return Response.json(await db`select * from b`) }"
        self.assertIn("BASE-01", {i["regle"] for i in indices({R: t})})

    def test_vue_corrigee_plus_loin(self):
        x = indices({"supabase/migrations/1.sql": "alter table t enable row level security;\ncreate view v as select 1;",
                     "supabase/migrations/2.sql": "alter view v set (security_invoker = on);"})
        self.assertNotIn("ATK-12", {i["regle"] for i in x})

    def test_versions(self):
        b = [("0", "15.5.31"), ("16.0.0", "16.5.2")]
        for v, attendu in (("15.5.29", "15.5.31"), ("15.5.31", None), ("16.5.0", "16.5.2"), ("16.5.3", None), ("14.2.0", "15.5.31")):
            self.assertEqual(controle.sous_plancher(v, b), attendu, v)

    def test_action_serveur_sans_garde(self):
        t = "'use server'\nexport async function supprimer(id) { await prisma.post.delete({ where: { id } }) }"
        self.assertIn("BASE-01", {i["regle"] for i in indices({"app/actions.ts": t})})
        self.assertNotIn("BASE-01", {i["regle"] for i in indices({"app/actions.ts": t.replace("{ await", "{ await requireUser(); await")})})

    def test_env_suivi_par_git(self):
        self.assertIn("BASE-02", {i["regle"] for i in indices({".env.production": "A=1", "lib/a.ts": "export const a = 1"})})
        self.assertNotIn("BASE-02", {i["regle"] for i in indices({".env.example": "A=", "lib/a.ts": "export const a = 1"})})

    def test_porte_de_developpement(self):
        x = indices({"lib/dev.ts": "export const dev = (env) => env.AUTH_DEV_EMAIL"})
        self.assertIn("ERR-02", {i["regle"] for i in x})

    def test_droits_donnes_aux_pr(self):
        t = "on:\n  push:\n  pull_request:\npermissions:\n  contents: %s\njobs:\n  a:\n    env:\n      T: ${{ secrets.%s }}\n    steps:\n      - run: npm ci\n"
        n = lambda *v: sum(i["regle"] == "DEP-02" for i in indices({".github/workflows/a.yml": t % v}))
        self.assertEqual(n("write", "DEPLOY_KEY"), 2)
        self.assertEqual(n("read", "GITHUB_TOKEN"), 0)
        self.assertEqual(sum(i["regle"] == "DEP-02" for i in indices({".github/workflows/a.yml": (t % ("write", "K")).replace("  pull_request:\n", "")})), 0)

    def test_json_ld(self):
        t = "export const L = ({ d }) => <script type='application/ld+json' dangerouslySetInnerHTML={{ __html: JSON.stringify(d)%s }} />"
        self.assertIn("INJ-02", {i["regle"] for i in indices({"app/l.tsx": t % ""})})
        self.assertNotIn("INJ-02", {i["regle"] for i in indices({"app/l.tsx": t % ".replace(/</g, '\\\\u003c')"})})

    def test_leger_sans_absences(self):
        self.assertNotIn("absence", {i["niveau"] for i in indices(CAS["ATK-20"][0], "app/api/signup/route.ts")})


class Hook(unittest.TestCase):
    def lancer(self, evenement):
        r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "hook.py")], input=evenement, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"] if r.stdout.strip() else ""

    def test_hook(self):
        with tempfile.TemporaryDirectory() as d:
            ecrire(d, {"package.json": "{}", R: CAS["BASE-01"][0][R], "README.md": "x", "lib/ok.ts": "export const a = 1"})
            ev = lambda f, s="": json.dumps({"session_id": s, "cwd": d, "tool_input": {"file_path": os.path.join(d, f)}})
            self.assertIn("BASE-01", self.lancer(ev(R)))
            self.assertEqual(self.lancer(ev("README.md")), "")
            self.assertEqual(self.lancer(ev("lib/ok.ts")), "")
            self.assertIn("securite-web", self.lancer(ev("app/api/x/route.ts", d)))
            self.assertNotIn("s'applique", self.lancer(ev(R, d)))
        self.assertEqual(self.lancer("pas du json"), "")


if __name__ == "__main__":
    unittest.main()
