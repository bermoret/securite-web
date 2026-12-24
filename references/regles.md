# Règle par règle : prouver, corriger, écarter

## Sommaire

- Les 20 attaques : ATK-01 à ATK-20
- Les portes ouvertes : BASE-01 route ouverte, BASE-02 secret dans le code, BASE-03 champs reçus écrits tels quels
- Injection : INJ-01 SQL, INJ-02 XSS, INJ-03 commande, INJ-04 chemin de fichier, INJ-05 SSRF, INJ-06 redirection
- Session : SES-01 cookie, SES-02 CSRF
- Fichiers : UPL-01
- Configuration : CFG-01 en-têtes et CSP, CFG-02 CORS, CFG-03 secret côté navigateur
- Erreurs : ERR-01 erreur bavarde, ERR-02 contrôle qui laisse passer
- Dépendances : DEP-01 paquets, DEP-02 GitHub Actions
- OAuth : OAU-01
- IA et MCP : IA-01 à IA-04, dans `ia-mcp.md`
- Les règles et l'OWASP Top 10 de 2025
- Sources

Les bornes de version ont été relevées le 23.12.2026. Elles vieillissent : `npm audit` fait foi.

## ATK-01 · Rapid Reset (HTTP/2)
**Prouver.** Qui termine HTTP/2 ? Sur Vercel, c'est la plateforme. Pour un conteneur, un VPS ou un `http2.createServer`, relève la version du proxy et de Node (CVE-2023-44487).
**Corriger.** Proxy et Node à jour, plafond de flux simultanés, CDN devant. Rien à écrire dans l'app sur Vercel.

## ATK-02 · bcrypt et les 72 octets
bcrypt ignore ce qui dépasse 72 octets. Si on hache `id + identifiant + motDePasse`, un identifiant assez long pousse le mot de passe hors de la zone lue, et n'importe quel mot de passe passe. C'est le cas décrit par Okta en 2024 (clé de cache, identifiants de 52 caractères ou plus).
**Prouver.** Le premier argument de `hash` et de `compare` : le mot de passe seul, ou une concaténation ?
**Corriger.**
```ts
if (new TextEncoder().encode(motDePasse).length > 72) throw new Error('Mot de passe trop long');
```
**Écarter.** Un mot de passe seul sans borne est un durcissement (🟡), pas un contournement.

## ATK-03 · SAML
**Prouver.** Version de la bibliothèque, puis : la signature porte-t-elle sur l'assertion lue ? Audience, destinataire, `NotOnOrAfter` et identifiant déjà vu sont-ils vérifiés ?
**Corriger.** `samlify` ≥ 2.13.0, `xml-crypto` ≥ 6.0.1, `@node-saml/node-saml` au-delà de 5.0.1. Lire uniquement le contenu couvert par la signature.

## ATK-04 · Email Microsoft usurpé
Dans un tenant qu'il contrôle, un attaquant peut donner à un compte l'email qu'il veut. L'email n'est pas une identité.
**Prouver.** Tenant `common` ou absent ? Clé de rattachement du compte ? `allowDangerousEmailAccountLinking` ?
**Corriger.** Tenant fixé, clé `tid` + `oid`. Pour l'envoi d'emails : SPF, DKIM et DMARC (`p=quarantine` ou `reject`) sur le domaine.
**Écarter.** Liaison par email avec un fournisseur mono-tenant ou qui vérifie l'adresse : à documenter, pas un écart.

## ATK-05 et ATK-06 · Codes à usage unique
**Prouver.** Suis la fonction de vérification jusqu'à la base. Le compteur est-il par compte ? Que se passe-t-il au sixième essai ? Deux requêtes simultanées avec le même code passent-elles toutes les deux ?
**Corriger.** Consommer dans la même requête que la vérification :
```sql
update login_codes set used_at = now()
where id = $1 and used_at is null and expires_at > now() and attempts < 5
returning id;
```
Pour un TOTP, garder le dernier pas accepté et refuser un pas inférieur ou égal. En GraphQL, limiter alias et lots, et compter dans le résolveur.
**Écarter.** Une vérification faite par un service géré (Supabase Auth, Auth0…) : vérifier ses réglages plutôt que le code.

## ATK-07 · Regex qui bloque
**Prouver.** Mesure en local, avec 1 000 puis 20 000 caractères et un dernier caractère qui fait échouer :
```js
const t = performance.now(); regex.test('a'.repeat(20000) + '!'); console.log(performance.now() - t);
```
Un temps qui double quand on ajoute un caractère est exponentiel. Qui fournit le texte ?
**Corriger.** Couper la longueur avant, réécrire sans quantificateurs imbriqués, ou un moteur linéaire (RE2). Échapper ce qui entre dans `new RegExp`.
**Écarter.** Une regex dont chaque répétition commence par un séparateur que le reste ne peut pas contenir est linéaire. Une regex construite avec des constantes aussi.

## ATK-08 · Confusion d'algorithme JWT
**Prouver.** `verify` sans `algorithms`, ou une liste qui mélange HS et RS/ES. Un `decode` dont le résultat décide d'un droit.
**Corriger.** `jwt.verify(jeton, secret, { algorithms: ['HS256'], issuer, audience })`.
**Écarter.** Un secret symétrique avec `jsonwebtoken` ≥ 9 et sans liste : durcissement seulement. Un `decode` derrière une passerelle qui vérifie déjà la signature : prouve le réglage.

## ATK-09 · Smuggling et contournement du proxy
**Prouver.** Version de Next.js. Relais maison qui recopie `req.headers`. Réécritures vers un serveur à soi. Contrôle d'accès placé seulement dans `middleware.ts` ou `proxy.ts`.
**Corriger.** Next.js ≥ 15.5.31 ou ≥ 16.5.2 (mise à jour de sécurité de décembre 2026). Relayer une liste d'en-têtes, jamais `content-length`, `transfer-encoding` ni `connection`. Next.js ne considère pas le proxy comme une frontière d'autorisation : le contrôle va dans la route.

## ATK-10 · Empoisonnement de cache
**Prouver.** Un en-tête du client finit-il dans une réponse mise en cache, une redirection ou un lien d'email ? Une réponse personnelle est-elle `public` ?
**Corriger.** URL du site en variable d'environnement, liste fermée d'hôtes, `private, no-store` avec une session.
**Écarter.** Comparer `Origin` à `Host` pour refuser un appel d'un autre site : usage légitime.

## ATK-11 · Limite de débit
**Prouver.** Où vit le compteur ? Quelle est la clé ? D'où vient l'IP ? Y a-t-il une règle dans le pare-feu de l'hébergeur ?
**Corriger.** Compteur en base ou Redis, une clé par compte et une par IP. Hors de Vercel, ne lire `X-Forwarded-For` que si un proxy à soi l'écrase.
**Écarter.** Un compteur en mémoire comme garde-fou de coût, en plus d'un autre : à noter, pas un trou.

## ATK-12 · RLS et vues
Une vue Postgres lit avec les droits de son propriétaire, donc sans la RLS des tables.
**Prouver.** `create view` sans `security_invoker`, vue matérialisée exposée. Pour chaque fonction `security definer` : qui a `execute` ? Lis **toutes** les migrations, une correction peut être plus loin.
**Corriger.**
```sql
alter view public.ma_vue set (security_invoker = on);
alter function public.f(uuid) set search_path = '';
revoke execute on function public.f(uuid) from public, anon, authenticated;
```

## ATK-13 · Jetons prévisibles
**Prouver.** Que donne la valeur ? Un accès (invitation, réinitialisation, code) est un écart. Une clé React, une couleur ou un identifiant de journal n'en est pas un.
**Corriger.** `crypto.randomBytes(32).toString('base64url')` ; `crypto.randomInt` pour un code à chiffres. En Python, `secrets`.

## ATK-14 · Comparaison d'un secret
Le cas grave n'est pas le temps, c'est la variable absente : `` `Bearer ${undefined}` `` est une valeur que tout le monde peut envoyer.
**Corriger.**
```ts
import { createHash, timingSafeEqual } from 'node:crypto';
const h = (s: string) => createHash('sha256').update(s).digest();
export function secretValide(recu: string | null, attendu: string | undefined) {
  if (!attendu || !recu) return false;
  return timingSafeEqual(h(recu), h(attendu));
}
```
Connexion : même durée que le compte existe ou non (comparer à un hash leurre).

## ATK-15 · Padding oracle
**Corriger.** `aes-256-gcm`, IV de 12 octets neuf à chaque fois, `authTagLength: 16`, une seule erreur pour tous les échecs. Avec un vieux format CBC : HMAC vérifié avant de déchiffrer.

## ATK-16 · Pollution de prototype
**Prouver.** L'objet fusionné vient-il d'une requête ?
**Corriger.** Schéma strict (Zod) avant la fusion, refus de `__proto__`, `constructor`, `prototype`.
**Écarter.** Une fusion de fichiers de traduction du dépôt.

## ATK-17 · Gabarits et code
**Prouver.** Remonte la chaîne jusqu'à sa source. Écrite par l'équipe ou par un utilisateur ?
**Corriger.** Gabarits fixes, l'entrée passe en données. Pas de `new Function` sur du contenu modifiable. Un `vm` de Node n'est pas un bac à sable.

## ATK-18 · XXE
**Corriger.** `libxmljs2` : ni `noent` ni `dtdload`. `fast-xml-parser` : `processEntities: false` si elles ne servent pas. Python : `defusedxml`. Penser aux SVG, DOCX et XLSX reçus.
**Écarter.** `fast-xml-parser` ne lit pas de fichiers : le risque restant est le déni de service, borné par la taille.

## ATK-19 · WebSocket détourné
**Corriger.** Comparer `Origin` à une liste avant d'accepter, et exiger un jeton court plutôt que le cookie seul. `cors` de socket.io à `*` ou `true` est un écart si la connexion porte une session.

## ATK-20 · Unicode
**Corriger.** `valeur.normalize('NFKC').trim().toLowerCase()`, contrainte unique sur la forme normalisée, et la même fonction à l'inscription, à la connexion et à la réinitialisation. Pour un pseudo public, restreindre les alphabets.
**Écarter.** Pas d'inscription publique, ou email vérifié comme seul identifiant : durcissement.

## BASE-01 · Route ouverte
**Prouver.** Appelée sans session, que rend-elle, que change-t-elle ? Regarde aussi les routes de migration, de test, de seed et de synchronisation, et les identifiants dans l'URL.
**Corriger.** Garde en première ligne, filtre par propriétaire dans la requête, `select` des seuls champs utiles. Si une page publique a besoin d'une partie de la donnée, lui faire une route à part qui ne rend que cette partie.

## BASE-02 · Secret dans le code
**Prouver.** Clé en dur, valeur de repli. Le dépôt est-il public, et depuis quand la clé y est-elle ?
**Corriger.** Révoquer d'abord, puis sortir du code. Réécrire l'historique ne remplace pas la révocation.
**Écarter.** Un mot de passe de seed local que la production ne lance jamais.

## BASE-03 · Champs reçus écrits tels quels
Le formulaire n'envoie que `nom` et `email`, mais rien n'empêche d'ajouter `role: "admin"` ou `ownerId` à la requête.
**Prouver.** L'objet écrit en base vient-il tout droit de `req.json()` ou de `formData` ? Quels champs de la table ne doivent jamais venir de l'appelant (rôle, propriétaire, prix, statut, crédits) ?
**Corriger.**
```ts
const d = Schema.strict().parse(await req.json())
await db.update(users).set({ name: d.name, phone: d.phone }).where(eq(users.id, session.userId))
```
**Écarter.** Un objet déjà réduit par un schéma strict, écrit dans une table sans champ sensible.

## INJ-01 · Injection SQL
**Prouver.** Remonte chaque variable du texte de la requête jusqu'à sa source. Une valeur d'appelant dans le texte est un écart. Un nom de table écrit par l'équipe n'en est pas un.
**Corriger.** Paramètres (`$1`, `?`, gabarit étiqueté `sql` de la bibliothèque). Un tri ou une colonne choisis par l'appelant passent par une liste fermée :
```ts
const TRIS = { date: 'created_at', nom: 'name' } as const
const colonne = TRIS[tri as keyof typeof TRIS] ?? 'created_at'
```
**Écarter.** Un gabarit étiqueté (`` sql`… ${v}` ``) est paramétré. Des points d'interrogation générés d'après un nombre, une fonction du dépôt appelée avec des littéraux, une constante en majuscules.

## INJ-02 · Script injecté dans la page (XSS)
**Prouver.** D'où vient le HTML injecté : du dépôt, de la base, d'un modèle, d'un appelant ? Passe-t-il par un assainissement, et lequel ? Un `href` ou un `src` reçu accepte-t-il `javascript:` ?
**Corriger.** Laisser le moteur de rendu échapper. S'il faut du HTML : DOMPurify côté navigateur, `sanitize-html` côté serveur, avec une liste de balises. Du JSON dans une balise `<script>` : `JSON.stringify(d).replace(/</g, '\\u003c')`. Un lien reçu : `new URL(v).protocol` dans `['http:', 'https:']`. La CSP à nonce est le second rempart, pas le premier.
**Écarter.** Une chaîne du dépôt, un script de thème écrit par l'équipe, du CSS généré depuis une configuration que seul le code remplit.

## INJ-03 · Commande système
**Corriger.** `execFile('convert', [entree, sortie])` : pas de shell, donc pas de `;` ni de `$()`. Valider l'argument (un nom de fichier ne commence pas par `-`). En Python, une liste et `shell=False`.
**Écarter.** Une commande entièrement écrite dans le dépôt, un script d'outillage lancé à la main.

## INJ-04 · Fichier hors du dossier prévu
**Prouver.** Le nom vient-il de l'URL, d'un champ, d'un nom de fichier envoyé, d'une entrée d'archive ?
**Corriger.**
```ts
const cible = path.resolve(DOSSIER, nom)
if (!cible.startsWith(DOSSIER + path.sep)) return refus()
```
Pour une archive : vérifier chaque entrée de la même façon avant d'écrire, et borner la taille décompressée.
**Écarter.** Un identifiant validé par une regex stricte (`^[a-z0-9-]+$`) ou cherché en base avant de toucher au disque.

## INJ-05 · SSRF
Le serveur voit ce que l'appelant ne voit pas : le réseau interne, les métadonnées du cloud (`169.254.169.254`), `localhost`.
**Prouver.** L'adresse appelée vient-elle d'un paramètre, d'un champ en base rempli par un utilisateur, d'un document de métadonnées, d'un webhook configurable ? La redirection est-elle suivie ?
**Corriger.** Liste fermée d'hôtes quand c'est possible. Sinon : `https` seulement, résoudre le nom, refuser les plages privées, de boucle et de lien local (IPv4 et IPv6), `redirect: 'error'`, délai et taille bornés. L'optimiseur d'images de Next.js : `remotePatterns` précis, jamais `**`.
**Écarter.** Une adresse construite sur un hôte fixe, dont seul le chemin varie et est encodé.

## INJ-06 · Redirection ouverte
**Prouver.** Essaie mentalement `//autre.ch`, `/\autre.ch`, `https:autre.ch`, `/%2F%2Fautre.ch` contre le contrôle écrit.
**Corriger.**
```ts
export function cheminSur(v: string | null) {
  return v && /^\/(?![/\\])/.test(v) && !/[\r\n]/.test(v) ? v : '/'
}
```
**Écarter.** La valeur passe par une fonction nommée du dépôt : relis cette fonction, puis compte l'indice comme conforme ou non.

## SES-01 · Cookie de session, jeton dans le navigateur
**Corriger.** `httpOnly: true, secure: true, sameSite: 'lax', path: '/'`, préfixe `__Host-` si le cookie ne sert qu'à un hôte. Durée bornée, session révocable côté serveur. Un jeton en `localStorage` se lit par n'importe quel script de la page : préférer le cookie.
**Écarter.** Un cookie de préférence (thème, langue). Un cookie posé sans `secure` par un chemin qui ne tourne qu'en local, si les conditions qui le ferment en production sont prouvées. Un adaptateur qui recopie les cookies d'une bibliothèque d'authentification : vérifier les réglages de la bibliothèque.

## SES-02 · CSRF
Les actions serveur de Next.js comparent déjà `Origin` et `Host`. Les routes écrites à la main ne le font pas.
**Prouver.** Un GET écrit-il ? Les routes POST, PUT, PATCH, DELETE qui lisent le cookie de session vérifient-elles `Origin` ? Quel est le `SameSite` du cookie ?
**Corriger.** Écritures hors GET. Sur une route maison : refuser si `Origin` est présent et différent de l'origine du site. `SameSite=Lax` couvre le cas courant, pas un sous-domaine voisin compromis.
**Écarter.** Un GET qui ne fait que poser ou retirer un cookie de flux (retour OAuth, déconnexion par lien signé), une route appelée avec un jeton `Bearer` et non un cookie.

## UPL-01 · Fichier reçu
**Prouver.** Taille maximale, et à quel moment elle est vérifiée ? Le type vient-il de l'en-tête (que l'appelant écrit) ou des premiers octets ? Où est rangé le fichier, sous quel nom, et comment est-il resservi ?
**Corriger.** Borner avant de lire en mémoire. Vérifier la signature (`%PDF-`, octets PNG ou JPEG). Régénérer le nom (`randomUUID()`). Resservir avec `Content-Disposition: attachment` et `X-Content-Type-Options: nosniff`, ou depuis un autre domaine. Un SVG ou un HTML envoyé puis affiché en ligne est un XSS stocké.
**Écarter.** Un fichier qui n'est jamais resservi à un navigateur et dont la taille est bornée par la plateforme.

## CFG-01 · En-têtes de sécurité et CSP
**Prouver.** `scripts/entetes.py` sur le site en ligne : c'est la réponse réelle qui compte. Dans le code : où la CSP est-elle construite, et la production la reçoit-elle (un déploiement fait autrement peut la perdre) ?
**Corriger.** `script-src 'self' 'nonce-…' 'strict-dynamic'`, `object-src 'none'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'` ou `'self'`. `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `Strict-Transport-Security` de six mois au moins.
**Écarter.** `'unsafe-inline'` dans `style-src` est un durcissement, pas un écart. `'unsafe-eval'` limité au mode développement.

## CFG-02 · CORS
**Prouver.** `Access-Control-Allow-Origin: *` sur une réponse qui dépend de l'appelant ? Origine recopiée avec `Allow-Credentials: true` ?
**Corriger.** Liste fermée d'origines, comparée exactement. Sans besoin d'appel depuis un autre site : aucun en-tête CORS.
**Écarter.** `*` sur un document public par nature (métadonnées OAuth, flux, API publique sans cookie).

## CFG-03 · Secret envoyé au navigateur
Une variable `NEXT_PUBLIC_`, `VITE_` ou `EXPO_PUBLIC_` est copiée dans le code livré : tout visiteur la lit.
**Prouver.** Que donne la clé : lire, écrire, payer ? Est-elle faite pour être publique ?
**Corriger.** Renommer sans préfixe, appeler le service depuis le serveur, révoquer la clé exposée. Marquer les modules à secrets avec `import 'server-only'`.
**Écarter.** Clé publiable (Stripe `pk_`, clé anonyme Supabase protégée par la RLS, clé de site d'un captcha, clé de carte restreinte par domaine).

## ERR-01 · Erreur bavarde, journaux
**Corriger.** Dehors : un code et un message générique. Dedans : `console.error('[zone]', e)`. Jamais dans un journal : mot de passe, jeton, cookie, en-tête `Authorization`, corps de requête entier.
**Écarter.** Le message d'une erreur du domaine, écrite pour l'appelant (`if (e instanceof QuotaDepasse)`).

## ERR-02 · Contrôle qui laisse passer, porte de développement
**Prouver.** Dans chaque `catch` d'un contrôle : que se passe-t-il ensuite ? Pour chaque variable de contournement : quelles conditions la ferment en production, et sont-elles indépendantes de la variable elle-même ?
**Corriger.** Refuser par défaut. Une porte de développement se ferme par plusieurs conditions que la production ne peut pas remplir (hôte local, base locale, absence de la variable de plateforme), jamais par `NODE_ENV` seul : une prévisualisation est en `production` et un conteneur mal réglé en `development`.

## DEP-01 · Chaîne d'approvisionnement
En 2025 et 2026, les paquets piégés ont été retirés du registre en quelques heures. Une attente de quelques jours avant d'installer une version neuve en évite l'essentiel.
**Prouver.** Verrou suivi par git ? `npm ci` en intégration ? Un délai est-il réglé ? Des scripts d'installation tournent-ils ?
**Corriger.** npm : `min-release-age=7` dans `.npmrc`. pnpm : `minimumReleaseAge: 10080` (minutes) dans `pnpm-workspace.yaml`. Yarn : `npmMinimalAgeGate`. Bun : `minimumReleaseAge` dans `bunfig.toml`. Dependabot : `cooldown`. Renovate : `minimumReleaseAge`. Puis `npm audit --omit=dev` à chaque contrôle.
**Écarter.** `*` sur un paquet du même dépôt (workspace). Une mise à jour de sécurité urgente passe avant le délai : c'est l'exception à nommer.

## DEP-02 · GitHub Actions
**Prouver.** Pour chaque workflow : quel événement le lance, quel code il exécute, quels secrets il voit. Un workflow lancé sur `pull_request` exécute le code de la branche : reçoit-il un jeton d'écriture, ou un secret ?
**Corriger.** `pull_request` plutôt que `pull_request_target` ; si ce dernier est nécessaire, ne jamais récupérer ni lancer le code de la PR. `permissions: contents: read` en tête, élargi par job. Si un workflow sert à la fois aux PR et à la branche principale, deux jobs : lecture seule et sans secret pour les PR, écriture pour l'autre. Actions tierces épinglées par empreinte de commit complète. Un titre de PR, un nom de branche ou un message de commit passent par `env:`, jamais par `${{ }}` dans un `run`.
**Écarter.** Les actions `actions/*` et `github/*` suivies par étiquette : durcissement. Une PR venue d'un fork ne reçoit ni secret ni jeton d'écriture : le risque restant vient des comptes qui peuvent pousser une branche.

## OAU-01 · OAuth
**Prouver.** Côté client : `state` créé, rangé, puis comparé au retour ? PKCE `S256` ? `nonce` vérifié dans le jeton d'identité ? Côté serveur d'autorisation : adresse de retour comparée exactement à celle enregistrée ? Code à usage unique, court, lié au client et au défi PKCE ? Jeton de rafraîchissement tourné à chaque usage pour un client public ?
**Corriger.** Une bibliothèque tenue à jour (`openid-client`, `oauth4webapi`, `arctic`) plutôt qu'un flux écrit à la main. Comparaison `===` sur l'adresse de retour, schéma `https` ou boucle locale seulement.
**Écarter.** Un tableau d'adresses enregistrées interrogé par `includes` : c'est une comparaison exacte.

## IA-01 à IA-04 · Modèles, outils, MCP
Voir `references/ia-mcp.md`.

## Les règles et l'OWASP Top 10 de 2025

| OWASP 2025 | Règles |
|---|---|
| A01 Contrôle d'accès défaillant (SSRF compris) | BASE-01, BASE-03, ATK-12, INJ-04, INJ-05, INJ-06, SES-02, CFG-02 |
| A02 Mauvaise configuration | CFG-01, CFG-02, CFG-03, ATK-09, ATK-10 |
| A03 Chaîne d'approvisionnement | DEP-01, DEP-02 |
| A04 Défaillances cryptographiques | ATK-02, ATK-08, ATK-13, ATK-14, ATK-15, BASE-02 |
| A05 Injection | INJ-01, INJ-02, INJ-03, ATK-16, ATK-17, ATK-18, IA-01, IA-02 |
| A06 Conception non sûre | ATK-05, ATK-06, ATK-11, UPL-01, IA-04 |
| A07 Défaillances d'authentification | ATK-03, ATK-04, ATK-20, SES-01, OAU-01, IA-03 |
| A08 Intégrité du logiciel et des données | DEP-02, ATK-16, ATK-17 |
| A09 Journalisation et alerte | ERR-01 |
| A10 Mauvaise gestion des cas d'erreur | ERR-02, ATK-14 |

## Sources
- Next.js, mise à jour de sécurité de décembre 2026 : https://nextjs.org/blog/december-2026-security-release
- Supabase, vues et `security_invoker` : https://supabase.github.io/splinter/0010_security_definer_view
- Microsoft, ne pas autoriser sur l'email : https://learn.microsoft.com/entra/identity-platform/migrate-off-email-claim-authorization
- Okta, bcrypt et identifiants longs : https://trust.okta.com/security-advisories/okta-ad-ldap-delegated-authentication-username/
- Vercel, en-têtes de requête : https://vercel.com/docs/headers/request-headers
- OWASP Top 10 de 2025 : https://owasp.org/Top10/2025/
- OWASP, aide-mémoire (SSRF, CSRF, envoi de fichiers, redirections) : https://cheatsheetseries.owasp.org/
- Next.js, sécurité des données et des actions serveur : https://nextjs.org/docs/app/guides/data-security
- GitHub, usage sûr des Actions : https://docs.github.com/en/actions/reference/security/secure-use et https://docs.github.com/en/actions/reference/security/securely-using-pull_request_target
- MCP, sécurité de l'autorisation : https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/security-considerations
