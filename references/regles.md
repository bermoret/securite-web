# Règle par règle : prouver, corriger, écarter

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

## Sources
- Next.js, mise à jour de sécurité de décembre 2026 : https://nextjs.org/blog/december-2026-security-release
- Supabase, vues et `security_invoker` : https://supabase.github.io/splinter/0010_security_definer_view
- Microsoft, ne pas autoriser sur l'email : https://learn.microsoft.com/entra/identity-platform/migrate-off-email-claim-authorization
- Okta, bcrypt et identifiants longs : https://trust.okta.com/security-advisories/okta-ad-ldap-delegated-authentication-username/
- Vercel, en-têtes de requête : https://vercel.com/docs/headers/request-headers
