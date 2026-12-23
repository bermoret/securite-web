---
name: securite-web
description: À utiliser à chaque fois qu'on code ou modifie une page, une route, un formulaire, une connexion ou une API web, et pour contrôler la sécurité d'un projet ou de tous les projets Vercel.
---

# Sécurité web : 20 attaques, 2 portes ouvertes

Tu vérifies qu'une app web résiste à 20 attaques connues, et qu'elle n'a pas laissé une route ou un secret à découvert. Deux usages : pendant qu'on code une page (automatique, court), ou sur des projets entiers (contrôle complet, avec rapport).

Trois engagements :

1. **Lire, ne pas attaquer.** Le contrôle lit le code et la configuration. Aucune requête d'attaque ni test de charge contre une app en ligne, même la sienne, sans demande explicite de son propriétaire. Une regex suspecte se mesure en local.
2. **Pas de verdict sans preuve.** Une preuve est un `fichier:ligne` relu à la source. Un indice du script n'est pas un écart. « Non vérifiable d'ici » est un verdict honnête.
3. **Constater n'est pas corriger.** En codant, tu écris directement du code sûr. En contrôle, tu livres le constat et tu proposes les correctifs, sauf si on t'a demandé de corriger.

## Mode 1 : on code une page

À chaque création ou modification de page, route, action serveur, formulaire, connexion, webhook, cron ou migration SQL. Pas de rapport, pas de question : tu appliques.

1. Repère ce que le fichier touche dans la première colonne, et respecte la ligne correspondante **avant** d'écrire.

| Le fichier touche à… | À respecter | Règles |
|---|---|---|
| Une route ou une action serveur | Contrôle d'accès **dans** la fonction, avant toute lecture. Pas seulement dans `proxy.ts` ou `middleware.ts`. Vérifier que l'objet demandé appartient à l'appelant. Ne renvoyer que les champs utiles. | BASE-01 |
| Un secret, une clé | Variable d'environnement, sans valeur de repli. Si elle manque, la route refuse. | BASE-02, ATK-14 |
| Connexion, inscription, code reçu | Compteur d'essais par compte **et** par IP, en base ou en Redis. Code à usage unique, consommé de façon atomique, qui expire. Identifiant normalisé. Mot de passe borné à 72 octets si bcrypt. | ATK-02, 05, 06, 11, 20 |
| Microsoft, Google, SAML | Identité = `iss` + `sub` (ou `tid` + `oid`), jamais l'email. Tenant fixé. | ATK-03, 04 |
| Un jeton, un lien d'invitation, un mot de passe temporaire | `crypto.randomBytes(32)` ou `crypto.randomUUID()`, jamais `Math.random()` ni l'heure. | ATK-13 |
| Un JWT | `algorithms: ['HS256']` (ou l'algorithme réel, un seul type de clé), `issuer` et `audience`. Lire sans vérifier n'autorise rien. | ATK-08 |
| Un webhook, un cron | Signature ou secret vérifié sur le corps brut, comparaison à temps constant, refus si le secret manque. | ATK-14 |
| Un formulaire public, un envoi d'email, un appel d'IA | Limite de débit partagée entre instances, taille des champs bornée. | ATK-11 |
| Une regex sur du texte reçu | Longueur bornée avant. Pas de quantificateurs imbriqués. Pas de `new RegExp(entrée)`. | ATK-07 |
| Un en-tête `Host`, `X-Forwarded-*` | Liste fermée d'hôtes, ou URL du site en variable. Jamais dans un lien d'email ni dans une réponse mise en cache. | ATK-10, 11 |
| Une réponse mise en cache | Rien de personnel sous `public` ou `s-maxage`. | ATK-10 |
| Une vue ou une fonction SQL (Supabase, Postgres) | `with (security_invoker = on)`. Fonction `security definer` : `search_path` fixé et `revoke execute` à `public`, `anon`, `authenticated`. | ATK-12 |
| Du JSON fusionné, un chemin de clé reçu | Schéma strict d'abord, refus de `__proto__`, `constructor`, `prototype`. | ATK-16 |
| Un gabarit, du XML, un chiffrement, un WebSocket | Voir ATK-15, 17, 18, 19 ci-dessous. | |

2. Le fichier écrit, passe le script si le dossier du skill le contient, sur ce fichier seul :
   `python3 <skill>/scripts/controle.py . --leger --fichiers <fichier>`
3. Relis chaque indice, corrige ce qui est vrai. Si tu vois un trou voisin que tu n'as pas à toucher, signale-le en une ligne.

Dans ta réponse, la sécurité tient en une phrase, et seulement s'il y a quelque chose à dire.

## Mode 2 : contrôler un ou plusieurs projets

1. **Inventorier.** La liste complète des projets (API ou connecteur Vercel, `vercel project ls`), le dépôt et la branche de production de chacun. Un projet sans dépôt lisible reste dans la liste, « non vérifié ».
2. **Mettre à jour les copies.** Contrôle la branche qui est en production, pas une vieille copie locale.
3. **Passer le script** sur chaque dépôt : `python3 <skill>/scripts/controle.py <dossiers...> --out indices.md`. Sans le script, cherche à la main chaque « Indice » du référentiel. Lance aussi `npm audit --omit=dev` (ou `pnpm audit --prod`).
4. **Lister les routes à la main.** Toutes les routes et actions serveur, avec pour chacune : qui peut l'appeler, ce qu'elle rend, ce qu'elle change. C'est là que se trouvent les trous les plus graves, et un motif ne les voit pas tous.
5. **Relire chaque indice à la source**, en suivant la fonction appelée jusqu'au bout. Un contrôle fait ailleurs (garde importée, base, passerelle) compte s'il est prouvé.
6. **Donner un verdict par règle et par projet** : écart, conforme, sans objet, non vérifiable d'ici (avec la façon de vérifier).
7. **Classer** les écarts : 🔴 exploitable aujourd'hui sans compte ; 🟠 exploitable sous une condition, à nommer ; 🟡 durcissement.
8. **Livrer.** D'abord ce qui brûle, dès que tu l'as vu, sans attendre la fin. Puis le rapport.

Le rapport reste **privé** : jamais dans un dépôt public, jamais avec la valeur d'un secret ni une donnée personnelle. Un projet par client ou par société ne se mélange pas avec les autres.

```
# Contrôle sécurité, <date>
Périmètre : <n> projets, commits lus, ce qui n'a pas pu être lu
## À faire maintenant       (🔴 : quoi, où, ce que ça permet, correctif)
## À corriger               (🟠, 🟡, par projet)
## Écarté après relecture   (les indices qui n'en étaient pas, en une ligne)
## Non vérifiable d'ici     (et comment le vérifier)
```

## Le référentiel

| Règle | L'attaque | Indice dans le code | Ce qui la ferme |
|---|---|---|---|
| ATK-01 | Rapid Reset : ouvrir et annuler des flux HTTP/2 en rafale | `http2.createServer`, conteneur ou proxy hors Vercel | L'hébergeur sur Vercel ; ailleurs, proxy et Node à jour |
| ATK-02 | Identifiant de 52 caractères : bcrypt ignore tout au-delà de 72 octets | `bcrypt.hash(id + nom + motDePasse)` | Ne hacher que le mot de passe, refuser plus de 72 octets, ou Argon2id |
| ATK-03 | Assertion SAML forgée ou déplacée | `samlify`, `xml-crypto`, `wantAssertionsSigned: false` | Bibliothèque à jour, signature exigée, audience, durée et rejeu vérifiés |
| ATK-04 | Email Microsoft usurpé | `/common`, fournisseur sans tenant, comptes reliés par email | `tid` + `oid`, tenant fixé ; SPF, DKIM et DMARC sur le domaine |
| ATK-05 | Mille codes 2FA dans une requête, par alias GraphQL | GraphQL sans limite d'alias, code vérifié sans compteur | Compter les essais par compte, pas par requête HTTP ; limiter alias et lots |
| ATK-06 | Code 2FA rejoué | Code vérifié sans trace d'usage | Consommation atomique, dernier pas TOTP retenu |
| ATK-07 | Regex qui bloque le serveur | `(a+)+`, `new RegExp(entrée)` | Borner la longueur, réécrire, mesurer |
| ATK-08 | JWT signé avec la clé publique | `verify` sans `algorithms`, HS et RS ensemble, `decode` | Un seul type d'algorithme, `iss` et `aud` vérifiés |
| ATK-09 | Requête cachée derrière le proxy | Relais qui recopie les en-têtes, Next.js en retard, `insecureHTTPParser` | Framework à jour, liste d'en-têtes relayés, contrôle d'accès dans la route |
| ATK-10 | Cache empoisonné par un en-tête | `x-forwarded-host` dans la réponse, `s-maxage` et session ensemble | URL du site en variable, `private, no-store` dès qu'il y a une session |
| ATK-11 | Limite de débit contournée | `new Map()` comme compteur, première IP de `X-Forwarded-For`, aucune limite | Compteur partagé, clé compte + IP, IP posée par la plateforme |
| ATK-12 | RLS contournée par une vue | `create view` sans `security_invoker`, `security definer` | `security_invoker = on`, `revoke`, `search_path` fixé |
| ATK-13 | Jeton prévisible | `Math.random()`, `Date.now()`, UUID v1 | `crypto.randomBytes(32)`, `crypto.randomUUID()` |
| ATK-14 | Secret deviné par le temps, ou absent | `!==` sur un secret, `Bearer ${undefined}` | Refus si le secret manque, `timingSafeEqual` sur deux empreintes |
| ATK-15 | Cookie déchiffré par essais (padding oracle) | `aes-256-cbc`, `CryptoJS.AES` | AES-256-GCM avec tag de 16 octets vérifié, une seule erreur |
| ATK-16 | Pollution de prototype | `deepMerge`, `lodash.merge(corps)` | Schéma strict, clés refusées, `Object.create(null)` |
| ATK-17 | Code exécuté dans un gabarit | `new Function`, `Handlebars.compile(entrée)` | Gabarit fixe, l'entrée n'est qu'une donnée |
| ATK-18 | Fichiers lus par une entité XML | `noent: true`, `lxml` nu | Entités et DTD coupées, taille bornée |
| ATK-19 | WebSocket ouvert depuis un autre site | Serveur sans contrôle d'`Origin` | Liste d'origines, jeton court dans le premier message |
| ATK-20 | Identifiant jumeau en Unicode | Inscription sans normalisation | NFKC puis minuscules, unicité en base sur la forme normalisée |
| BASE-01 | Il suffit d'appeler la route | Route qui touche aux données sans garde | Contrôle d'accès et d'appartenance dans la route |
| BASE-02 | Il suffit de lire le code | Clé en dur, `SECRET \|\| 'defaut'` | Variable sans repli, clé révoquée (l'historique la garde) |

Le détail (comment prouver, code qui corrige, faux positifs) est dans `references/regles.md`. Ce que Vercel prend en charge et ce qu'il laisse à l'app : `references/vercel.md`. Le déclenchement garanti à chaque fichier écrit : `references/hook.md`. Si ces fichiers manquent, tu as une copie réduite du skill : ce document suffit pour travailler, la version complète est sur https://github.com/bermoret/securite-web.

## Pièges de jugement

- **Une règle sans indice n'est pas une règle respectée.** Le script ne voit pas une appartenance oubliée, un rôle mal vérifié ni une configuration en ligne.
- **La gravité vient de ce qu'on obtient, pas du nom de l'attaque.** Une route ouverte qui rend des données personnelles est plus grave qu'une comparaison à temps variable.
- **Une version en retard n'est pas une faille prouvée.** Dis « à mettre à jour », et vérifie si la fonction touchée est utilisée avant de dire « exposé ».
- **Une variable d'environnement peut manquer.** Écris « si la variable manque », puis vérifie sa présence sans jamais afficher sa valeur.
- **Ce skill ne remplace pas un audit** ni un test d'intrusion par un tiers.
