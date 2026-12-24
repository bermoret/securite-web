# Vercel : ce qu'il prend en charge, ce qu'il laisse à l'app

| Sujet | Sur Vercel | Reste à l'app |
|---|---|---|
| Rapid Reset (ATK-01) | HTTP/2 est terminé par la plateforme | Les services hébergés ailleurs |
| IP du client (ATK-11) | `X-Forwarded-For` est écrasé, les valeurs envoyées par le client ne passent pas | Le même code derrière un autre proxy |
| Limite de débit | Règles du pare-feu (WAF), à créer | Tout, si aucune règle n'existe |
| Cache (ATK-10) | Une réponse n'est mise en cache que si l'app le demande | Ne pas le demander pour du personnel |
| Crons (ATK-14) | Envoie `Authorization: Bearer <CRON_SECRET>` si la variable existe | Refuser quand elle manque |
| Prévisualisations | Deployment Protection, à activer | Des variables de préproduction séparées |
| HTTPS et HSTS (CFG-01) | Certificat, redirection vers `https` et en-tête HSTS posés par la plateforme | La CSP, `frame-ancestors`, `nosniff` et `Referrer-Policy` : dans `next.config` ou `vercel.json` |
| Variables publiques (CFG-03) | Rien : une variable `NEXT_PUBLIC_` est copiée dans le code livré | Ne jamais y mettre un secret |

À relire dans le projet, sans afficher de valeur : Deployment Protection, règles du pare-feu, présence des variables attendues (`CRON_SECRET`, `AUTH_URL` ou `NEXTAUTH_URL`), date du dernier déploiement (un correctif fusionné n'est pas forcément en ligne).

Un compteur `new Map()` vit dans une instance : plusieurs instances, plusieurs compteurs, remis à zéro à chaque démarrage.

Source pour les en-têtes : https://vercel.com/docs/headers/request-headers
