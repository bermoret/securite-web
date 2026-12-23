# securite-web

Un skill pour Claude qui vérifie qu'une app web résiste à 20 attaques connues, aux failles classiques du web et à celles des apps à IA, à chaque page codée ou sur tous tes projets d'un coup.

Il part d'un constat : une app construite vite avec une IA marche, mais personne n'a regardé ce qui se passe quand on lui veut du mal. Et le trou le plus grave est souvent le plus bête : une route qui répond à tout le monde. D'où trois règles de base en plus des vingt attaques, puis les classiques (injection, session, fichiers, configuration, dépendances) et ce qu'une app qui appelle un modèle ou expose un serveur MCP ajoute.

## Ce qu'il fait

- **Pendant qu'on code.** Dès qu'une page, une route, un formulaire ou une migration est écrite, il applique les règles qui la concernent, puis relit le fichier.
- **Sur des projets entiers.** Il inventorie les projets, repère les indices avec `fichier:ligne`, les relit un par un à la source, classe les écarts et livre un rapport privé.

Il lit du code. Il n'attaque rien et n'exécute pas le code contrôlé. Le seul appel réseau est celui de `entetes.py`, quand on le lance : une requête GET sur l'adresse donnée, comme un navigateur.

## Le référentiel

| Famille | Règles |
|---|---|
| Connexion et identité | bcrypt et ses 72 octets, SAML forgé, email Microsoft usurpé, 2FA forcée par alias GraphQL, code 2FA rejoué, JWT et confusion d'algorithme, identifiant cloné en Unicode |
| Secrets et chiffrement | jeton tiré de `Math.random`, comparaison devinée par le temps, padding oracle |
| Réseau et disponibilité | Rapid Reset, request smuggling, cache empoisonné, limite de débit contournée, regex qui bloque |
| Données et exécution | RLS contournée par une vue, pollution de prototype, injection de gabarit, XXE, WebSocket détourné |
| Portes ouvertes | route ou action serveur sans contrôle d'accès, secret écrit dans le code, champs reçus écrits tels quels |
| Injection | SQL, XSS, commande système, chemin de fichier, SSRF, redirection ouverte |
| Session et fichiers | cookie de session, CSRF, fichier reçu |
| Configuration | en-têtes et CSP, CORS, secret envoyé au navigateur, erreur bavarde, contrôle qui laisse passer |
| Dépendances | paquets (verrou, délai avant une version neuve), GitHub Actions |
| OAuth, IA et MCP | `state`, PKCE et adresse de retour ; injection de prompt, sortie du modèle, serveur MCP, appels sans plafond |

44 règles en tout. Le détail est dans [`SKILL.md`](SKILL.md), [`references/regles.md`](references/regles.md) et [`references/ia-mcp.md`](references/ia-mcp.md).

## Contenu

```
SKILL.md                  les deux modes, le référentiel, le format du rapport
references/regles.md      prouver, corriger, écarter, règle par règle
references/ia-mcp.md      apps à IA et serveurs MCP : la question à poser, les exigences
references/vercel.md      ce que Vercel prend en charge, ce qu'il laisse à l'app
references/hook.md        le déclenchement garanti dans Claude Code
scripts/controle.py       relevé des indices dans un ou plusieurs dossiers
scripts/entetes.py        en-têtes de sécurité renvoyés par un site, en une requête GET
scripts/hook.py           contrôle du fichier qui vient d'être écrit
tests/test_controle.py    un exemple vulnérable et un exemple sûr par règle
evals/evals.json          scénarios d'usage du skill
```

## Installation

**Claude Code** : clone le dépôt dans ton dossier de skills.

```bash
git clone https://github.com/bermoret/securite-web ~/.claude/skills/securite-web
```

Pour qu'il passe à coup sûr après chaque fichier écrit, ajoute le hook décrit dans [`references/hook.md`](references/hook.md).

**Claude (application)** : zippe le dossier et ajoute-le comme skill.

## Utilisation

En codant, rien à demander. Pour un contrôle :

- « Contrôle la sécurité de ce projet. »
- « Passe tous mes projets Vercel sur les 20 attaques, juste le rapport. »
- « Est-ce que cette route est ouverte ? »

Le script s'utilise aussi seul. Python 3.9 ou plus, aucune dépendance.

```bash
python3 scripts/controle.py ./mon-app ./autre-app --out indices.md
python3 scripts/controle.py ./mon-app --regle ATK-12,BASE-01 --strict
python3 scripts/controle.py ./mon-app --leger --fichiers app/api/contact/route.ts
python3 scripts/controle.py --liste-regles
python3 scripts/entetes.py https://exemple.ch --strict
python3 -m unittest discover tests
```

Il classe ce qu'il trouve : **sûr** (quasi certain), **à confirmer** (à relire à la source), **absence** (une protection attendue n'apparaît nulle part). Il masque les clés dans ses extraits. `--strict` sort en erreur s'il reste un indice sûr.

## Limites

Des motifs trouvent des indices, pas des verdicts. Le script ne voit ni un droit mal vérifié, ni un réglage en ligne, ni le chemin d'un texte hostile à travers un agent. Les versions plancher datent du 23.12.2026 : `npm audit` fait foi. Il ne remplace pas un audit de sécurité ni un test d'intrusion.

Il complète [de-vibe](https://github.com/bermoret/de-vibe), dont la famille Sécurité couvre les bases.

## Licence

MIT, voir [`LICENSE`](LICENSE).
