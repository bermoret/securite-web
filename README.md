# securite-web

Un skill pour Claude qui vérifie qu'une app web résiste à 20 attaques connues, à chaque page codée ou sur tous tes projets d'un coup.

Il part d'un constat : une app construite vite avec une IA marche, mais personne n'a regardé ce qui se passe quand on lui veut du mal. Et le trou le plus grave est souvent le plus bête : une route qui répond à tout le monde. D'où deux règles de base en plus des vingt attaques.

## Ce qu'il fait

- **Pendant qu'on code.** Dès qu'une page, une route, un formulaire ou une migration est écrite, il applique les règles qui la concernent, puis relit le fichier.
- **Sur des projets entiers.** Il inventorie les projets, repère les indices avec `fichier:ligne`, les relit un par un à la source, classe les écarts et livre un rapport privé.

Il lit du code. Il n'attaque rien, n'exécute pas le code contrôlé et n'envoie rien sur le réseau.

## Le référentiel

| Famille | Règles |
|---|---|
| Connexion et identité | bcrypt et ses 72 octets, SAML forgé, email Microsoft usurpé, 2FA forcée par alias GraphQL, code 2FA rejoué, JWT et confusion d'algorithme, identifiant cloné en Unicode |
| Secrets et chiffrement | jeton tiré de `Math.random`, comparaison devinée par le temps, padding oracle |
| Réseau et disponibilité | Rapid Reset, request smuggling, cache empoisonné, limite de débit contournée, regex qui bloque |
| Données et exécution | RLS contournée par une vue, pollution de prototype, injection de gabarit, XXE, WebSocket détourné |
| Portes ouvertes | route sans contrôle d'accès, secret écrit dans le code |

Le détail est dans [`SKILL.md`](SKILL.md) et [`references/regles.md`](references/regles.md).

## Contenu

```
SKILL.md                  les deux modes, le référentiel, le format du rapport
references/regles.md      prouver, corriger, écarter, règle par règle
references/vercel.md      ce que Vercel prend en charge, ce qu'il laisse à l'app
references/hook.md        le déclenchement garanti dans Claude Code
scripts/controle.py       relevé des indices dans un ou plusieurs dossiers
scripts/hook.py           contrôle du fichier qui vient d'être écrit
tests/test_controle.py    un exemple vulnérable et un exemple sûr par règle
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
python3 -m unittest discover tests
```

Il classe ce qu'il trouve : **sûr** (quasi certain), **à confirmer** (à relire à la source), **absence** (une protection attendue n'apparaît nulle part). Il masque les clés dans ses extraits. `--strict` sort en erreur s'il reste un indice sûr.

## Limites

Des motifs trouvent des indices, pas des verdicts. Le script ne voit ni un droit mal vérifié, ni un réglage en ligne. Les versions plancher datent du 23.12.2026 : `npm audit` fait foi. Il ne remplace pas un audit de sécurité ni un test d'intrusion.

Il complète [de-vibe](https://github.com/bermoret/de-vibe), dont la famille Sécurité couvre les bases.

## Licence

MIT, voir [`LICENSE`](LICENSE).
