# Déclenchement garanti dans Claude Code

La description du skill suffit en général à le déclencher quand on code une page. Un hook le garantit : Claude Code le lance après chaque fichier écrit, sans dépendre du jugement du modèle.

Dans `~/.claude/settings.json` (tous les projets) ou `.claude/settings.json` (un seul), en fusionnant avec les hooks déjà présents :

```json
{
  "hooks": {
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          { "type": "command", "command": "python3 ~/.claude/skills/securite-web/scripts/hook.py", "timeout": 10 }
        ]
      }
    ]
  }
}
```

Ce qu'il fait :

- il lit le seul fichier qui vient d'être écrit (JS, TS, Python, SQL), jamais tout le projet ;
- au premier fichier web de la session, il rappelle que le skill s'applique ;
- ensuite il ne parle que s'il trouve un indice, avec la ligne et la règle ;
- il ne bloque jamais, n'exécute pas le code et n'envoie rien sur le réseau.

Pour l'enlever, retire le bloc.
