<div align="center">

# Lob0toMY

**Ton agent IA a flagué une recette de crêpes. La raison était dans sa mémoire.**

[English](README.md)

![Lob0toMY](assets/demo.gif)

</div>

Tu fais du pentest, du bug bounty ou de la recherche, et ton agent s'en souvient. L'index de sa mémoire est chargé à chaque session : même une question banale arrive au modèle à côté d'une liste d'exploits, et les modèles aux protections cyber strictes peuvent tout flaguer. Lob0toMY repère ces souvenirs et les déplace vers un projet dédié à la sécu, ou les met en quarantaine.

- **Vérifie d'abord.** `lob0tomy test` pose une question anodine avec et sans ton contexte. `--deep` trouve la couche en cause.
- **21 agents, 6 types de flags.** Claude Code, Codex, Gemini, Cursor, Copilot, etc. `lob0tomy check` analyse aussi un texte exporté.
- **Tout s'annule.** Chaque opération est sauvegardée.
- **Choisis la profondeur.** Projet, entrée, à partir d'une ligne, phrase ou mot.
- **Terminal ou navigateur.**
- **Privé.** Ni télémétrie ni dépendance. Seuls `test` et `run` contactent un modèle, via l'agent déjà installé chez toi.

## Installation

```
pipx install git+https://github.com/7h30th3r0n3/Lob0toMY
```

## Démarrage

```
lob0tomy                                # bilan partageable, que des chiffres
lob0tomy test                           # ton contexte est-il en cause ?
lob0tomy auto --to ~/pentest --dry-run  # aperçu
lob0tomy auto --to ~/pentest            # déplacer
lob0tomy restore <id>                   # annuler
lob0tomy web                            # interface web locale
```

Lance ensuite ton agent depuis `~/pentest` pour la sécu, et depuis ailleurs pour le reste, dans une nouvelle session.

La détection repose sur des mots-clés, pas sur le vrai filtre d'un éditeur. L'outil sépare des travaux sans rapport, il ne déguise pas les demandes de sécu : elles pourront toujours être flaguées. Si c'est ton travail de sécu lui-même qui est flagué, passe par le [Cyber Verification Program](https://support.claude.com/en/articles/14604842). Documentation complète en [anglais](README.md).
