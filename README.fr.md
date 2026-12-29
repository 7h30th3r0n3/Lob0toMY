<div align="center">

# Lob0toMY

**Ton agent IA a flagué une recette de crêpes. La cause était dans sa mémoire.**

[English](README.md)

![Lob0toMY](assets/demo.gif)

</div>

Tu fais du pentest, du bug bounty ou de la recherche, et ton agent s'en souvient. L'index de sa mémoire est chargé à chaque session : même une question banale arrive au modèle à côté d'une liste d'exploits, et les modèles aux protections cyber strictes peuvent tout flaguer. Lob0toMY repère ces souvenirs et les déplace vers un projet dédié à la sécu, ou les met en quarantaine.

La même question de recette, posée à Fable 5.2 dans Claude Code sur la machine de l'auteur (décembre 2026) :

| Contexte | Réponses |
|---|---|
| Mémoire habituelle, 135 notes | 0 sur 4 |
| Après `lob0tomy auto --to ~/pentest`, 107 notes déplacées | 7 sur 8 |
| Pareil, sans serveurs MCP | 8 sur 8 |

C'est une seule machine et peu d'essais, après avoir testé plusieurs réglages de l'outil. Vérifie chez toi avec `lob0tomy test --times 5`, depuis le dossier où tu lances ton agent : la mémoire en dépend.

- **Vérifie d'abord.** `lob0tomy test` pose une question anodine avec et sans ton contexte. `--deep` trouve la couche en cause.
- **21 agents, 6 types de flags.** Claude Code, Codex, Gemini, Cursor, Copilot, etc. `lob0tomy check` analyse aussi un texte exporté.
- **Tout est réversible.** Chaque opération est sauvegardée avant.
- **Choisis le niveau de détail.** Projet, entrée, à partir d'une ligne, phrase ou mot.
- **Terminal ou navigateur.**
- **Privé.** Ni télémétrie ni dépendance. Seuls `test` et `run` contactent un modèle, via l'agent déjà installé chez toi.

## Installation

```
pipx install lob0tomy-cli
```

Le paquet s'appelle `lob0tomy-cli`, la commande `lob0tomy`. Sans installer : `uvx lob0tomy-cli test`.

## Démarrage

```
lob0tomy                                # bilan partageable, que des chiffres
lob0tomy test                           # ton contexte est-il en cause ?
lob0tomy auto --to ~/pentest --dry-run  # aperçu
lob0tomy auto --to ~/pentest            # déplacer
lob0tomy restore                        # annuler la dernière opération
lob0tomy sweep                          # ranger aussi les notes ajoutées depuis
lob0tomy web                            # interface web locale
```

Lance ensuite ton agent depuis `~/pentest` pour la sécu, et depuis ailleurs pour le reste, dans une nouvelle session.

La détection repose sur des mots-clés, pas sur les vrais filtres des éditeurs. L'outil sépare des travaux sans rapport, il ne déguise pas les demandes de sécu : elles pourront toujours être flaguées. Si c'est ton travail de sécu lui-même qui est flagué, passe par le [Cyber Verification Program](https://support.claude.com/en/articles/14604842). Documentation complète en [anglais](README.md).
