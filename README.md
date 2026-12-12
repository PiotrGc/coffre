# coffre

Un coffre de secrets en ligne de commande, écrit en Rust, pour mon homelab. Il garde les mots de passe de
mes services chiffrés sur le disque (Argon2id + XChaCha20-Poly1305, crates RustCrypto), et ne les sort en
clair qu'en mémoire (un tmpfs) au démarrage du homelab.

**État : V0.3.** Le coffre est chiffré, se gère en ligne de commande, et `deverrouiller` dépose les
secrets dans un tmpfs pour Docker Compose. Un test lit la mémoire du processus pour prouver qu'aucun secret
ni mot de passe n'y reste. Ne pas utiliser pour de vrais secrets avant la V1.0.

## Commandes
```sh
export COFFRE_FICHIER=/chemin/absolu/coffre.chiffre   # obligatoire, pas de chemin par défaut
coffre init                          # crée un coffre vide (mot de passe maître demandé deux fois)
coffre ajouter <nom> [--remplacer]   # enregistre une valeur tapée sans écho
coffre generer <nom> [--remplacer]   # 32 octets au hasard, en 64 caractères hexadécimaux, jamais affichés
coffre lister                        # les noms, triés (jamais les valeurs)
coffre supprimer <nom>
coffre changer-mot-de-passe          # nouveau mot de passe, nouveau sel, réglages Argon2 actuels
coffre importer <dossier>            # migration : un secret par fichier, contenu repris octet pour octet,
                                     # tout ou rien ; les fichiers d'origine ne sont pas touchés
coffre deverrouiller                 # dépose chaque secret dans $XDG_RUNTIME_DIR/coffre/<nom> (tmpfs)
coffre verrouiller                   # efface ce dossier (zéros puis suppression), sans mot de passe
coffre aide
```
`deverrouiller` : dossier en `700`, un fichier en `644` par secret (Docker Compose les monte dans les
conteneurs, lus en `nobody`), contenu exact sans retour à la ligne ajouté ; refuse tout dossier qui n'est
pas sur un tmpfs (jamais un secret en clair sur le disque) ; un secret retiré du coffre disparaît au
`deverrouiller` suivant.
Noms : `[a-z0-9_]`, 1 à 64 caractères. Codes de sortie : 0 succès, 1 erreur d'usage (l'aide s'affiche),
2 toute autre erreur (`coffre : <raison>` sur stderr, jamais une valeur ni un mot de passe).
Au démarrage, `coffre` se rend « non vidable » (`prctl(PR_SET_DUMPABLE, 0)`) : pas de fichier core, et sa
mémoire est fermée aux autres programmes du compte.

| Variable | Rôle |
|---|---|
| `COFFRE_FICHIER` | chemin absolu du coffre (obligatoire) |
| `XDG_RUNTIME_DIR` | posée par systemd à la connexion (`/run/user/1000`) : `deverrouiller` et `verrouiller` utilisent `$XDG_RUNTIME_DIR/coffre` |
| `COFFRE_PARAMETRES_ESSAI` | TESTS, build de développement seulement : Argon2 au minimum (64 MiB) pour `init` et `changer-mot-de-passe`. Absente du binaire `--release` (vérifié par `scripts/verifier.sh`) |
| `COFFRE_ESSAI_ARRET_AVANT_REMPLACEMENT` | TESTS, build de développement seulement : le processus s'arrête net avant de remplacer le coffre (preuve de l'atomicité) |

Option `--mot-de-passe-stdin` (tests) : chaque saisie est lue sur l'entrée standard, une ligne par
question, dans l'ordre des questions.

Installer (binaire optimisé, sans les crochets de test) : `scripts/conteneur.sh cargo build --release`,
puis copier `target/release/coffre` dans le `PATH`.

## Développer
Rust ne tourne pas sur l'hôte : tout passe par un conteneur, construit depuis l'image officielle `rust`
épinglée par digest (`outils.Dockerfile` : `rust:1.100.1@sha256:df62ac79…f7a2`, plus clippy et rustfmt).

```sh
scripts/verifier.sh                                  # format, clippy (-D warnings), tests, binaire release
scripts/conteneur.sh python3 -I scripts/mutations.py # tests de mutation
scripts/conteneur.sh python3 -I scripts/test-memoire.py  # la mémoire après deverrouiller (V0.3)
scripts/conteneur.sh cargo test nom                  # n'importe quelle commande, dans le conteneur
```

Le test de mémoire construit à part (`target/memoire`) un binaire avec la feature Cargo
`point-de-controle` : sans `PR_SET_DUMPABLE`, et `deverrouiller` s'y arrête lui-même (SIGSTOP) une fois
les secrets déposés et toutes les valeurs en clair libérées. Le script lit alors `/proc/<pid>/mem` et
cherche le secret et le mot de passe (saisis par l'entrée standard, puis au terminal). Cette feature n'est
jamais dans le binaire installé ; ne jamais lancer `cargo test` avec elle.

## Format du fichier (version 1)
En-tête en clair de 59 octets, authentifié comme données associées du chiffrement :

| Octets | Contenu |
|---|---|
| 0..6 | signature `COFFRE` |
| 6 | version (1) |
| 7..19 | Argon2id : mémoire en KiB, passes, parallélisme (3 × u32 petit-boutiste) |
| 19..35 | sel (16 octets) |
| 35..59 | nonce XChaCha20-Poly1305 (24 octets) |

Puis le contenu chiffré : pour chaque secret, trié par nom, `longueur du nom (u8) | nom | longueur de la
valeur (u32 petit-boutiste) | valeur`. Noms : `[a-z0-9_]`, 1 à 64 caractères. Valeurs : 1 octet à 64 KiB.
