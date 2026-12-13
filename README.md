# coffre

Un coffre de secrets en ligne de commande, écrit en Rust, pour mon homelab. Il garde les mots de passe de
mes services chiffrés sur le disque (Argon2id + XChaCha20-Poly1305, crates RustCrypto), et ne les sort en
clair qu'en mémoire (un tmpfs) au démarrage du homelab.

**État : V0.4.** Le coffre est chiffré, se gère en ligne de commande, et `deverrouiller` dépose les
secrets dans un tmpfs pour Docker Compose. Un test lit la mémoire du processus pour prouver qu'aucun secret
ni mot de passe n'y reste. `scripts/installer.sh` installe le binaire depuis le dernier commit. Ne pas
utiliser pour de vrais secrets avant la V1.0.

## Commandes
```sh
export COFFRE_FICHIER=/chemin/absolu/coffre.chiffre   # obligatoire, pas de chemin par défaut
coffre init                          # crée un coffre vide (mot de passe maître : 12 caractères au moins, demandé deux fois)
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
pas sur un tmpfs, le dossier lui-même compris (jamais un secret en clair sur le disque) ; un secret retiré
du coffre disparaît au `deverrouiller` suivant ; l'ancienne valeur d'un secret remplacé est écrasée de
zéros ; si l'écriture échoue en route, tout le dossier est effacé (jamais à moitié rempli). Avertit (sans
refuser) si un swap autre que zram est actif.
`verrouiller` ne s'arrête jamais au premier problème : chaque entrée est retirée selon son genre (y
compris les dossiers vides que Docker crée à la place d'un secret absent), et la première erreur est
annoncée à la fin.
Deux commandes en même temps : celle qui écrit en second refuse (« le coffre a changé pendant la
commande : recommence ») au lieu d'écraser la première.
`importer` rappelle à la fin que les fichiers d'origine sont toujours en clair : à supprimer après
vérification, et leurs mots de passe à changer (voir plus bas).
Noms : `[a-z0-9_]`, 1 à 64 caractères. Codes de sortie : 0 succès, 1 erreur d'usage (l'aide s'affiche),
2 toute autre erreur (`coffre : <raison>` sur stderr, jamais une valeur ni un mot de passe).
Au démarrage, `coffre` se rend « non vidable » (`prctl(PR_SET_DUMPABLE, 0)`) : pas de fichier core, et sa
mémoire est fermée aux autres programmes du compte.

| Variable | Rôle |
|---|---|
| `COFFRE_FICHIER` | chemin absolu du coffre (obligatoire) |
| `XDG_RUNTIME_DIR` | posée par systemd à la connexion (`/run/user/1000`) : `deverrouiller` et `verrouiller` utilisent `$XDG_RUNTIME_DIR/coffre` |
| `COFFRE_PARAMETRES_ESSAI` | TESTS, build de développement seulement : Argon2 au minimum (64 MiB) pour `init` et `changer-mot-de-passe`, avec un avertissement sur stderr. Absente du binaire `--release` (vérifié par `scripts/verifier.sh`) |
| `COFFRE_ESSAI_ARRET_AVANT_REMPLACEMENT` | TESTS, build de développement seulement : le processus s'arrête net avant de remplacer le coffre (preuve de l'atomicité) |
| `COFFRE_ESSAI_ECHEC_DEPOT` | TESTS, build de développement seulement : `deverrouiller` échoue en écrivant le secret de ce nom (preuve que le dossier est alors effacé) |

Option `--mot-de-passe-stdin` (tests) : chaque saisie est lue sur l'entrée standard, une ligne par
question, dans l'ordre des questions.

## Installer : `scripts/installer.sh`
```sh
scripts/installer.sh        # installe ~/.local/bin/coffre, construit depuis le dernier commit
scripts/test-installer.sh   # ses tests, dans un clone jetable (n'installe rien dans ~/.local/bin)
```
Le script refuse un dossier de travail modifié (`git status --porcelain` non vide), extrait le dernier
commit (`git archive HEAD`) dans un dossier temporaire neuf (effacé à la fin, même après une erreur), le
construit en `--release` dans le conteneur, contrôle le binaire (aucun crochet de test, ni la feature
`point-de-controle` ; `coffre aide` doit tourner sur l'hôte), l'installe d'un coup (copie à côté puis
`mv`), et affiche le commit et l'empreinte `sha256sum` du binaire installé.
Pourquoi le commit et jamais le dossier de travail : `scripts/mutations.py` et `test-memoire.py` modifient
`src/` en place ; une mutation interrompue (coupure, `docker kill`) pourrait y laisser un `crypto.rs`
affaibli. `COFFRE_DESTINATION` change le dossier d'installation (les tests s'en servent).

Les crochets de test (`COFFRE_PARAMETRES_ESSAI`, `COFFRE_ESSAI_*`) n'existent que dans le build de
développement (`cargo build` sans `--release`, `target/debug/`) : un binaire de développement installé
accepterait un coffre neuf avec Argon2 au minimum, et pourrait être arrêté en pleine écriture. Ne jamais
installer `target/debug/coffre`, ni un binaire construit avec la feature `point-de-controle` (le build
`--release` avec elle est refusé à la compilation).

## Ce que le coffre ne protège pas
- **Un logiciel malveillant sous ton compte, ou root.** Il peut lire ce que tu tapes, lire
  `$XDG_RUNTIME_DIR/coffre/` après `deverrouiller`, ou remplacer le binaire `coffre`. `PR_SET_DUMPABLE`
  ferme la mémoire du processus aux autres programmes du compte, pas à root.
- **Un swap non chiffré sur disque.** Le noyau peut écrire sur ce disque des pages du tmpfs et de la
  mémoire de `coffre` (des secrets en clair), qui y restent après l'arrêt. `deverrouiller` affiche un
  AVERTISSEMENT si un swap autre que zram est actif (`/proc/swaps`) ; zram, lui, reste en mémoire.
- **Le retour en arrière.** Quelqu'un qui a accès à une ancienne sauvegarde du coffre peut la remettre à
  la place de l'actuelle : elle s'ouvre avec le mot de passe de l'époque, et rien ne la distingue d'un
  coffre à jour (pas de compteur de version). Un secret supprimé ou changé revient alors.
- **Un conteneur déjà lancé, après un changement de secret.** Il garde l'ancien fichier monté tant qu'il
  n'est pas redémarré ; comme l'ancienne valeur est écrasée de zéros au remplacement, il y lira des
  zéros. Redémarrer les conteneurs concernés après `deverrouiller`.
- **Un `fsync` du dossier qui échoue après un remplacement réussi.** Le nouveau coffre est déjà en
  place, mais la commande annonce une erreur : relancer `coffre lister` pour voir l'état réel.
- **Deux commandes exactement en même temps.** Le refus « le coffre a changé » relit le fichier juste
  avant de l'écrire ; il reste une fenêtre de quelques microsecondes (pas de verrou sur le fichier).
- **Les fichiers d'origine d'`importer`.** Ils restent en clair sur le disque (et dans ses sauvegardes) :
  les supprimer après vérification ne suffit pas, il faut aussi changer ces mots de passe.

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
cherche le secret et le mot de passe (saisis par l'entrée standard, puis au terminal), longs de 96
caractères tirés au hasard. Cette feature n'est jamais dans le binaire installé ; ne jamais lancer `cargo
test` avec elle.

Saisie au terminal : `coffre` ouvre `/dev/tty`, coupe l'écho (`tcsetattr`, remis à la fin même après une
erreur) et lit la ligne dans un tampon réservé une fois pour toutes. La crate `rpassword` a été retirée :
elle accumulait la saisie dans un `String` qui grandit par réallocations, en laissant les anciens blocs
non effacés.
Toutes les commandes cargo des scripts passent `--locked` : `Cargo.lock` ne change jamais en silence.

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
