# coffre

[![CI](https://github.com/PiotrGc/coffre/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/PiotrGc/coffre/actions/workflows/ci.yml)

Un coffre de secrets en Rust pour mon homelab. Les mots de passe vivent dans un fichier chiffré (Argon2id + XChaCha20-Poly1305) et ne sont déposés en clair qu'en mémoire, dans un tmpfs. Un test lit la mémoire du processus pour vérifier qu'il n'y reste rien.

![Démo : init, generer, lister, l'en-tête du fichier chiffré, deverrouiller dans un tmpfs, puis verrouiller](docs/demo.gif)

Le coffre de la démo est jetable, avec un mot de passe maître fictif.

```mermaid
flowchart LR
    mdp["Mot de passe maître"] -- "Argon2id, 2 GiB" --> cle["Clé de 32 octets"]
    fichier[("coffre.chiffre")] --> aead["XChaCha20-Poly1305"]
    cle --> aead
    aead -- "coffre deverrouiller" --> tmpfs["$XDG_RUNTIME_DIR/coffre/<br/>tmpfs, en mémoire"]
    tmpfs -- "secrets de Docker Compose" --> apps["Conteneurs du homelab"]
```

## Ce que j'ai appris
- Pourquoi Rust ici : la mémoire est libérée à un moment connu, et `zeroize` l'efface juste avant. J'ai aussi appris la limite de cet argument : les copies du noyau et les apps en Go qui gardent le secret.
- La cryptographie appliquée : dériver une clé d'un mot de passe (Argon2id, réglé sur 2 GiB et environ 2 s, mesuré), du chiffrement authentifié, et un en-tête authentifié lui aussi.
- Écrire un modèle de menace qui dit aussi ce que le coffre ne protège pas : 4 cas protégés, 5 non protégés.
- Vérifier par des tests ce que j'avance : 90 mutations détectées sur 90, un test qui lit `/proc/<pid>/mem`, et une écriture atomique (`fsync` puis `rename`).

Un coffre de secrets en Rust pour mon homelab : un seul fichier chiffré (Argon2id + XChaCha20-Poly1305), ouvert en mémoire au démarrage, pour qu'aucun mot de passe ne traîne en clair sur le disque.

[![ci](https://github.com/PiotrGc/coffre/actions/workflows/ci.yml/badge.svg)](https://github.com/PiotrGc/coffre/actions/workflows/ci.yml)

```mermaid
flowchart LR
  MP["Mot de passe maître"] --> A["Argon2id<br/>2 GiB, 2 passes"]
  A --> K["clé de 32 octets"]
  K --> X["XChaCha20-Poly1305"]
  X <--> F[("coffre.chiffre")]
  X -->|coffre deverrouiller| T["tmpfs<br/>$XDG_RUNTIME_DIR/coffre/"]
  T -->|secrets montés en fichier| D["conteneurs<br/>Docker Compose"]
```

**Ce que j'ai appris**
- Régler une dérivation de clé en mesurant sur ma machine : la mémoire d'abord, les passes ensuite.
- Le chiffrement authentifié : un seul octet modifié dans le fichier et l'ouverture échoue.
- Effacer les secrets de la mémoire en Rust, et fermer la mémoire du processus aux autres (`PR_SET_DUMPABLE`).
- Écrire un modèle de menace honnête, qui dit aussi ce dont l'outil ne protège pas.

---

Un coffre de secrets en ligne de commande, écrit en Rust, pour mon homelab. Les mots de passe de mes
services (Grafana, serveur-http, candidatures, ntfy, Gmail) vivent dans un seul fichier chiffré
(Argon2id + XChaCha20-Poly1305, crates RustCrypto), protégé par un mot de passe maître. Au démarrage du
homelab, `coffre deverrouiller` les dépose en clair dans un dossier en mémoire (un tmpfs), où Docker
Compose les monte dans les conteneurs ; jamais un secret en clair sur le disque.

**État : V1.0.** Testé (tests d'intégration sur le vrai binaire, tests de mutation, lecture de la mémoire
du processus), installé par `scripts/installer.sh`. Ce qui reste à faire avant de s'en servir pour de
vrai est en fin de page (« Ce qui reste à faire par Piotr »).

```sh
scripts/installer.sh                                   # installe ~/.local/bin/coffre (voir « Installer »)
export COFFRE_FICHIER="$HOME/secrets/coffre.chiffre"   # par exemple : hors de tout dépôt Git
coffre init                                            # mot de passe maître, 12 caractères au moins
coffre generer grafana_admin_password                  # 64 caractères tirés au hasard, jamais affichés
coffre deverrouiller                                   # -> /run/user/1000/coffre/grafana_admin_password
coffre verrouiller                                     # efface ce dossier
```

## Modèle de menace
Ce dont le coffre protège, et ce dont il ne protège pas (« Piotr » : le compte qui utilise le coffre).

| Menace | Protégé ? | Pourquoi |
|---|---|---|
| Une copie du dépôt Git (le homelab, ou celui-ci) | Oui | Le coffre vit hors des dépôts (dans celui-ci, `*.chiffre` est ignoré par Git). Même copié, il reste chiffré. |
| Une sauvegarde volée | Oui | Le fichier est chiffré ; chaque essai de mot de passe coûte 2 GiB de mémoire et ~2 s (Argon2id). Ça tient tant que le mot de passe maître est long et jamais réutilisé. |
| Le disque volé, PC éteint | Oui | Les secrets en clair ne sont que dans un tmpfs (la RAM) : ils disparaissent à l'arrêt. Sauf swap sur disque non chiffré (plus bas). |
| Un autre compte du PC | Oui | Coffre en `600`, dossier des secrets en `700` sous `/run/user/1000` (lui-même en `700`), mémoire de `coffre` fermée (`PR_SET_DUMPABLE`). |
| Un logiciel malveillant sous le compte de Piotr | **Non** | Il peut lire ce que Piotr tape, lire `$XDG_RUNTIME_DIR/coffre/` après `deverrouiller`, ou remplacer `~/.local/bin/coffre`. |
| root | **Non** | root lit tout : fichiers, tmpfs, mémoire de n'importe quel processus. |
| Un swap sur disque non chiffré | **Non** | Le noyau peut y écrire des pages du tmpfs ou de `coffre`, qui restent après l'arrêt. `deverrouiller` AVERTIT si un swap autre que zram est actif. |
| Les variables d'environnement que Docker recopie sur le disque | **Non** | Un secret passé en variable (`environment:`, `env_file:`) est recopié par Docker dans la configuration du conteneur, sur le disque, et `docker inspect` l'affiche. Seuls les secrets montés en fichier (`secrets:`) restent en mémoire. |
| Le retour à une vieille sauvegarde du coffre | **Non** | Remise à la place de l'actuelle, elle s'ouvre avec le mot de passe de l'époque ; rien ne la distingue d'un coffre à jour (pas de compteur de version). Un secret supprimé ou changé revient. |

Autres limites, plus étroites :
- **Un conteneur déjà lancé, après un changement de secret.** Il garde l'ancien fichier monté tant qu'il
  n'est pas recréé ; comme l'ancienne valeur est écrasée de zéros au remplacement, il y lira des zéros.
  Recréer les conteneurs concernés après `deverrouiller`.
- **Un `fsync` du dossier qui échoue après un remplacement réussi.** Le nouveau coffre est déjà en
  place, mais la commande annonce une erreur : relancer `coffre lister` pour voir l'état réel.
- **Deux commandes exactement en même temps.** Le refus « le coffre a changé » relit le fichier juste
  avant de l'écrire ; il reste une fenêtre de quelques microsecondes (pas de verrou sur le fichier).
- **Les fichiers d'origine d'`importer`.** Ils restent en clair sur le disque (et dans ses sauvegardes) :
  les supprimer après vérification ne suffit pas, il faut aussi changer ces mots de passe.

## Commandes
```sh
export COFFRE_FICHIER=/chemin/absolu/coffre.chiffre   # obligatoire, pas de chemin par défaut
coffre init                          # crée un coffre vide (mot de passe maître : 12 caractères au moins, demandé deux fois)
coffre ajouter <nom> [--remplacer]   # enregistre une valeur tapée sans écho (une ligne)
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
Écritures du coffre : fichier temporaire en `600` dans le même dossier, `fsync`, puis `rename` (une coupure
laisse l'ancien coffre ou le nouveau, jamais un mélange). Deux commandes en même temps : celle qui écrit
en second refuse (« le coffre a changé pendant la commande : recommence ») au lieu d'écraser la première.
`importer` rappelle à la fin que les fichiers d'origine sont toujours en clair : à supprimer après
vérification, et leurs mots de passe à changer.
Noms : `[a-z0-9_]`, 1 à 64 caractères. Codes de sortie : 0 succès, 1 erreur d'usage (l'aide s'affiche),
2 toute autre erreur (`coffre : <raison>` sur stderr, jamais une valeur ni un mot de passe).
Au démarrage, `coffre` se rend « non vidable » (`prctl(PR_SET_DUMPABLE, 0)`) : pas de fichier core, et sa
mémoire est fermée aux autres programmes du compte.

| Variable | Rôle |
|---|---|
| `COFFRE_FICHIER` | chemin absolu du coffre (obligatoire) |
| `XDG_RUNTIME_DIR` | posée par systemd à la connexion (`/run/user/1000`) : `deverrouiller` et `verrouiller` utilisent `$XDG_RUNTIME_DIR/coffre` |
| `COFFRE_PARAMETRES_ESSAI` | TESTS, build de développement seulement : Argon2 au minimum (64 MiB) pour `init` et `changer-mot-de-passe`, avec un avertissement sur stderr. Absente du binaire `--release` (vérifié par `scripts/verifier.sh` et `scripts/installer.sh`) |
| `COFFRE_ESSAI_ARRET_AVANT_REMPLACEMENT` | TESTS, build de développement seulement : le processus s'arrête net avant de remplacer le coffre (preuve de l'atomicité) |
| `COFFRE_ESSAI_ECHEC_DEPOT` | TESTS, build de développement seulement : `deverrouiller` échoue en écrivant le secret de ce nom (preuve que le dossier est alors effacé) |
| `COFFRE_DESTINATION` | `scripts/installer.sh` seulement : dossier d'installation (défaut `~/.local/bin`) |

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
affaibli. Pourquoi toujours `--release` : les crochets de test (`COFFRE_PARAMETRES_ESSAI`,
`COFFRE_ESSAI_*`) n'existent que dans le build de développement ; un binaire de développement installé
accepterait un coffre neuf avec Argon2 au minimum, et pourrait être arrêté en pleine écriture. La feature
`point-de-controle` est refusée à la compilation en `--release`.
Le binaire est construit sous Debian trixie (image `rust`, glibc 2.41) : il tourne sur un hôte dont la
glibc est au moins aussi récente (Arch : 2.44, vérifié).

## Mot de passe maître oublié
**Rien ne le récupère.** C'est voulu : un moyen de récupération serait aussi un moyen d'attaque. On ne
cherche pas à ouvrir l'ancien coffre : on en crée un neuf, et on RÉGÉNÈRE chaque secret, côté coffre ET
côté application.

```sh
coffre verrouiller                               # rien ne doit traîner du coffre perdu
mv "$COFFRE_FICHIER" "$COFFRE_FICHIER.oublie"    # inutile sans son mot de passe ; à supprimer à la fin
coffre init                                      # le nouveau mot de passe maître
coffre generer serveur_http_password
coffre generer candidatures_password
coffre generer grafana_admin_password
coffre ajouter gmail_mot_de_passe                # le NOUVEAU mot de passe d'application (étape Google)
coffre ajouter ntfy_jeton_alertmanager           # le NOUVEAU jeton (étape ntfy)
coffre deverrouiller
```
Puis, pour chaque secret, ce qu'il faut faire pour que l'application accepte la nouvelle valeur :

| Secret | Ce qu'il faut faire | Vérifié dans |
|---|---|---|
| `serveur_http_password` | Recréer le conteneur (`docker compose up -d --force-recreate serveur-http`). serveur-http relit le fichier (`-password-file`) à chaque démarrage, et n'en garde rien ailleurs. Exige une ligne, 12 caractères au moins, 1 024 octets au plus, un fichier non modifiable par le groupe ni les autres (`644` convient). | serveur-http `84d3f42`, `cmd/serveur-http/main.go` l. 74-75, `internal/auth/file.go` (`ReadPasswordFile`) |
| `candidatures_password` | Recréer le conteneur (`candidatures`). L'app relit le fichier (`-mot-de-passe`) à chaque démarrage et n'en garde que l'empreinte, en mémoire. 12 caractères au moins, 1 Kio au plus. Les sessions déjà ouvertes restent valides jusqu'à 30 jours (gardées en base, indépendantes du mot de passe). | candidatures `fc0e200`, `cmd/candidatures/main.go` l. 76, `internal/web/connexion.go` (`LireMotDePasse`, `dureeSession`) |
| `gmail_mot_de_passe` | Dans le compte Google : révoquer l'ancien mot de passe d'application, en créer un nouveau ([aide Google](https://support.google.com/accounts/answer/185833)), le mettre dans le coffre avec `ajouter` (pas `generer` : c'est Google qui choisit la valeur). Puis recréer `candidatures`, qui le relit à chaque démarrage (16 caractères, espaces retirés). | candidatures `fc0e200`, `cmd/candidatures/main.go` l. 91 et `lireSecretGmail` |
| `grafana_admin_password` | `GF_SECURITY_ADMIN_PASSWORD__FILE` ne sert qu'à la PREMIÈRE création du compte admin (base vide) ; ensuite le mot de passe est dans la base de Grafana. Recréer le conteneur (pour monter le nouveau fichier), puis : `docker compose exec grafana sh -c 'grafana cli admin reset-admin-password --password-from-stdin < /run/secrets/grafana_admin_password'` | [doc Grafana, `admin_password`](https://grafana.com/docs/grafana/latest/setup-grafana/configure-grafana/#admin_password) (« Set once on first-run ») ; [doc Grafana CLI, reset admin password](https://grafana.com/docs/grafana/latest/administration/cli/#reset-admin-password) ; option vérifiée dans l'image du homelab (`grafana cli admin reset-admin-password --help`, Grafana 13.3.2) |
| `ntfy_jeton_alertmanager` | Recréer le jeton côté ntfy (et retirer l'ancien), le mettre dans le coffre avec `ajouter`, recréer `alertmanager`. Le homelab crée ses comptes et jetons ntfy avec son `scripts/creer-ntfy.sh`. | commentaires du homelab (`alertmanager/alertmanager.yml`, `ntfy/server.yml`) ; commande ntfy non vérifiée ici |

Un secret de plusieurs lignes (un fichier d'environnement, comme les comptes de ntfy) ne se tape pas
avec `ajouter`, qui lit une seule ligne : l'écrire dans un dossier du tmpfs (`/dev/shm`) et le reprendre
avec `coffre importer`, puis effacer ce dossier.
Essayé sur un coffre de test (valeurs fictives, 13/12/2026) : l'ancien coffre refuse un mot de passe
deviné, le nouveau coffre prend les cinq secrets, `deverrouiller` dépose cinq fichiers en `644` dans un
dossier en `700`, sans retour à la ligne ajouté. Les étapes côté applications n'ont pas été essayées sur
le homelab.

## Comment ça marche
**Chiffrement.** Le mot de passe maître passe par Argon2id (RFC 9106) avec un sel de 16 octets tiré au
hasard : on obtient une clé de 32 octets. Cette clé chiffre la liste des secrets avec XChaCha20-Poly1305
(chiffrement authentifié, nonce de 24 octets tiré au hasard à CHAQUE écriture). L'en-tête du fichier
n'est pas secret mais il est authentifié : modifier un seul octet du fichier fait échouer l'ouverture.

**Réglages d'Argon2id** (`crypto::PARAMETRES`) : 2 GiB de mémoire, 2 passes, 4 voies. Plancher : le
réglage « SECOND RECOMMENDED » de la RFC 9106 (64 MiB, t = 3, p = 4). Règle : le plus fort qui reste sous
~2 secondes, la mémoire avant les passes (c'est elle qui coûte le plus cher à un attaquant équipé de
cartes graphiques). Mesures du 12/12/2026 (build `--release`, i5-12400F) :

| Mémoire | Passes | Temps |
|---|---|---|
| 64 MiB | 3 | 0,08 s |
| 256 MiB | 3 | 0,35 s |
| 512 MiB | 2 | 0,48 s |
| 1 GiB | 1 | 0,51 s |
| 1 GiB | 3 | 1,42 s |
| 2 GiB | 1 | 1,05 s |
| **2 GiB** | **2** | **1,96 s** (retenu) |

Prix : ouvrir le coffre demande 2 GiB de mémoire libre pendant ~2 s. Les réglages sont écrits dans
l'en-tête : on pourra les renforcer (`changer-mot-de-passe` prend toujours les réglages actuels) sans
rendre les anciens coffres illisibles. À la lecture, ils doivent rester dans des bornes (mémoire 64 MiB à
2 GiB, 1 à 10 passes, 1 à 8 voies), pour qu'un fichier abîmé ne bloque pas le PC.

**Format du fichier (version 1).** `en-tête (59 octets, en clair) | contenu chiffré | tag (16 octets)`.

| Octets | Contenu |
|---|---|
| 0..6 | signature `COFFRE` |
| 6 | version (1) |
| 7..11 | Argon2id : mémoire en KiB (u32 petit-boutiste) |
| 11..15 | Argon2id : passes (u32 petit-boutiste) |
| 15..19 | Argon2id : voies (u32 petit-boutiste) |
| 19..35 | sel (16 octets) |
| 35..59 | nonce XChaCha20-Poly1305 (24 octets) |
| 59..fin−16 | contenu chiffré (même longueur que le contenu en clair) |
| fin−16..fin | tag Poly1305 (couvre l'en-tête, passé en données associées, et le contenu) |

Contenu en clair : pour chaque secret, dans l'ordre strict des noms, `longueur du nom (u8) | nom | longueur
de la valeur (u32 petit-boutiste) | valeur`. Noms : `[a-z0-9_]`, 1 à 64 caractères. Valeurs : 1 octet à
64 KiB. Un coffre vide fait donc 75 octets. Exemple : `tests/reference.chiffre` (mot de passe fictif écrit
dans `src/crypto.rs`).

## Pourquoi Rust
Un secret en mémoire doit être effacé dès qu'il ne sert plus. En Rust, la mémoire est libérée à un
moment connu (la fin de la portée, `Drop`) : la crate `zeroize` y écrit des zéros juste avant, d'une façon
que le compilateur ne peut pas retirer. Avec un ramasse-miettes (Go, Java, Python), l'objet est libéré
« plus tard », il peut avoir été déplacé ou recopié entre-temps, et les chaînes y sont souvent immuables :
on ne peut pas garantir l'effacement. Rust donne aussi la sûreté mémoire sans coût à l'exécution, et les
crates RustCrypto (Argon2, XChaCha20-Poly1305) sont maintenues et auditées.

**Limite de cet argument.** `zeroize` n'efface que ce que le programme possède. Il n'efface pas les
copies faites par le noyau (tampon du terminal, tube de l'entrée standard, swap), ni d'éventuelles copies
dans les registres ou la pile que le compilateur a faites. Et surtout, `deverrouiller` existe pour donner
les secrets en clair à des applications (en Go, avec ramasse-miettes) qui les gardent en mémoire tant
qu'elles tournent. Rust raccourcit la vie des secrets dans `coffre` lui-même ; ce qui en reste est
mesuré par `scripts/test-memoire.py` (voir plus bas), pas supposé.

## Comment c'est testé
| Quoi | Commande | Ce que ça prouve |
|---|---|---|
| Format, lint, tests | `scripts/verifier.sh` | `cargo fmt`, `clippy -D warnings` (aussi avec la feature du test de mémoire), 69 tests unitaires et 30 tests d'intégration qui lancent le vrai binaire (aucun mot de passe ni valeur sur stdout/stderr, droits des fichiers, atomicité, refus d'un coffre abîmé, coffre de référence), et le binaire `--release` sans crochet de test |
| Mutations | `scripts/conteneur.sh python3 -I scripts/mutations.py` | 90 mutations, chacune casse volontairement une ligne (une borne, un contrôle, un effacement…) : les tests doivent échouer, et échouent tous. Deux témoins vérifient l'outil lui-même |
| Mémoire | `scripts/conteneur.sh python3 -I scripts/test-memoire.py` | Après `deverrouiller`, ni le secret ni le mot de passe maître ne sont dans la mémoire du processus (lue par `/proc/<pid>/mem`) ; auto-contrôle : effacement retiré, le secret est trouvé ; la mémoire du binaire normal est fermée |
| Installation | `scripts/test-installer.sh` | Dossier modifié refusé, binaire construit depuis le commit, crochet de test refusé, dossier temporaire toujours effacé |
| Fuites | Gitleaks sur tout l'historique | Aucun secret dans le dépôt |
| CI | `.github/workflows/ci.yml` | `verifier.sh`, mutations et test de mémoire à chaque push |

Plus des relectures de sécurité du code à chaque version ; leurs corrections sont dans l'historique Git
(par exemple « Commandes : coffre changé refusé, petits durcissements »).

## Développer
Rust ne tourne pas sur l'hôte : tout passe par un conteneur, construit depuis l'image officielle `rust`
épinglée par digest (`outils.Dockerfile` : `rust:1.100.1@sha256:df62ac79…f7a2`, plus clippy et rustfmt).

```sh
scripts/verifier.sh                                  # format, clippy (-D warnings), tests, binaire release
scripts/conteneur.sh python3 -I scripts/mutations.py # tests de mutation
scripts/conteneur.sh python3 -I scripts/test-memoire.py  # la mémoire après deverrouiller
scripts/test-installer.sh                            # l'installeur, dans un clone jetable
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

## Ce qui reste à faire par Piotr
1. **Migration, côté homelab** : `coffre init`, `coffre importer` des anciens fichiers de secrets, Compose
   qui lit `$XDG_RUNTIME_DIR/coffre/<nom>`, `COFFRE_FICHIER` dans la config du shell.
2. **Rotation** : changer chaque mot de passe importé (avec `generer` quand l'application le permet) : les
   anciennes valeurs ont existé en clair sur le disque.
3. **Ménage** : supprimer les anciens fichiers en clair, et les anciennes sauvegardes qui les contiennent.
4. **Tag** : `git tag -a v1.0.0` sur le commit livré.
