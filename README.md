# coffre

Un coffre de secrets en ligne de commande, écrit en Rust, pour mon homelab. Il garde les mots de passe de
mes services chiffrés sur le disque (Argon2id + XChaCha20-Poly1305, crates RustCrypto), et ne les sort en
clair qu'en mémoire (un tmpfs) au démarrage du homelab.

**État : V0.0.** Le format du fichier se lit et s'écrit, sans chiffrement ni commande. Les commandes
arrivent en V0.2. Ne pas utiliser pour de vrais secrets avant la V1.0.

## Développer
Rust ne tourne pas sur l'hôte : tout passe par un conteneur, construit depuis l'image officielle `rust`
épinglée par digest (`outils.Dockerfile` : `rust:1.100.1@sha256:df62ac79…f7a2`, plus clippy et rustfmt).

```sh
scripts/verifier.sh                                  # format, clippy (-D warnings), tests
scripts/conteneur.sh python3 -I scripts/mutations.py # tests de mutation
scripts/conteneur.sh cargo test nom                  # n'importe quelle commande, dans le conteneur
```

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
