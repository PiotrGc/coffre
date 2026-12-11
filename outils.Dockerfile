# Image des outils du projet : Rust, clippy et rustfmt, pour compiler et tester sans Rust sur l'hôte.
# Utilisée par : scripts/verifier.sh et scripts/mutations.py (via `docker run`).
# Ne contient pas le code : le dépôt est monté dans /depot au lancement.

# Image officielle épinglée par digest (rust:1.100.1, Debian trixie) : un tag peut être republié, un digest non.
FROM docker.io/library/rust:1.100.1@sha256:df62ac7989cb1de3fe91497ed50fdb5148534baafcb75bdabef0a5f7b965f7a2

# Les images officielles n'ont ni clippy ni rustfmt (vérifié le 11/12/2026) : on les ajoute pour la même
# version de la chaîne d'outils.
RUN rustup component add clippy rustfmt
