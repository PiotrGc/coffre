#!/usr/bin/env bash
# Lance une commande dans le conteneur des outils Rust, avec le dépôt monté dans /depot.
# Utilisé par : scripts/verifier.sh, et à la main (ex. `scripts/conteneur.sh cargo test nom`).
# Ne touche à rien hors du dépôt, sauf le volume Docker du cache de Cargo.
set -euo pipefail

racine="$(cd "$(dirname "$0")/.." && pwd)"
image="coffre-outils:1.100.1"

# L'image se construit une fois, depuis outils.Dockerfile (image officielle épinglée par digest).
if ! docker image inspect "$image" >/dev/null 2>&1; then
    docker build --quiet -t "$image" -f "$racine/outils.Dockerfile" "$racine/scripts" >/dev/null
fi

# Docker est rootless : root dans le conteneur = piotr sur l'hôte, donc les fichiers créés (target/) sont
# à piotr. Ne jamais ajouter `-u $(id -u)`, qui donnerait un utilisateur sans droits sur le montage.
# Le volume nommé garde les crates téléchargées entre deux lancements.
tty=()
[ -t 0 ] && tty=(-it)
exec docker run --rm "${tty[@]}" \
    -v "$racine":/depot -w /depot \
    -v coffre-cargo-registry:/usr/local/cargo/registry \
    "$image" "$@"
