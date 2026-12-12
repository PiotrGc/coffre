#!/usr/bin/env bash
# La commande unique qui doit être verte avant chaque rapport : format, lint, tests.
# Utilisé par : Piotr et Claude, à la main ; plus tard par la CI.
# Tout tourne dans le conteneur (scripts/conteneur.sh) : pas de Rust sur l'hôte.
set -euo pipefail
cd "$(dirname "$0")/.."

# `-D warnings` : un avertissement de clippy compte comme une erreur.
scripts/conteneur.sh sh -c '
    set -e
    cargo fmt --check
    cargo clippy --all-targets --quiet -- -D warnings
    # Le code de la feature du test de mémoire (scripts/test-memoire.py) doit rester propre lui aussi.
    cargo clippy --features point-de-controle --target-dir target/memoire --quiet -- -D warnings
    cargo test --quiet
    # Les crochets de test (`#[cfg(debug_assertions)]`) ne doivent pas exister dans le binaire installé :
    # on cherche le nom de leurs variables (COFFRE_PARAMETRES_ESSAI, COFFRE_ESSAI_*) dans le binaire
    # --release. Témoin : COFFRE_FICHIER, lui, y est (preuve que la recherche fonctionne).
    cargo build --release --quiet
    grep -q COFFRE_FICHIER target/release/coffre
    if grep -q -e COFFRE_PARAMETRES_ESSAI -e COFFRE_ESSAI_ target/release/coffre; then
        echo "un crochet de test est dans le binaire --release" >&2
        exit 1
    fi
'
echo "verifier.sh : tout est vert"
