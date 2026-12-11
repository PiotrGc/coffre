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
    cargo test --quiet
'
echo "verifier.sh : tout est vert"
