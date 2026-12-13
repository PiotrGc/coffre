#!/usr/bin/env bash
# Installe `coffre` dans ~/.local/bin, construit depuis le DERNIER COMMIT, jamais depuis le dossier de travail.
# Utilisé par : Piotr, à la main, après chaque nouvelle version (`scripts/installer.sh`).
# Pourquoi le commit : scripts/mutations.py et test-memoire.py modifient src/ en place ; une mutation
# interrompue (coupure, `docker kill`) pourrait laisser un crypto.rs affaibli dans le dossier de travail.
# Toujours en --release : les crochets de test (COFFRE_PARAMETRES_ESSAI, COFFRE_ESSAI_*) n'existent qu'en
# build de développement.
# Variable : COFFRE_DESTINATION, dossier d'installation (défaut ~/.local/bin ; les tests en passent un autre).
set -euo pipefail

depot="$(cd "$(dirname "$0")/.." && pwd)"
destination="${COFFRE_DESTINATION:-$HOME/.local/bin}"
cd "$depot"

# 1. Dossier de travail propre (fichiers suivis modifiés ET fichiers nouveaux) : on installe ce qui est
# commité, et seulement ça ; refuser évite de croire installée une modification qui ne l'est pas.
if [ -n "$(git status --porcelain)" ]; then
    echo "installer.sh : le dossier de travail a des modifications non commitées (voir git status) :" \
        "commite-les ou annule-les, puis relance. Rien n'a été installé." >&2
    exit 1
fi
commit="$(git rev-parse --short HEAD)"

# 2. Le code du commit, dans un dossier neuf, effacé à la sortie même en cas d'erreur (`trap ... EXIT`).
# Le fichier temporaire d'installation (étape 5) est effacé de même s'il reste en route.
temporaire="$(mktemp -d)"
copie=""
trap 'rm -rf -- "$temporaire" && { [ -z "$copie" ] || rm -f -- "$copie"; }' EXIT
git archive HEAD | tar -x -C "$temporaire"

# 3. Construction dans le conteneur : conteneur.sh de la copie monte la copie (son propre dossier parent).
"$temporaire/scripts/conteneur.sh" cargo build --release --locked --quiet
binaire="$temporaire/target/release/coffre"

# 4. Contrôles du binaire (comme scripts/verifier.sh) : aucun crochet de test ; témoin COFFRE_FICHIER présent
# (preuve que la recherche voit les textes du binaire). Feature point-de-controle absente : son seul texte
# (`raise(SIGSTOP)`) n'y est pas, et le texte de la fermeture de la mémoire (`prctl`), qu'elle retire, y est.
# LC_ALL=C : grep compare des octets, le binaire n'est pas du texte.
export LC_ALL=C
grep -qF COFFRE_FICHIER "$binaire" &&
    grep -qF "fermer la mémoire du processus" "$binaire" || {
    echo "installer.sh : un texte témoin manque dans le binaire : contrôle impossible, rien d'installé" >&2
    exit 1
}
if grep -qF -e COFFRE_PARAMETRES_ESSAI -e COFFRE_ESSAI_ -e "raise(SIGSTOP)" "$binaire"; then
    echo "installer.sh : un crochet de test est dans le binaire, rien d'installé" >&2
    exit 1
fi
# Construit sous Debian trixie (image rust) : il doit aussi tourner ici. Cause habituelle d'un échec : une
# glibc de l'hôte plus ancienne que celle de l'image (2.41).
"$binaire" aide >/dev/null || {
    echo "installer.sh : le binaire construit ne s'exécute pas sur cet hôte (glibc trop ancienne ?)," \
        "rien d'installé" >&2
    exit 1
}

# 5. Installation atomique : copie vers un temporaire du MÊME dossier, puis `mv` (un renommage) ; un
# `coffre` lancé pendant ce temps voit l'ancien binaire ou le nouveau, jamais un fichier à moitié copié.
mkdir -p "$destination"
copie="$(mktemp "$destination/.coffre.XXXXXX")"
cp "$binaire" "$copie" && chmod 755 "$copie" && mv -f "$copie" "$destination/coffre"
copie=""

# 6. Ce qui est installé.
echo "coffre installé : $destination/coffre (commit $commit)"
sha256sum "$destination/coffre"
