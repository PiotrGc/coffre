#!/usr/bin/env bash
# Teste scripts/installer.sh dans un clone jetable du dépôt, jamais dans le vrai dossier de travail.
# Utilisé par : Piotr et Claude, à la main (`scripts/test-installer.sh`) ; deux constructions --release.
# N'installe rien dans ~/.local/bin : COFFRE_DESTINATION pointe dans le dossier jetable, effacé à la fin.
# Contrôles : refus d'un dossier modifié ; le binaire vient du commit, pas du dossier de travail ; refus
# d'un binaire qui contient un crochet de test ; le dossier temporaire de l'installeur est toujours effacé.
set -euo pipefail

depot="$(cd "$(dirname "$0")/.." && pwd)"
bac="$(mktemp -d)"
trap 'rm -rf -- "$bac"' EXIT
clone="$bac/depot"
destination="$bac/bin"
# L'installeur crée son dossier temporaire (mktemp -d) sous ce TMPDIR : on peut vérifier qu'il l'efface.
export TMPDIR="$bac/tmp" COFFRE_DESTINATION="$destination"
mkdir "$TMPDIR"

echec() { echo "ÉCHEC $*" >&2 && exit 1; }
ok() { echo "OK    $*"; }
installer() { "$clone/scripts/installer.sh" >"$bac/sortie" 2>"$bac/erreur"; }
tmp_vide() { [ -z "$(ls -A "$TMPDIR")" ]; }
commiter() { git -C "$clone" -c user.name=test -c user.email=test@invalid commit --quiet -am "$1"; }

# Le clone prend le commit courant ; on y met l'installer.sh du dossier de travail (celui qu'on teste),
# commité dans le clone s'il diffère.
git clone --quiet "$depot" "$clone"
cp "$depot/scripts/installer.sh" "$clone/scripts/installer.sh"
git -C "$clone" add scripts/installer.sh
git -C "$clone" diff --cached --quiet || commiter "installer.sh du dossier de travail"
[ -z "$(git -C "$clone" status --porcelain)" ] || echec "clone pas propre au départ"
commit="$(git -C "$clone" rev-parse --short HEAD)"

# 1. Un texte d'aide modifié sans commit : refusé, rien d'installé. De même pour un fichier nouveau.
sed -i 's/affiche cette aide/TEXTE NON COMMITE/' "$clone/src/main.rs"
! installer && grep -q "modifications non commitées" "$bac/erreur" && [ ! -e "$destination" ] ||
    echec "fichier modifié : pas refusé"
ok "refuse un fichier suivi modifié"
touch "$clone/nouveau" && ! installer && rm -- "$clone/nouveau" || echec "fichier nouveau : pas refusé"
ok "refuse un fichier nouveau"

# 2. La même modification, cachée à `git status` (assume-unchanged) : le garde-fou ne la voit plus, mais
# le binaire installé vient quand même du commit (git archive HEAD), avec l'aide d'origine.
git -C "$clone" update-index --assume-unchanged src/main.rs
[ -z "$(git -C "$clone" status --porcelain)" ] || echec "la modification n'est pas cachée"
installer || echec "installation : $(cat "$bac/erreur")"
"$destination/coffre" aide | grep -q "affiche cette aide" || echec "aide du commit absente"
! "$destination/coffre" aide | grep -q "TEXTE NON COMMITE" || echec "texte non commité installé"
ok "le binaire installé vient du commit, pas du dossier de travail"
grep -q "(commit $commit)" "$bac/sortie" && grep -q "$(sha256sum <"$destination/coffre" | cut -c1-64)" \
    "$bac/sortie" || echec "commit ou empreinte absents de la sortie"
[ "$(stat -c %a "$destination/coffre")" = 755 ] || echec "droits du binaire installé"
ok "affiche le commit $commit et l'empreinte, binaire en 755"
tmp_vide || echec "dossier temporaire restant après succès"
ok "dossier temporaire effacé après succès"

# 3. Un crochet de test dans le binaire (texte COFFRE_ESSAI_ commité dans l'aide) : refusé après la
# construction ; l'ancien binaire installé reste tel quel, et le dossier temporaire est effacé.
avant="$(sha256sum <"$destination/coffre")"
git -C "$clone" update-index --no-assume-unchanged src/main.rs
sed -i 's/TEXTE NON COMMITE/COFFRE_ESSAI_INTRUS/' "$clone/src/main.rs" && commiter "crochet intrus"
! installer && grep -q "crochet de test" "$bac/erreur" || echec "crochet de test : pas refusé"
[ "$(sha256sum <"$destination/coffre")" = "$avant" ] && [ "$(ls -A "$destination")" = coffre ] ||
    echec "le binaire installé a changé"
ok "refuse un binaire avec un crochet de test, l'installé ne change pas"
tmp_vide || echec "dossier temporaire restant après une erreur"
ok "dossier temporaire effacé après une erreur"

echo "test-installer.sh : tout est vert"
