"""Tests de mutation à la main : on casse volontairement une ligne du code, et les tests doivent échouer.

Utilisé par : Piotr et Claude, à la validation de chaque version, DANS le conteneur des outils :
    scripts/conteneur.sh python3 -I scripts/mutations.py
Ne modifie rien durablement : chaque fichier muté est remis à l'identique, et c'est vérifié.

Garde-fous (règles du kit Freelance et des erreurs passées) :
- le motif est présent UNE seule fois, sur une seule ligne, sinon la mutation est refusée ;
- le code muté doit compiler : sinon « NE COMPILE PAS », jamais compté comme « DÉTECTÉE » ;
- une mutation témoin, invalide exprès, doit sortir « NE COMPILE PAS » : preuve que ce garde-fou marche ;
- une mutation qui survit est relancée 3 fois avant de conclure ;
- chaque mutation nomme le test qui doit l'attraper (le « pourquoi » de la mutation).
Code de sortie : 0 si tout est détecté et le témoin bien signalé, 1 sinon.
"""

import pathlib
import subprocess
import runpy
import sys

RACINE = pathlib.Path(__file__).resolve().parent.parent

# (fichier, motif d'origine, remplacement, test qui doit échouer)
MUTATIONS = [
    # nom.rs : les bornes et les caractères permis (D5)
    ("src/nom.rs", "(1..=LONGUEUR_MAX).contains", "(0..=LONGUEUR_MAX).contains", "nom : refuse \"\""),
    ("src/nom.rs", "(1..=LONGUEUR_MAX).contains", "(1..=LONGUEUR_MAX + 1).contains", "nom : refuse 65 caractères"),
    ("src/nom.rs", "b'0'..=b'9' | b'_'));", "b'0'..=b'9' | b'_' | b'.'));", "nom : refuse nom.txt"),
    ("src/nom.rs", "if longueur_ok && caracteres_ok {", "if longueur_ok || caracteres_ok {", "nom : refuse A"),
    # secret.rs : Debug masqué (le test d'effacement au drop arrive en V0.3)
    ("src/secret.rs", 'write!(f, "Secret([masqué])")', 'write!(f, "Secret({:?})", &self.0)', "secret : debug_ne_montre_jamais_la_valeur"),
    # contenu.rs : encodage (D4)
    ("src/contenu.rs", "        nom::valider(nom)?;\n", "        let _ = nom::valider(nom);\n", "contenu : encoder_refuse (Majuscule)"),
    ("src/contenu.rs", "verifier_longueur_valeur(valeur.len())?;", "let _ = verifier_longueur_valeur(valeur.len());", "contenu : encoder_refuse (valeur vide)"),
    ("src/contenu.rs", "octets.extend_from_slice(&(valeur.len() as u32).to_le_bytes());", "octets.extend_from_slice(&(valeur.len() as u32).to_be_bytes());", "contenu : encodage_exact"),
    # contenu.rs : décodage (fichier non fiable)
    ("src/contenu.rs", "nom::valider(nom)?; // la même", "let _ = nom::valider(nom); // la même", "contenu : refuse_les_noms_invalides"),
    ("src/contenu.rs", "if longueur == 0 {", "if longueur == 0 && false {", "contenu : refuse_une_valeur_vide"),
    ("src/contenu.rs", "if longueur > VALEUR_MAX {", "if longueur > VALEUR_MAX + 1 {", "contenu : refuse valeur 64 KiB + 1"),
    ("src/contenu.rs", "&& nom <= precedent.as_str()", "&& nom < precedent.as_str()", "contenu : refuse les noms en double"),
    ("src/contenu.rs", "verifier_longueur_valeur(longueur_valeur)?;", "let _ = verifier_longueur_valeur(longueur_valeur);", "contenu : refuse_une_valeur_vide (lecture)"),
    ("src/contenu.rs", "*reste = suite;", "*reste = &suite[..0];", "contenu : aller_retour (plusieurs entrées)"),
    # entete.rs : disposition et bornes (D3, D8)
    ("src/entete.rs", "if o[0..6] != SIGNATURE {", "if o[0..6] != SIGNATURE && false {", "entete : signature inconnue"),
    ("src/entete.rs", "if o[6] != VERSION {", "if o[6] > VERSION {", "entete : version 0"),
    ("src/entete.rs", "parametres.verifier()?;", "let _ = parametres.verifier();", "entete : bornes à la lecture"),
    ("src/entete.rs", "(M_MIN..=M_MAX).contains", "(M_MIN - 1..=M_MAX).contains", "entete : m = M_MIN - 1"),
    ("src/entete.rs", "(M_MIN..=M_MAX).contains", "(M_MIN..=M_MAX + 1).contains", "entete : m = M_MAX + 1"),
    ("src/entete.rs", "(T_MIN..=T_MAX).contains", "(T_MIN - 1..=T_MAX).contains", "entete : t = 0"),
    ("src/entete.rs", "(T_MIN..=T_MAX).contains", "(T_MIN..=T_MAX + 1).contains", "entete : t = T_MAX + 1"),
    ("src/entete.rs", "(P_MIN..=P_MAX).contains", "(P_MIN - 1..=P_MAX).contains", "entete : p = 0"),
    ("src/entete.rs", "(P_MIN..=P_MAX).contains", "(P_MIN..=P_MAX + 1).contains", "entete : p = P_MAX + 1"),
    ("src/entete.rs", "o[11..15].copy_from_slice(&self.parametres.t.to_le_bytes());", "o[11..15].copy_from_slice(&self.parametres.t.to_be_bytes());", "entete : disposition_exacte"),
    ("src/entete.rs", "|debut: usize| u32::from_le_bytes(", "|debut: usize| u32::from_be_bytes(", "entete : aller_retour"),
]

# Invalide exprès (parenthèse manquante) : doit sortir « NE COMPILE PAS ».
TEMOIN = ("src/secret.rs", "Secret(Box::from(octets))", "Secret(Box::from(octets)", "témoin")
# Neutre exprès (seul un commentaire change) : doit sortir « SURVIVANTE ». Preuve que l'outil ne compte pas
# « DÉTECTÉE » un échec qui viendrait d'ailleurs que de la mutation.
TEMOIN_NEUTRE = ("src/nom.rs", "// `matches!` teste un motif", "// `matches!` teste un motif (neutre)")


def cargo(*arguments):
    """Lance cargo dans la racine du dépôt ; rend True si la commande réussit. Sortie masquée.
    `--locked` : Cargo.lock n'est jamais modifié en silence."""
    r = subprocess.run(["cargo", *arguments, "--locked", "--quiet"], cwd=RACINE, capture_output=True)
    return r.returncode == 0


def essayer(fichier, avant, apres):
    """Applique une mutation, lance les tests, remet le fichier. Rend le verdict (texte)."""
    chemin = RACINE / fichier
    origine = chemin.read_bytes()
    texte = origine.decode()
    n = texte.count(avant)
    if n != 1 or "\n" in avant.strip("\n"):
        return f"MOTIF INVALIDE (trouvé {n} fois)"
    try:
        chemin.write_text(texte.replace(avant, apres))
        if chemin.read_bytes() == origine:
            return "MOTIF INVALIDE (fichier inchangé)"
        if not cargo("test", "--no-run"):
            return "NE COMPILE PAS"
        # Une mutation qui survit est relancée : un test instable ne doit pas faire conclure trop vite.
        for _ in range(3):
            if not cargo("test"):
                return "DÉTECTÉE"
        return "SURVIVANTE"
    finally:
        chemin.write_bytes(origine)
        if chemin.read_bytes() != origine:
            sys.exit(f"ERREUR : {fichier} n'a pas été remis à l'identique, arrêt")


def charger_les_autres_listes():
    """Ajoute les mutations des fichiers `scripts/mutations_<module>.py` (une liste `MUTATIONS` chacun).
    Un fichier par module : deux personnes ou agents peuvent en écrire en même temps sans se gêner."""
    for chemin in sorted((RACINE / "scripts").glob("mutations_*.py")):
        MUTATIONS.extend(runpy.run_path(str(chemin))["MUTATIONS"])


def main():
    charger_les_autres_listes()
    if not cargo("test"):
        sys.exit("Les tests échouent AVANT toute mutation : corrige d'abord.")
    detectees = 0
    for fichier, avant, apres, attendu in MUTATIONS:
        verdict = essayer(fichier, avant, apres)
        print(f"{verdict:<14} {fichier:<15} {attendu}")
        detectees += verdict == "DÉTECTÉE"
    temoin_bon = essayer(*TEMOIN[:3]) == "NE COMPILE PAS"
    print(f"{'NE COMPILE PAS' if temoin_bon else 'MAUVAIS':<14} {TEMOIN[0]:<15} témoin invalide")
    neutre_bon = essayer(*TEMOIN_NEUTRE) == "SURVIVANTE"
    print(f"{'SURVIVANTE' if neutre_bon else 'MAUVAIS':<14} {TEMOIN_NEUTRE[0]:<15} témoin neutre")
    temoin_bon = temoin_bon and neutre_bon
    print(f"\n{detectees}/{len(MUTATIONS)} détectées, témoins {'bons' if temoin_bon else 'MAUVAIS'}")
    sys.exit(0 if detectees == len(MUTATIONS) and temoin_bon else 1)


if __name__ == "__main__":
    main()
