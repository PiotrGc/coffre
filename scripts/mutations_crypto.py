"""Mutations du module de chiffrement (src/crypto.rs, V0.1).

Chargé automatiquement par scripts/mutations.py (fonction `charger_les_autres_listes`) : rien à lancer à part.
Chaque ligne casse UNE protection du chiffrement ; le test nommé doit alors échouer.
Format : (fichier, motif d'origine, remplacement, test qui doit échouer). Le motif est présent une seule
fois dans le fichier, sur une seule ligne, tel que `cargo fmt` l'écrit.
"""

MUTATIONS = [
    # L'en-tête n'est plus authentifié (AAD vide, des deux côtés) : un octet d'en-tête modifié passerait.
    ("src/crypto.rs", "aad: donnees_associees,", "aad: &[],", "crypto : chaque_octet_modifie_est_refuse"),
    # Nonce fixe (zéros) au lieu d'un nonce neuf : deux écritures donneraient le même fichier.
    ("src/crypto.rs", "<[u8; TAILLE_NONCE]>::try_generate().map_err(|_| HASARD_INDISPONIBLE)?", "[0u8; TAILLE_NONCE]", "crypto : deux_chiffrements_different"),
    # Sel fixe (zéros) au lieu du hasard.
    ("src/crypto.rs", "<[u8; TAILLE_SEL]>::try_generate().map_err(|_| HASARD_INDISPONIBLE)", "Ok([0u8; TAILLE_SEL])", "crypto : deux_sels_different"),
    # Bornes non vérifiées avant Argon2 (D8) : un réglage démesuré serait calculé.
    ("src/crypto.rs", "parametres.verifier()?; // avant Argon2", "let _ = parametres.verifier(); // avant Argon2", "crypto : refuse_des_parametres_hors_bornes_sans_lancer_argon2 (deriver)"),
    # Bornes non vérifiées à l'écriture : on écrirait un coffre illisible.
    ("src/crypto.rs", "parametres.verifier()?; // ce qu'on exigera", "let _ = parametres.verifier(); // ce qu'on exigera", "crypto : refuse_des_parametres_hors_bornes_sans_lancer_argon2 (chiffrer)"),
    # Mauvaise variante ou version d'Argon2 : le coffre figé du dépôt ne s'ouvrirait plus.
    ("src/crypto.rs", "Algorithm::Argon2id", "Algorithm::Argon2d", "crypto : relit_le_coffre_de_reference"),
    ("src/crypto.rs", "Version::V0x13", "Version::V0x10", "crypto : relit_le_coffre_de_reference"),
    # Sel ignoré par Argon2.
    ("src/crypto.rs", ".hash_password_into(mot_de_passe, sel, &mut cle.0[..])", ".hash_password_into(mot_de_passe, &[0u8; TAILLE_SEL], &mut cle.0[..])", "crypto : relit_le_coffre_de_reference"),
    # Clé non utilisée (remplacée par des zéros) : n'importe quel mot de passe ouvrirait le coffre.
    ("src/crypto.rs", "XChaCha20Poly1305::new((&*cle.0).into())", "XChaCha20Poly1305::new(&[0u8; TAILLE_CLE].into())", "crypto : mauvais_mot_de_passe"),
    # `Debug` qui montre la clé.
    ("src/crypto.rs", 'write!(f, "Cle([masquée])")', 'write!(f, "Cle({:?})", self.0)', "crypto : debug_ne_montre_jamais_la_cle"),
]
