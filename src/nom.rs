//! La règle des noms de secrets (décision D5 du cadrage).
//! Utilisé par : `contenu.rs` (à l'encodage et au décodage), plus tard les commandes `ajouter`, `generer`…
//! Pourquoi si strict : un nom devient un nom de fichier dans le tmpfs (`deverrouiller`). Avec seulement
//! `[a-z0-9_]`, aucun nom ne peut sortir du dossier (`../x`) ni cacher un fichier (`.x`).

use crate::erreur::Erreur;

/// Longueur maximale d'un nom, en octets (= en caractères, puisque tout est ASCII).
pub const LONGUEUR_MAX: usize = 64;

/// Vérifie qu'un nom respecte la règle : 1 à 64 caractères parmi `a-z`, `0-9` et `_`.
/// Rend `Err(Erreur::NomInvalide)` sinon. Ne dit pas quel caractère pose problème : le message reste court.
pub fn valider(nom: &str) -> Result<(), Erreur> {
    let longueur_ok = (1..=LONGUEUR_MAX).contains(&nom.len());
    // `bytes()` parcourt les octets : un caractère accentué (2 octets UTF-8, ≥ 0x80) tombe hors des plages.
    // `matches!` teste un motif : ici trois plages d'octets ASCII.
    let caracteres_ok = nom
        .bytes()
        .all(|o| matches!(o, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    if longueur_ok && caracteres_ok {
        Ok(())
    } else {
        Err(Erreur::NomInvalide)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepte_les_noms_du_homelab() {
        for nom in [
            "grafana_admin_password",
            "serveur_http_password",
            "candidatures_password",
            "gmail_mot_de_passe",
        ] {
            assert_eq!(valider(nom), Ok(()), "{nom}");
        }
    }

    #[test]
    fn accepte_les_bornes_de_longueur() {
        assert_eq!(valider("a"), Ok(()));
        assert_eq!(valider(&"z".repeat(LONGUEUR_MAX)), Ok(()));
        assert_eq!(valider("0_9"), Ok(()));
    }

    #[test]
    fn refuse_ce_qui_sort_de_la_regle() {
        let trop_long = "a".repeat(LONGUEUR_MAX + 1);
        for nom in [
            "",
            trop_long.as_str(),
            "../x",
            "a/b",
            "A",
            "é",
            "nom.txt",
            ".cache",
            "a b",
            "a-b",
            "a\0",
        ] {
            assert_eq!(valider(nom), Err(Erreur::NomInvalide), "{nom:?}");
        }
    }
}
