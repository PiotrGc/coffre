//! Les erreurs du coffre, en un seul type.
//! Utilisé par : tous les modules (`nom`, `contenu`, `entete`), et plus tard `main.rs` pour le message.
//! Aucune erreur ne contient jamais un secret, ni même un nom lu dans un fichier abîmé : seulement une raison
//! écrite dans le code.

use std::fmt;

/// Tout ce qui peut mal tourner en lisant ou en écrivant un coffre.
/// La raison (`&'static str`) est un texte fixe du code : jamais une donnée venue du fichier ou de l'utilisateur.
#[derive(Debug, PartialEq, Eq)]
pub enum Erreur {
    /// Un nom de secret hors de la règle `[a-z0-9_]`, 1 à 64 caractères.
    NomInvalide,
    /// La liste des secrets (le contenu une fois déchiffré) ne respecte pas le format.
    ContenuAbime(&'static str),
    /// L'en-tête du fichier ne respecte pas le format.
    EnteteAbime(&'static str),
}

// `Display` : le texte montré à Piotr. `Debug` (dérivé plus haut) sert aux tests et au développement.
impl fmt::Display for Erreur {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Erreur::NomInvalide => {
                write!(f, "nom invalide : 1 à 64 caractères parmi a-z, 0-9 et _")
            }
            Erreur::ContenuAbime(raison) => write!(f, "contenu du coffre abîmé : {raison}"),
            Erreur::EnteteAbime(raison) => write!(f, "en-tête du coffre abîmé : {raison}"),
        }
    }
}

// Rend `Erreur` utilisable partout où Rust attend une erreur standard (`Box<dyn Error>`, l'opérateur `?`).
impl std::error::Error for Erreur {}
