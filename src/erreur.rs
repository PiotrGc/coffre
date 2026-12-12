//! Les erreurs du coffre, en un seul type.
//! Utilisé par : tous les modules, et `main.rs` qui affiche le message (`Display`) sur stderr.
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
    /// Le déchiffrement a échoué : mauvais mot de passe, ou fichier modifié. On ne dit pas lequel des deux
    /// (le chiffrement authentifié ne permet pas de les distinguer, et c'est voulu).
    Dechiffrement,
    /// Le fichier du coffre est refusé (variable `COFFRE_FICHIER` absente, droits trop ouverts, déjà existant…).
    Fichier(&'static str),
    /// Le dossier en mémoire (tmpfs) où `deverrouiller` dépose les secrets est refusé.
    Tmpfs(&'static str),
    /// Une commande refusée pour une raison simple : saisies différentes, secret déjà présent ou
    /// introuvable, fichier à importer refusé… Le texte est affiché tel quel.
    Refus(&'static str),
    /// Une opération du système a échoué. `action` dit ce qu'on faisait, `genre` ce que le système a répondu.
    Systeme {
        action: &'static str,
        genre: std::io::ErrorKind,
    },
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
            Erreur::Dechiffrement => {
                write!(f, "mot de passe incorrect, ou fichier du coffre abîmé")
            }
            Erreur::Fichier(raison) => write!(f, "fichier du coffre refusé : {raison}"),
            Erreur::Tmpfs(raison) => {
                write!(f, "dossier des secrets déverrouillés refusé : {raison}")
            }
            Erreur::Refus(raison) => write!(f, "{raison}"),
            Erreur::Systeme { action, genre } => write!(f, "{action} : {genre}"),
        }
    }
}

// Rend `Erreur` utilisable partout où Rust attend une erreur standard (`Box<dyn Error>`, l'opérateur `?`).
impl std::error::Error for Erreur {}
