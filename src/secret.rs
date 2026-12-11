//! Le type `Secret` : une valeur sensible (un mot de passe), effacée de la mémoire quand on la libère.
//! Utilisé par : `contenu.rs` (la liste des secrets), plus tard le chiffrement et les commandes.
//! Remplace la crate `secrecy` (D19) : une vingtaine de lignes suffisent pour ce dont le coffre a besoin.

use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Une valeur secrète, rangée dans un `Box<[u8]>` à sa taille exacte.
///
/// Pourquoi `Box<[u8]>` et pas `Vec<u8>` : un `Vec` qui grandit se réalloue ailleurs et laisse
/// l'ancienne copie sur le tas, jamais effacée. Un `Box<[u8]>` a une taille fixe, il ne bouge pas
/// (doc de `zeroize`, `impl Zeroize for Box<[Z]>`).
///
/// Pas de `Clone`, pas de `PartialEq` : chaque copie serait une copie de plus à effacer, et on n'a pas
/// besoin de comparer deux secrets dans le coffre.
pub struct Secret(Box<[u8]>);

impl Secret {
    /// Copie `octets` dans un nouveau `Secret` de la même taille.
    /// L'appelant reste responsable d'effacer sa propre copie (`octets`).
    pub fn copier(octets: &[u8]) -> Secret {
        // `Box::from(&[u8])` réserve exactement `octets.len()` octets et les copie : pas de place en trop.
        Secret(Box::from(octets))
    }

    /// Donne accès aux octets du secret, en lecture seule.
    /// Le nom est long exprès : chaque appel se voit dans le code, comme `ExposeSecret` de `secrecy`.
    pub fn exposer(&self) -> &[u8] {
        &self.0
    }

    /// La taille du secret, en octets.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Vrai si le secret est vide (le format l'interdit, mais clippy demande cette méthode avec `len`).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

// `Drop` est appelé par Rust quand un `Secret` sort de portée : on écrit des zéros sur la valeur avant que
// la mémoire soit rendue. `zeroize` garantit que le compilateur ne supprime pas cette écriture « inutile ».
// Ce test-là (la mémoire est-elle vraiment vide après coup ?) est en V0.3 : il lit la mémoire du processus.
impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

// Marqueur sans méthode : il annonce que `Secret` s'efface tout seul à la libération (grâce au `Drop`
// ci-dessus). La doc de `zeroize` recommande ce couple pour un type qui contient toujours un secret,
// plutôt que d'implémenter `Zeroize`, qui laisserait un `Secret` rempli de zéros encore utilisable.
impl ZeroizeOnDrop for Secret {}

// `Debug` écrit à la main : la version dérivée afficherait les octets dans un `{:?}`, un `dbg!` ou un
// message de panique.
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Même la taille reste cachée : elle dirait déjà quelque chose du mot de passe.
        write!(f, "Secret([masqué])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn garde_la_valeur_et_sa_taille() {
        let s = Secret::copier(b"valeur-fictive");
        assert_eq!(s.exposer(), b"valeur-fictive");
        assert_eq!(s.len(), 14);
        assert!(!s.is_empty());
    }

    #[test]
    fn debug_ne_montre_jamais_la_valeur() {
        let s = Secret::copier(b"marqueur-fictif-42");
        let texte = format!("{s:?} {s:#?}");
        assert!(!texte.contains("marqueur"), "{texte}");
        assert!(texte.contains("masqué"), "{texte}");
    }

    // Vérifié à la compilation : si `Secret` n'implémentait plus `ZeroizeOnDrop`, ce test ne compilerait pas.
    #[test]
    fn s_efface_a_la_liberation() {
        fn exige<T: ZeroizeOnDrop>() {}
        exige::<Secret>();
    }
}
