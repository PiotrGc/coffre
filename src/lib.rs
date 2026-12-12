//! Le coffre de secrets, en bibliothèque : toute la logique vit ici, `main.rs` ne fait que l'appeler.
//! Utilisé par : `main.rs`, et les tests d'intégration (`tests/`) à partir de la V0.2.
//! Pourquoi une bibliothèque séparée : les tests peuvent appeler chaque fonction directement.

// Garde-fou : la feature `point-de-controle` (test de mémoire) ouvre la mémoire du processus et l'arrête
// en plein travail. Elle ne doit JAMAIS produire un binaire `--release`, celui qu'on installe : avec elle,
// la compilation `--release` s'arrête ici, sur ce message.
#[cfg(all(feature = "point-de-controle", not(debug_assertions)))]
compile_error!(
    "la feature point-de-controle (test de mémoire) est interdite en --release : binaire à ne jamais installer"
);

pub mod commandes;
pub mod contenu;
pub mod crypto;
pub mod entete;
pub mod erreur;
pub mod fichier;
pub mod nom;
pub mod secret;
pub mod tmpfs;
