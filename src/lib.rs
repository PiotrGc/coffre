//! Le coffre de secrets, en bibliothèque : toute la logique vit ici, `main.rs` ne fait que l'appeler.
//! Utilisé par : `main.rs`, et les tests d'intégration (`tests/`) à partir de la V0.2.
//! Pourquoi une bibliothèque séparée : les tests peuvent appeler chaque fonction directement.

pub mod commandes;
pub mod contenu;
pub mod crypto;
pub mod entete;
pub mod erreur;
pub mod fichier;
pub mod nom;
pub mod secret;
pub mod tmpfs;
