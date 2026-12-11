//! Le programme `coffre`. En V0.0, il n'a pas encore de commande : elles arrivent en V0.2.
//! Utilisé par : Piotr, en ligne de commande. La logique est dans la bibliothèque (`lib.rs`).

fn main() {
    // `env!` lit la version du `Cargo.toml` à la compilation.
    eprintln!(
        "coffre {} : pas encore de commande (elles arrivent en V0.2)",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2);
}
