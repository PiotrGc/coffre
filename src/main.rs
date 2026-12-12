//! Le programme `coffre` : ferme sa mémoire aux autres processus, lit les arguments, lance la commande et
//! traduit le résultat en code de sortie.
//! Utilisé par : Piotr, en ligne de commande. Toute la logique est dans la bibliothèque (`commandes.rs`).
//!
//! Codes de sortie : 0 succès ; 1 erreur d'usage (commande inconnue, argument manquant : l'aide courte est
//! affichée) ; 2 toute autre erreur (le message de l'`Erreur`, préfixé de `coffre : `, sur stderr).

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

use coffre::commandes::{self, Saisie};

/// L'aide courte, affichée par `coffre aide` (sur stdout) et après une erreur d'usage (sur stderr).
const AIDE: &str = "\
usage : coffre [--mot-de-passe-stdin] <commande>

commandes :
  init                          crée un coffre vide (mot de passe maître : 12 caractères au moins, demandé deux fois)
  ajouter <nom> [--remplacer]   enregistre une valeur tapée sans écho
  generer <nom> [--remplacer]   enregistre 32 octets tirés au hasard (64 caractères hexadécimaux)
  lister                        affiche les noms des secrets, triés
  supprimer <nom>               retire un secret
  changer-mot-de-passe          change le mot de passe maître (et le sel)
  importer <dossier>            importe un secret par fichier du dossier (tout ou rien)
  deverrouiller                 dépose les secrets dans $XDG_RUNTIME_DIR/coffre (un tmpfs)
  verrouiller                   efface $XDG_RUNTIME_DIR/coffre (sans mot de passe)
  aide                          affiche cette aide

noms : 1 à 64 caractères parmi a-z, 0-9 et _
variables : COFFRE_FICHIER, chemin absolu du coffre (obligatoire) ;
            XDG_RUNTIME_DIR, posée par systemd (deverrouiller, verrouiller)
--mot-de-passe-stdin : lit chaque saisie sur l'entrée standard, une ligne par question (tests)
";

fn main() -> ExitCode {
    // Tout au début, avant de lire le moindre secret.
    // `#[cfg(not(feature = …))]` : SAUF avec la feature `point-de-controle` (test de mémoire seulement,
    // jamais dans le binaire installé), où `scripts/test-memoire.py` doit pouvoir lire notre mémoire.
    #[cfg(not(feature = "point-de-controle"))]
    if let Err(e) = fermer_la_memoire() {
        eprintln!("coffre : fermer la mémoire du processus : {}", e.kind());
        return ExitCode::from(2);
    }

    // `args_os` et pas `args` : un argument qui n'est pas de l'UTF-8 (un nom de dossier exotique) ne fait
    // pas paniquer le programme. `skip(1)` saute le nom du programme lui-même.
    let mut arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    // L'option globale est acceptée à n'importe quelle place : on la retire, puis on regarde le reste.
    let avant = arguments.len();
    arguments.retain(|a| a != "--mot-de-passe-stdin");
    let saisie = if arguments.len() == avant {
        Saisie::Terminal
    } else {
        Saisie::EntreeStandard
    };

    // `to_str` rend `None` pour un argument qui n'est pas de l'UTF-8 : il ne correspond alors à aucun motif.
    let mots: Vec<Option<&str>> = arguments.iter().map(|a| a.to_str()).collect();
    // `match` sur une tranche : chaque motif décrit la forme exacte de la ligne de commande acceptée.
    let resultat = match mots.as_slice() {
        [Some("aide" | "--aide" | "-h" | "--help")] => {
            // `write!` plutôt que `print!` : `print!` panique si la sortie est fermée (`coffre aide | head
            // -0`). L'erreur est ignorée : l'aide n'avait alors personne à qui s'afficher.
            let _ = write!(io::stdout(), "{AIDE}");
            return ExitCode::SUCCESS;
        }
        [Some("init")] => commandes::init(saisie),
        [Some("ajouter"), Some(nom)] => commandes::ajouter(saisie, nom, false),
        [Some("ajouter"), Some(nom), Some("--remplacer")] => commandes::ajouter(saisie, nom, true),
        [Some("generer"), Some(nom)] => commandes::generer(saisie, nom, false),
        [Some("generer"), Some(nom), Some("--remplacer")] => commandes::generer(saisie, nom, true),
        [Some("lister")] => commandes::lister(saisie),
        [Some("supprimer"), Some(nom)] => commandes::supprimer(saisie, nom),
        [Some("changer-mot-de-passe")] => commandes::changer_mot_de_passe(saisie),
        // Le dossier est pris tel quel (`OsString`), même s'il n'est pas de l'UTF-8.
        [Some("importer"), _] => commandes::importer(saisie, Path::new(&arguments[1])),
        [Some("deverrouiller")] => commandes::deverrouiller(saisie),
        [Some("verrouiller")] => commandes::verrouiller(),
        _ => {
            eprint!("{AIDE}");
            return ExitCode::from(1);
        }
    };

    match resultat {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // `Display` de `Erreur` : un texte fixe du code, jamais une valeur ni un mot de passe.
            eprintln!("coffre : {e}");
            ExitCode::from(2)
        }
    }
}

/// Interdit les core dumps et ferme la mémoire du processus aux autres processus du compte.
///
/// `prctl(PR_SET_DUMPABLE, 0)` (`man 2 PR_SET_DUMPABLE`) : le processus devient « non vidable ». Effets :
/// pas de fichier `core` en cas de plantage (il contiendrait les secrets en clair), et `/proc/<pid>/mem`
/// ne peut plus être ouvert ni le processus tracé (`ptrace`) par un autre programme du même compte ; seul
/// un programme avec la capacité `CAP_SYS_PTRACE` (root sur l'hôte, en pratique) le peut encore.
/// Erreur : celle du système si l'appel échoue (le programme s'arrête alors, sans rien lire).
/// Absente avec la feature `point-de-controle` (voir `main`).
#[cfg(not(feature = "point-de-controle"))]
fn fermer_la_memoire() -> std::io::Result<()> {
    // Les arguments d'un appel C « variadique » (`prctl(int, ...)`) ne sont pas convertis : on les passe
    // dans le type que le noyau lit, `unsigned long`. 0 = `SUID_DUMP_DISABLE` ; les autres sont inutilisés.
    let (non_vidable, inutilise): (libc::c_ulong, libc::c_ulong) = (0, 0);
    // SÛR : `prctl` ne lit ni n'écrit la mémoire de notre programme pour cette option : il change un
    // drapeau du processus dans le noyau. Tous les arguments sont des entiers du bon type, aucun pointeur.
    // Le code de retour est vérifié juste après (-1 = échec, la raison est dans `errno`).
    let retour = unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            non_vidable,
            inutilise,
            inutilise,
            inutilise,
        )
    };
    if retour == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
