//! Les commandes de `coffre` : `init`, `ajouter`, `generer`, `lister`, `supprimer`,
//! `changer-mot-de-passe`, `importer` (V0.2), `deverrouiller` et `verrouiller` (V0.3). Chacune demande ce
//! qu'il faut, appelle la bibliothèque, écrit le coffre (ou le dossier des secrets en mémoire).
//! Utilisé par : `main.rs`, qui lit les arguments et appelle ici la fonction de la commande.
//! Ne lit pas les arguments (c'est `main.rs`), ne chiffre rien lui-même (c'est `crypto.rs`), n'écrit le
//! coffre que par `fichier.rs`.
//!
//! Règle de sécurité de tout le module : un mot de passe ou une valeur saisie vit dans un `Zeroizing` (effacé
//! à la libération) ou dans un `Secret` ; aucun message ne contient jamais une valeur ni un mot de passe.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
// `AsFd` : emprunter le descripteur de fichier (le numéro du noyau) de l'entrée standard ; `AsRawFd` :
// lire ce numéro, pour le passer aux fonctions C de `libc` (`tcgetattr`, `tcsetattr`).
use std::os::fd::{AsFd, AsRawFd};
// `custom_flags` : passer à `open(2)` un drapeau que la bibliothèque standard n'a pas (`O_NOFOLLOW`).
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::contenu::{Entrees, VALEUR_MAX};
use crate::crypto::{self, Cle};
use crate::entete::{Entete, Parametres, TAILLE_SEL};
use crate::erreur::Erreur;
use crate::fichier;
use crate::nom;
use crate::secret::Secret;
use crate::tmpfs;

/// Octets tirés au hasard par `generer` : 32 octets = 256 bits, écrits en 64 caractères hexadécimaux.
pub const OCTETS_GENERES: usize = 32;

/// Les réglages d'Argon2id d'essai : le minimum des bornes (64 MiB, 1 passe, 1 voie). Ils ne protègent
/// rien : seulement les coffres fictifs des tests. N'existe que dans le build de développement.
#[cfg(debug_assertions)]
const PARAMETRES_ESSAI: Parametres = Parametres {
    m: crate::entete::M_MIN,
    t: crate::entete::T_MIN,
    p: crate::entete::P_MIN,
};

/// Où lire les mots de passe et les valeurs.
#[derive(Clone, Copy)]
pub enum Saisie {
    /// Le terminal (`/dev/tty`), sans écho : ce qu'on tape ne s'affiche pas. Le cas normal.
    Terminal,
    /// L'entrée standard, une ligne par question, dans l'ordre des questions (option
    /// `--mot-de-passe-stdin`, pour les tests).
    EntreeStandard,
}

impl Saisie {
    /// Pose `question` et rend la réponse, sans le retour à la ligne final.
    /// Erreurs : `Systeme` si la lecture échoue (pas de terminal, par exemple), `Refus` (voir
    /// `lire_une_ligne`).
    fn demander(self, question: &str) -> Result<Zeroizing<Vec<u8>>, Erreur> {
        match self {
            Saisie::Terminal => demander_au_terminal(question),
            Saisie::EntreeStandard => {
                // La question sur stderr : stdout reste réservé au résultat (`lister`).
                eprintln!("{question}");
                // `as_fd` emprunte le descripteur 0, `try_clone_to_owned` le duplique (`dup(2)`) : un
                // `File` qui partage la position de lecture de l'entrée standard, et qu'on lit sans tampon.
                let entree = File::from(
                    io::stdin()
                        .as_fd()
                        .try_clone_to_owned()
                        .map_err(echec_saisie)?,
                );
                lire_une_ligne(&entree)
            }
        }
    }
}

/// Pose `question` sur le terminal et lit la réponse sans l'afficher.
///
/// Pourquoi pas une crate (`rpassword`, jusqu'en V0.3) : elle accumulait la saisie dans un `String` qui
/// grandit par réallocations, et chaque ancien bloc était rendu à l'allocateur sans être effacé (copies
/// partielles du mot de passe en mémoire). Ici la saisie va dans le tampon de `lire_une_ligne`, réservé une
/// fois pour toutes.
/// `/dev/tty` désigne le terminal du processus, même si l'entrée ou la sortie standard sont redirigées.
/// Erreurs : `Systeme` (pas de terminal, réglage impossible), et celles de `lire_une_ligne`.
fn demander_au_terminal(question: &str) -> Result<Zeroizing<Vec<u8>>, Erreur> {
    let terminal = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(echec_saisie)?;
    let reponse = {
        // L'écho est coupé AVANT d'afficher la question : rien de ce qui est tapé ensuite ne s'affiche.
        let _sans_echo = SansEcho::couper(&terminal)?;
        // `Write` existe pour `&File` : on écrit à travers un emprunt partagé, comme pour la lecture.
        (&terminal)
            .write_all(question.as_bytes())
            .map_err(echec_saisie)?;
        lire_une_ligne(&terminal)
        // Fin du bloc : `_sans_echo` est libéré, son `Drop` remet l'écho (même après une erreur).
    };
    // Entrée n'a pas été affichée (pas d'écho) : on passe à la ligne nous-mêmes.
    (&terminal).write_all(b"\n").map_err(echec_saisie)?;
    reponse
}

/// Le terminal sans écho, le temps d'une saisie. Sa création coupe l'écho ; sa libération (`Drop`) remet
/// le réglage d'origine, que la saisie ait réussi, échoué, ou que le programme panique (Rust libère les
/// variables en remontant une panique).
///
/// Le mode ligne (`ICANON`) est gardé : le noyau gère l'effacement (retour arrière) et ne rend la ligne
/// qu'après Entrée. Ctrl-C (`ISIG`) tue le programme sans passer par `Drop` : bash et zsh remettent alors
/// eux-mêmes le réglage du terminal, comme après toute commande tuée par un signal.
/// La durée de vie `'a` : la garde emprunte le terminal, Rust interdit donc de le fermer avant elle.
struct SansEcho<'a> {
    terminal: &'a File,
    origine: libc::termios,
}

impl<'a> SansEcho<'a> {
    /// Lit le réglage du terminal, le garde, puis coupe l'écho. Erreur `Systeme` si ce n'est pas un terminal.
    fn couper(terminal: &'a File) -> Result<SansEcho<'a>, Erreur> {
        let fd = terminal.as_raw_fd();
        // SÛR : `termios` est une structure C faite seulement d'entiers ; tout à zéro est une valeur valide.
        let mut origine: libc::termios = unsafe { std::mem::zeroed() };
        // SÛR : `fd` est ouvert (emprunté à `terminal`, vivant pendant tout l'appel) ; `origine` est du type
        // exact que `tcgetattr` remplit. Retour vérifié : on n'utilise `origine` que si l'appel a réussi.
        if unsafe { libc::tcgetattr(fd, &mut origine) } == -1 {
            return Err(echec_saisie(io::Error::last_os_error()));
        }
        let mut sans_echo = origine;
        // `&= !ECHO` : met à 0 le seul bit `ECHO`, les autres réglages restent tels quels.
        sans_echo.c_lflag &= !libc::ECHO;
        // SÛR : même descripteur ouvert ; `sans_echo` est une copie modifiée d'une structure valide, lue
        // seulement par le noyau. `TCSANOW` : tout de suite. Retour vérifié.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &sans_echo) } == -1 {
            return Err(echec_saisie(io::Error::last_os_error()));
        }
        Ok(SansEcho { terminal, origine })
    }
}

impl Drop for SansEcho<'_> {
    fn drop(&mut self) {
        // SÛR : le descripteur est ouvert (l'emprunt `'a` le garantit) ; `origine` a été remplie par
        // `tcgetattr` dans `couper`. Retour vérifié : `drop` ne peut pas rendre d'erreur, on prévient.
        if unsafe { libc::tcsetattr(self.terminal.as_raw_fd(), libc::TCSANOW, &self.origine) } == -1
        {
            eprintln!("coffre : l'écho du terminal n'a pas pu être remis (tape `stty echo`)");
        }
    }
}

/// Lit une ligne sur `entree` (l'entrée standard ou le terminal), octet par octet, dans un tampon réservé
/// une fois pour toutes.
///
/// Pourquoi pas `io::stdin().read_line` : `stdin()` garde un tampon caché de 8 KiB, qui contiendrait une
/// copie des réponses et ne serait jamais effacé. Ici on lit directement le descripteur, un octet à la
/// fois : on ne lit jamais au-delà du `\n`, et aucune copie ne reste ailleurs que dans `ligne`.
/// Pourquoi réserver `VALEUR_MAX` d'avance : un `Vec` qui grandit se réalloue et laisse l'ancienne copie
/// derrière lui, jamais effacée. Celui-ci ne grandit jamais : au-delà de `VALEUR_MAX`, c'est un refus.
/// `mut entree: &File` : `Read` existe pour `&File` ; on lit à travers un emprunt, sans posséder le fichier.
/// Erreurs : `Refus` si la ligne dépasse 64 KiB (la plus grande valeur que le coffre accepte) ou si la
/// saisie est finie avant la réponse ; `Systeme`.
fn lire_une_ligne(mut entree: &File) -> Result<Zeroizing<Vec<u8>>, Erreur> {
    let mut ligne = Zeroizing::new(Vec::with_capacity(VALEUR_MAX));
    let mut octet = Zeroizing::new([0u8; 1]);
    loop {
        // `read` rend le nombre d'octets lus : 0 = fin des données (tube fermé, Ctrl-D au terminal).
        if entree.read(&mut octet[..]).map_err(echec_saisie)? == 0 {
            if ligne.is_empty() {
                return Err(Erreur::Refus("saisie terminée avant la réponse"));
            }
            return Ok(ligne);
        }
        if octet[0] == b'\n' {
            return Ok(ligne);
        }
        if ligne.len() == VALEUR_MAX {
            return Err(Erreur::Refus("saisie de plus de 64 KiB"));
        }
        ligne.push(octet[0]);
    }
}

/// Longueur minimale d'un mot de passe maître NEUF, en caractères. Décision de Piotr du 12/12/2026 : tout le
/// modèle « dépôt ou sauvegarde volés » repose sur ce mot de passe, qu'un attaquant peut essayer hors ligne.
/// Seulement pour `init` et `changer-mot-de-passe` : un coffre existant s'ouvre toujours.
pub const MOT_DE_PASSE_MIN: usize = 12;

/// Nombre de caractères d'un mot de passe : « é » compte pour 1, pas pour ses 2 octets UTF-8.
/// `from_utf8` regarde les octets sur place (aucune copie du mot de passe). Des octets qui ne sont pas de
/// l'UTF-8 valide (rare : un clavier produit de l'UTF-8) sont comptés un par un.
fn nombre_de_caracteres(mot_de_passe: &[u8]) -> usize {
    std::str::from_utf8(mot_de_passe).map_or(mot_de_passe.len(), |texte| texte.chars().count())
}

/// Demande un NOUVEAU mot de passe maître deux fois. Refuse s'il fait moins de `MOT_DE_PASSE_MIN`
/// caractères, ou si les deux saisies diffèrent (une faute de frappe invisible, sans écho, rendrait le
/// coffre impossible à rouvrir).
fn nouveau_mot_de_passe(
    saisie: Saisie,
    question: &str,
    confirmation: &str,
) -> Result<Zeroizing<Vec<u8>>, Erreur> {
    let premier = saisie.demander(question)?;
    let second = saisie.demander(confirmation)?;
    // Le message ne dit pas la longueur tapée : même elle renseignerait sur le mot de passe.
    if nombre_de_caracteres(&premier) < MOT_DE_PASSE_MIN {
        return Err(Erreur::Refus(
            "mot de passe maître trop court : 12 caractères au moins",
        ));
    }
    if *premier != *second {
        return Err(Erreur::Refus("les deux saisies du mot de passe diffèrent"));
    }
    Ok(premier)
}

/// Les réglages d'Argon2id d'un coffre NEUF (`init`, `changer-mot-de-passe`) : `crypto::PARAMETRES`.
/// Les autres commandes relisent ceux de l'en-tête du fichier.
pub fn parametres_neufs() -> Parametres {
    // `#[cfg(debug_assertions)]` : ce bloc n'existe que dans le build de développement (`cargo build`,
    // `cargo test`). Le build `--release`, celui que Piotr installe, ne le contient pas : la variable n'y a
    // aucun effet. Avec la variable, les tests créent des coffres à 64 MiB au lieu de 2 GiB (et ~50 ms au
    // lieu de 2 s) : des dizaines de tests peuvent tourner en parallèle.
    #[cfg(debug_assertions)]
    if std::env::var_os("COFFRE_PARAMETRES_ESSAI").is_some() {
        eprintln!(
            "coffre : ATTENTION : COFFRE_PARAMETRES_ESSAI est posée : Argon2 au minimum (64 MiB), pour les tests seulement"
        );
        return PARAMETRES_ESSAI;
    }
    crypto::PARAMETRES
}

/// Dérive la clé d'un NOUVEAU mot de passe avec un sel donné et les réglages neufs, puis chiffre `entrees`.
/// Sortie : le fichier complet, prêt à écrire. Utilisé par `init` et `changer-mot-de-passe`.
fn chiffrer_avec(mdp: &[u8], sel: &[u8; TAILLE_SEL], entrees: &Entrees) -> Result<Vec<u8>, Erreur> {
    let parametres = parametres_neufs();
    let cle = crypto::deriver(mdp, sel, &parametres)?;
    crypto::chiffrer(&cle, &parametres, sel, entrees)
}

/// Un coffre ouvert : son chemin, sa liste, sa clé et son en-tête. Garder la clé et l'en-tête permet de
/// le réécrire avec la même clé et le même sel, sans relancer Argon2 (décision D7).
/// `lu` : les octets (chiffrés) du fichier tel qu'il était à l'ouverture, pour voir à l'écriture si une
/// autre commande l'a changé entre-temps (`remplacer`).
struct Ouvert {
    chemin: PathBuf,
    lu: Vec<u8>,
    entrees: Entrees,
    cle: Cle,
    entete: Entete,
}

/// Ouvre le coffre de `COFFRE_FICHIER` : lit le fichier, PUIS demande le mot de passe maître (un fichier
/// absent ou mal protégé est refusé avant qu'on tape quoi que ce soit), puis déchiffre.
/// Erreurs : celles de `fichier::chemin_depuis_env`, `fichier::lire`, de la saisie et de `crypto::ouvrir`.
fn ouvrir(saisie: Saisie) -> Result<Ouvert, Erreur> {
    let chemin = fichier::chemin_depuis_env()?;
    let octets = fichier::lire(&chemin)?;
    let mdp = saisie.demander("Mot de passe maître : ")?;
    let (entrees, cle, entete) = crypto::ouvrir(&mdp, &octets)?;
    Ok(Ouvert {
        chemin,
        lu: octets,
        entrees,
        cle,
        entete,
    })
}

impl Ouvert {
    /// Rechiffre la liste avec la même clé, les mêmes réglages et le même sel (un nonce neuf est tiré par
    /// `chiffrer`), puis remplace le fichier de façon atomique.
    fn enregistrer(&self) -> Result<(), Erreur> {
        let octets = crypto::chiffrer(
            &self.cle,
            &self.entete.parametres,
            &self.entete.sel,
            &self.entrees,
        )?;
        self.remplacer(&octets)
    }

    /// Remplace le fichier du coffre par `octets`, sauf s'il a changé depuis l'ouverture.
    ///
    /// Pourquoi : entre l'ouverture et l'écriture, Piotr tape, Argon2 tourne (~2 s). Une autre commande
    /// lancée pendant ce temps (un `ajouter` dans un second terminal) aurait été écrasée sans un mot.
    /// Limite : entre cette relecture et le remplacement, il reste une fenêtre de quelques microsecondes
    /// (au lieu de plusieurs secondes) ; seul un verrou sur le fichier la fermerait.
    /// Erreurs : `Refus` si le fichier a changé (rien n'est écrit), et celles de `fichier::lire` et
    /// `fichier::ecrire`.
    fn remplacer(&self, octets: &[u8]) -> Result<(), Erreur> {
        if fichier::lire(&self.chemin)? != self.lu {
            return Err(Erreur::Refus(
                "le coffre a changé pendant la commande : recommence",
            ));
        }
        fichier::ecrire(&self.chemin, octets)
    }

    /// Refuse un nom déjà présent, sauf si l'utilisateur a demandé `--remplacer`.
    fn refuser_si_present(&self, nom: &str, remplacer: bool) -> Result<(), Erreur> {
        if self.entrees.contains_key(nom) && !remplacer {
            return Err(Erreur::Refus(
                "ce secret existe déjà (ajoute --remplacer pour le remplacer)",
            ));
        }
        Ok(())
    }
}

/// `coffre init` : crée un coffre vide, protégé par un nouveau mot de passe maître.
/// Erreurs : coffre déjà existant (`Fichier`), saisies vides ou différentes (`Refus`), celles d'Argon2 et
/// de l'écriture.
pub fn init(saisie: Saisie) -> Result<(), Erreur> {
    let chemin = fichier::chemin_depuis_env()?;
    // Refus précoce, avant de faire taper deux fois le mot de passe. `fichier::creer` refuse aussi, sans
    // fenêtre de course : c'est lui la vraie garantie de ne jamais écraser un coffre.
    if fs::symlink_metadata(&chemin).is_ok() {
        return Err(Erreur::Fichier("le coffre existe déjà"));
    }
    let mdp = nouveau_mot_de_passe(
        saisie,
        "Nouveau mot de passe maître : ",
        "Nouveau mot de passe maître (encore) : ",
    )?;
    // Sécurité : un sel neuf, tiré au hasard, pour chaque coffre.
    let octets = chiffrer_avec(&mdp, &crypto::nouveau_sel()?, &Entrees::new())?;
    fichier::creer(&chemin, &octets)
}

/// `coffre ajouter <nom> [--remplacer]` : enregistre une valeur tapée sans écho.
/// Erreurs : nom invalide, coffre illisible ou mauvais mot de passe, nom déjà présent sans `remplacer`,
/// valeur vide.
pub fn ajouter(saisie: Saisie, nom: &str, remplacer: bool) -> Result<(), Erreur> {
    nom::valider(nom)?;
    let mut coffre = ouvrir(saisie)?;
    // Avant de demander la valeur : on ne fait pas taper un secret pour le refuser ensuite.
    coffre.refuser_si_present(nom, remplacer)?;
    let valeur = saisie.demander("Valeur du secret : ")?;
    if valeur.is_empty() {
        return Err(Erreur::Refus("valeur vide"));
    }
    coffre
        .entrees
        .insert(nom.to_string(), Secret::copier(&valeur));
    coffre.enregistrer()
}

/// `coffre generer <nom> [--remplacer]` : comme `ajouter`, mais la valeur est tirée au hasard
/// (`OCTETS_GENERES` octets, écrits en hexadécimal minuscule). Elle n'est JAMAIS affichée : on la lira
/// dans le tmpfs après `deverrouiller`.
pub fn generer(saisie: Saisie, nom: &str, remplacer: bool) -> Result<(), Erreur> {
    nom::valider(nom)?;
    let mut coffre = ouvrir(saisie)?;
    coffre.refuser_si_present(nom, remplacer)?;
    let octets = crypto::octets_au_hasard::<OCTETS_GENERES>()?;
    let valeur = en_hexadecimal(&octets[..]);
    coffre
        .entrees
        .insert(nom.to_string(), Secret::copier(&valeur));
    coffre.enregistrer()
}

/// Écrit des octets en hexadécimal minuscule (2 caractères par octet : `0x9f` → `9f`), dans un tampon
/// réservé à sa taille finale (aucune réallocation) et effacé à la libération.
fn en_hexadecimal(octets: &[u8]) -> Zeroizing<Vec<u8>> {
    const CHIFFRES: &[u8; 16] = b"0123456789abcdef";
    let mut hex = Zeroizing::new(Vec::with_capacity(octets.len() * 2));
    for o in octets {
        // `>> 4` : les 4 bits de gauche ; `& 0x0f` : les 4 bits de droite. Chacun vaut de 0 à 15.
        hex.push(CHIFFRES[usize::from(o >> 4)]);
        hex.push(CHIFFRES[usize::from(o & 0x0f)]);
    }
    hex
}

/// `coffre lister` : les noms des secrets, un par ligne, triés (la `BTreeMap` les garde triés). Jamais
/// les valeurs.
pub fn lister(saisie: Saisie) -> Result<(), Erreur> {
    let coffre = ouvrir(saisie)?;
    // `writeln!` plutôt que `println!` : `println!` panique si la sortie est fermée (`coffre lister | head`).
    let mut sortie = io::stdout().lock();
    for nom in coffre.entrees.keys() {
        writeln!(sortie, "{nom}").map_err(|e| Erreur::Systeme {
            action: "écrire la liste",
            genre: e.kind(),
        })?;
    }
    Ok(())
}

/// `coffre supprimer <nom>` : retire un secret. Erreur `Refus` si le nom n'existe pas.
pub fn supprimer(saisie: Saisie, nom: &str) -> Result<(), Erreur> {
    let mut coffre = ouvrir(saisie)?;
    // `remove` rend l'ancienne valeur (`Some`), aussitôt libérée donc effacée ; `None` si le nom est absent.
    if coffre.entrees.remove(nom).is_none() {
        return Err(Erreur::Refus("secret introuvable"));
    }
    coffre.enregistrer()
}

/// `coffre changer-mot-de-passe` : même contenu, nouveau mot de passe, NOUVEAU sel, réglages neufs.
/// Pourquoi un nouveau sel : avec l'ancien, deux versions du fichier partageraient le sel, et un attaquant
/// qui aurait gardé l'ancienne pourrait comparer ses calculs. Pourquoi les réglages neufs : c'est l'occasion
/// de passer un vieux coffre aux réglages actuels de `crypto::PARAMETRES`.
pub fn changer_mot_de_passe(saisie: Saisie) -> Result<(), Erreur> {
    let coffre = ouvrir(saisie)?;
    let mdp = nouveau_mot_de_passe(
        saisie,
        "Nouveau mot de passe maître : ",
        "Nouveau mot de passe maître (encore) : ",
    )?;
    let octets = chiffrer_avec(&mdp, &crypto::nouveau_sel()?, &coffre.entrees)?;
    coffre.remplacer(&octets)
}

/// `coffre importer <dossier>` : migration unique depuis l'ancien dossier de secrets (un fichier par
/// secret). Tout ou rien : chaque fichier est lu et vérifié, et le coffre n'est écrit qu'une fois, à la
/// fin. Un seul refus, et rien n'est importé. Les fichiers d'origine ne sont jamais modifiés.
/// Erreurs : un fichier refusé (voir `lire_un_fichier`), un nom déjà présent dans le coffre, et celles de
/// l'ouverture et de l'écriture.
pub fn importer(saisie: Saisie, dossier: &Path) -> Result<(), Erreur> {
    // Les fichiers d'abord : un dossier refusé l'est avant qu'on tape le mot de passe.
    let mut nouveaux = Entrees::new();
    for entree in fs::read_dir(dossier).map_err(echec_import)? {
        let entree = entree.map_err(echec_import)?;
        match lire_un_fichier(&entree) {
            Ok((nom, valeur)) => {
                nouveaux.insert(nom, valeur);
            }
            Err(refus) => {
                // Le NOM du fichier aide à trouver lequel corriger ; ce n'est pas un secret. `{:?}`
                // échappe les caractères de contrôle qu'il pourrait contenir.
                eprintln!("coffre : fichier refusé : {:?}", entree.file_name());
                return Err(refus);
            }
        }
    }
    let mut coffre = ouvrir(saisie)?;
    for nom in nouveaux.keys() {
        if coffre.entrees.contains_key(nom) {
            eprintln!("coffre : déjà dans le coffre : {nom}");
            return Err(Erreur::Refus(
                "un secret du dossier existe déjà dans le coffre : rien n'est importé",
            ));
        }
    }
    // `append` déplace toutes les entrées de `nouveaux` dans le coffre (sans copier les valeurs).
    coffre.entrees.append(&mut nouveaux);
    coffre.enregistrer()?;
    eprintln!(
        "coffre : import réussi. Les fichiers d'origine sont toujours en clair sur le disque : supprime-les \
         après vérification (coffre lister, coffre deverrouiller), puis change ces mots de passe (README, \
         « Ce que le coffre ne protège pas »)."
    );
    Ok(())
}

/// `coffre deverrouiller` : ouvre le coffre et dépose chaque secret dans `$XDG_RUNTIME_DIR/coffre/`, un
/// tmpfs (en mémoire, jamais sur le disque), où Docker Compose les monte dans les conteneurs. Un secret
/// retiré du coffre disparaît de ce dossier (`tmpfs::deposer`).
/// Erreurs : `XDG_RUNTIME_DIR` absente ou relative, pas un tmpfs (`Tmpfs`), et celles de l'ouverture.
pub fn deverrouiller(saisie: Saisie) -> Result<(), Erreur> {
    // Le dossier d'abord : une variable absente est refusée avant qu'on tape le mot de passe.
    let dossier = tmpfs::dossier_depuis_env()?;
    // Un avertissement, pas un refus : le PC de Piotr n'a que zram, mais un swap sur disque peut s'ajouter.
    // `/proc/swaps` illisible (rare) : on ne sait pas, on ne dit rien.
    if fs::read_to_string("/proc/swaps").is_ok_and(|texte| swap_sur_disque(&texte)) {
        eprintln!(
            "coffre : AVERTISSEMENT : un swap sur disque est actif (/proc/swaps) : les pages du tmpfs et de \
             ce processus, donc des secrets en clair, peuvent y être écrites. Préfère zram, ou un swap chiffré."
        );
    }
    // Bloc : à sa fin, le coffre ouvert (liste en clair, clé) est libéré, donc effacé. Le mot de passe et
    // le texte déchiffré l'ont déjà été, à la fin de `ouvrir` et de `crypto::dechiffrer`.
    {
        let coffre = ouvrir(saisie)?;
        match tmpfs::deposer(&dossier, &coffre.entrees) {
            // Échec du système en route (écriture d'un secret…) : ne pas laisser un dossier à moitié
            // rempli. Les refus (`Tmpfs`, `NomInvalide`) arrivent AVANT toute écriture et ne touchent à
            // rien : on n'efface pas, par exemple, un dossier inattendu qu'on vient de refuser.
            // `e @ motif` : donne le nom `e` à la valeur qui correspond au motif.
            Err(e @ Erreur::Systeme { .. }) => {
                if tmpfs::effacer(&dossier).is_err() {
                    eprintln!(
                        "coffre : le dossier des secrets n'a pas pu être effacé : lance `coffre verrouiller`"
                    );
                }
                return Err(e);
            }
            resultat => resultat?,
        }
    }
    // Feature `point-de-controle` (test de mémoire seulement, jamais dans le binaire installé) : ici, plus
    // aucune valeur en clair n'est censée rester en mémoire. Le processus s'arrête lui-même ;
    // `scripts/test-memoire.py` lit alors sa mémoire et y cherche le secret et le mot de passe.
    #[cfg(feature = "point-de-controle")]
    point_de_controle();
    Ok(())
}

/// Vrai si `/proc/swaps` (son texte, passé en entrée) montre un swap actif autre que zram.
///
/// Le swap, c'est la mémoire que le noyau écrit sur un disque quand la RAM manque : un secret du tmpfs ou
/// de la mémoire de `coffre` pourrait y finir, en clair, et y rester après l'arrêt du PC. zram
/// (`/dev/zram0`…) est un swap compressé EN MÉMOIRE : il ne touche jamais le disque.
/// Format (`man 5 proc_swaps`) : une ligne d'en-tête (`Filename Type Size…`), puis un swap par ligne, son
/// chemin en premier champ. Pure : les tests lui passent le texte qu'ils veulent.
fn swap_sur_disque(swaps: &str) -> bool {
    swaps
        .lines()
        .skip(1) // l'en-tête
        .filter_map(|ligne| ligne.split_whitespace().next())
        .any(|chemin| !chemin.starts_with("/dev/zram"))
}

/// Arrête le processus (SIGSTOP) jusqu'à ce qu'un autre le réveille (SIGCONT) ou le tue (SIGKILL).
/// N'existe qu'avec la feature `point-de-controle`.
#[cfg(feature = "point-de-controle")]
fn point_de_controle() {
    // SÛR : `raise` envoie un signal au processus lui-même ; aucun pointeur, aucune mémoire touchée.
    // SIGSTOP ne peut être ni intercepté ni ignoré. 0 = signal envoyé ; sinon on s'arrête net, car le test
    // de mémoire ne doit pas croire qu'il a lu un processus arrêté au bon endroit.
    let retour = unsafe { libc::raise(libc::SIGSTOP) };
    assert_eq!(retour, 0, "raise(SIGSTOP) a échoué");
}

/// `coffre verrouiller` : efface le dossier des secrets déverrouillés (des zéros sur chaque fichier, puis
/// suppression). Sans mot de passe : retirer des secrets de la mémoire ne doit jamais être bloqué.
/// Dossier absent : rien à faire, pas une erreur. Erreurs : celles de `tmpfs::dossier_depuis_env` et
/// `tmpfs::effacer`.
pub fn verrouiller() -> Result<(), Erreur> {
    tmpfs::effacer(&tmpfs::dossier_depuis_env()?)
}

/// Lit un fichier du dossier d'import. Sortie : (nom du secret = nom du fichier, valeur = son contenu,
/// OCTET POUR OCTET, retour à la ligne final compris : les apps lisent ces fichiers tels quels).
/// Erreurs : `Refus` (pas un fichier ordinaire, vide ou plus de 64 KiB), `NomInvalide`, `Systeme`.
fn lire_un_fichier(entree: &fs::DirEntry) -> Result<(String, Secret), Erreur> {
    // `DirEntry::file_type` ne suit pas les liens : un lien symbolique est vu comme un lien, donc refusé.
    if !entree.file_type().map_err(echec_import)?.is_file() {
        return Err(Erreur::Refus(
            "importer n'accepte que des fichiers ordinaires (ni lien, ni dossier)",
        ));
    }
    // `into_string` échoue si le nom n'est pas de l'UTF-8 : un tel nom est forcément invalide.
    let nom = entree
        .file_name()
        .into_string()
        .map_err(|_| Erreur::NomInvalide)?;
    nom::valider(&nom)?;
    // `O_NOFOLLOW` : si le fichier a été remplacé par un lien depuis la vérification, `open` échoue.
    // `O_NONBLOCK` : s'il a été remplacé par un tube nommé (FIFO), `open` ne reste pas bloqué à attendre
    // un écrivain. Sans effet sur un fichier ordinaire.
    let mut fichier = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(entree.path())
        .map_err(echec_import)?;
    // Les informations du fichier OUVERT (le descripteur), pas du nom : rien n'a pu être substitué entre
    // ce contrôle et la lecture.
    let infos = fichier.metadata().map_err(echec_import)?;
    if !infos.is_file() {
        return Err(Erreur::Refus(
            "importer n'accepte que des fichiers ordinaires (ni lien, ni dossier)",
        ));
    }
    let taille = infos.len();
    if taille == 0 || taille > VALEUR_MAX as u64 {
        return Err(Erreur::Refus("fichier vide ou de plus de 64 KiB"));
    }
    // `read_exact` remplit le tampon directement, à sa taille exacte : pas de tampon intermédiaire (comme
    // celui de `read_to_end`) qui garderait une copie de la valeur.
    let mut valeur = Zeroizing::new(vec![0u8; taille as usize]);
    fichier.read_exact(&mut valeur).map_err(echec_import)?;
    Ok((nom, Secret::copier(&valeur)))
}

/// Traduit une erreur de lecture du terminal ou de l'entrée standard (sans détail : seulement le genre).
fn echec_saisie(e: io::Error) -> Erreur {
    Erreur::Systeme {
        action: "lire la saisie",
        genre: e.kind(),
    }
}

/// Traduit une erreur de lecture du dossier à importer.
fn echec_import(e: io::Error) -> Erreur {
    Erreur::Systeme {
        action: "lire le dossier à importer",
        genre: e.kind(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexadecimal_minuscule_deux_caracteres_par_octet() {
        assert_eq!(
            en_hexadecimal(&[0x00, 0x9f, 0xff, 0x0a]).as_slice(),
            b"009fff0a"
        );
        assert!(en_hexadecimal(&[]).is_empty());
    }

    // Des textes de `/proc/swaps` (`man 5 proc_swaps`) : une ligne d'en-tête, puis un swap actif par ligne.
    const EN_TETE: &str = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";

    #[test]
    fn swap_sur_disque_ignore_zram_et_l_absence_de_swap() {
        assert!(!swap_sur_disque(""));
        assert!(!swap_sur_disque(EN_TETE));
        let zram = format!("{EN_TETE}/dev/zram0  partition\t4194300\t0\t100\n");
        assert!(!swap_sur_disque(&zram));
    }

    #[test]
    fn swap_sur_disque_voit_une_partition_ou_un_fichier() {
        for ligne in [
            "/dev/nvme0n1p3  partition\t8388604\t0\t-2\n",
            "/swapfile  file\t2097148\t0\t-3\n",
            // `zram` ailleurs que dans `/dev/` n'est pas un swap en mémoire.
            "/srv/zram0  file\t2097148\t0\t-3\n",
        ] {
            assert!(swap_sur_disque(&format!("{EN_TETE}{ligne}")), "{ligne}");
            // Avec zram en plus : le disque compte quand même.
            let deux = format!("{EN_TETE}/dev/zram0  partition\t4194300\t0\t100\n{ligne}");
            assert!(swap_sur_disque(&deux), "{ligne}");
        }
    }

    // Sans `COFFRE_PARAMETRES_ESSAI`, un coffre neuf prend les réglages forts de `crypto::PARAMETRES`.
    // Les tests ne posent jamais cette variable dans leur propre processus, seulement dans les binaires
    // qu'ils lancent (`tests/commandes.rs`) : la précondition le vérifie.
    #[test]
    fn sans_la_variable_d_essai_les_reglages_sont_ceux_de_crypto() {
        assert!(std::env::var_os("COFFRE_PARAMETRES_ESSAI").is_none());
        assert_eq!(parametres_neufs(), crypto::PARAMETRES);
    }
}
