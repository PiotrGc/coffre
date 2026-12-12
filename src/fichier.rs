//! Le fichier du coffre sur le disque : son chemin, sa lecture, son écriture atomique en `600` (V0.2).
//! Utilisé par : les commandes (`commandes.rs` : `init`, `ajouter`…), qui passent ici les octets déjà
//! chiffrés par `crypto.rs`.
//! Ne chiffre rien et ne regarde pas le contenu : il lit et écrit des octets opaques, en vérifiant le
//! chemin (D13 : variable `COFFRE_FICHIER`, chemin absolu), les droits (`600`) et l'atomicité (D14).

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
// Deux « traits » propres à Unix (absents sous Windows) : `OpenOptionsExt` ajoute `.mode()` pour choisir
// les droits d'un fichier à sa création et `.custom_flags()` pour les drapeaux d'`open(2)` sans équivalent
// dans la bibliothèque standard (`O_NOFOLLOW`) ; `PermissionsExt` ajoute `.mode()` pour lire ces droits.
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::erreur::Erreur;

/// Le nom de la variable d'environnement qui donne le chemin du coffre (D13).
pub const VARIABLE: &str = "COFFRE_FICHIER";

/// Taille maximale d'un coffre : 64 MiB. Un coffre réel fait quelques KiB (des dizaines de mots de passe
/// de quelques dizaines d'octets) ; 64 MiB, c'est déjà mille valeurs de 64 KiB (le maximum de `contenu.rs`).
/// La borne sert à refuser AVANT de lire un fichier démesuré, qui remplirait la mémoire.
pub const TAILLE_MAX: u64 = 64 * 1024 * 1024;

/// Les droits exigés : lecture et écriture pour le propriétaire, rien pour les autres (`rw-------`).
const DROITS: u32 = 0o600;

/// Transforme la valeur de `COFFRE_FICHIER` en chemin. Fonction pure (elle ne lit pas l'environnement
/// elle-même) : les tests lui passent n'importe quelle valeur sans toucher aux variables du processus.
///
/// Entrée : la valeur de la variable, `None` si elle n'existe pas. `OsString` et non `String` : un chemin
/// Linux peut contenir des octets qui ne sont pas de l'UTF-8.
/// Sortie : le chemin. Erreurs (`Fichier`) : variable absente ou vide (D13 : pas de chemin par défaut
/// caché), chemin relatif (il dépendrait du dossier où l'on lance la commande).
pub fn chemin_depuis(valeur: Option<OsString>) -> Result<PathBuf, Erreur> {
    // `unwrap_or_default` : `None` devient une chaîne vide, traitée comme une variable absente.
    let chemin = PathBuf::from(valeur.unwrap_or_default());
    if chemin.as_os_str().is_empty() {
        return Err(Erreur::Fichier("variable COFFRE_FICHIER absente"));
    }
    if chemin.is_relative() {
        return Err(Erreur::Fichier("COFFRE_FICHIER doit être un chemin absolu"));
    }
    Ok(chemin)
}

/// Le chemin du coffre, lu dans la variable d'environnement `COFFRE_FICHIER`. Erreurs : celles de
/// `chemin_depuis`.
pub fn chemin_depuis_env() -> Result<PathBuf, Erreur> {
    chemin_depuis(std::env::var_os(VARIABLE))
}

/// Lit tout le coffre (des octets chiffrés, que ce module ne regarde pas).
///
/// Ouvre le fichier SANS suivre un lien symbolique, puis vérifie sur le fichier ouvert : un fichier
/// ordinaire, droits exactement `600`, au plus `TAILLE_MAX` octets.
/// Pourquoi contrôler le fichier OUVERT (son descripteur) et pas le chemin : entre un contrôle du chemin et
/// son ouverture, quelqu'un pourrait remplacer le fichier ; le descripteur, lui, désigne pour toujours le
/// fichier qu'on lit.
/// Erreurs : `Fichier` pour chacun de ces refus ; `Systeme` (« lecture du coffre ») si le système échoue,
/// par exemple `NotFound` pour un fichier absent.
pub fn lire(chemin: &Path) -> Result<Vec<u8>, Erreur> {
    // `O_NOFOLLOW` : si le chemin est un lien symbolique, `open` échoue (`ELOOP`) au lieu de le suivre. Un
    // lien posé à la place du coffre pourrait faire lire un autre fichier : il est refusé, jamais suivi.
    // `O_NONBLOCK` : un tube nommé (FIFO) posé à la place n'est pas attendu ; il est refusé plus bas.
    let fichier = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(chemin)
    {
        // `raw_os_error` : le code d'erreur brut du système (`errno`).
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(Erreur::Fichier("lien symbolique refusé"));
        }
        r => r.map_err(echec_lecture)?,
    };
    let infos = fichier.metadata().map_err(echec_lecture)?;
    if !infos.is_file() {
        return Err(Erreur::Fichier("ce n'est pas un fichier ordinaire"));
    }
    // `mode()` rend aussi le type du fichier et les bits spéciaux (setuid…, sans effet sur un fichier de
    // données) : `& 0o777` garde les 9 bits `rwxrwxrwx`. Exactement 600 : ni plus ouvert (644 = lisible
    // par tous), ni différent (400, 700).
    if infos.permissions().mode() & 0o777 != DROITS {
        return Err(Erreur::Fichier("droits du coffre différents de 600"));
    }
    if infos.len() > TAILLE_MAX {
        return Err(Erreur::Fichier("coffre de plus de 64 MiB"));
    }
    let mut octets = Vec::with_capacity(infos.len() as usize);
    // `take` arrête la lecture à la borne, même si le fichier a grossi depuis la vérification ci-dessus.
    fichier
        .take(TAILLE_MAX)
        .read_to_end(&mut octets)
        .map_err(echec_lecture)?;
    Ok(octets)
}

/// Remplace un coffre par `octets`, de façon atomique (D14) : après une coupure de courant, le fichier
/// contient l'ancien coffre ou le nouveau, jamais un mélange ou un fichier à moitié écrit.
///
/// Le chemin doit être absolu (celui de `chemin_depuis`). Le fichier final est en `600`.
/// Erreurs : `Fichier` (coffre trop grand, chemin sans nom), `Systeme` (« écriture du coffre »). En cas
/// d'erreur avant le remplacement, la cible n'est pas touchée et aucun temporaire ne reste.
pub fn ecrire(chemin: &Path, octets: &[u8]) -> Result<(), Erreur> {
    deposer(chemin, octets, true)
}

/// Crée le coffre (commande `init`), comme `ecrire` mais sans jamais écraser un fichier existant.
/// Erreurs : celles d'`ecrire`, et `Fichier("le coffre existe déjà")`.
pub fn creer(chemin: &Path, octets: &[u8]) -> Result<(), Erreur> {
    deposer(chemin, octets, false)
}

/// Le travail commun d'`ecrire` (`ecraser` vrai) et de `creer` (`ecraser` faux) :
/// 1. écrire un temporaire complet sur le disque, dans le MÊME dossier que la cible ;
/// 2. le poser à la place de la cible en une seule opération (`rename`, ou `hard_link` pour `creer`) ;
/// 3. synchroniser le dossier, pour que ce changement de nom survive lui aussi à une coupure.
fn deposer(chemin: &Path, octets: &[u8], ecraser: bool) -> Result<(), Erreur> {
    // On n'écrit pas ce que `lire` refuserait : un coffre écrit doit toujours être relisible.
    if octets.len() as u64 > TAILLE_MAX {
        return Err(Erreur::Fichier("coffre de plus de 64 MiB"));
    }
    let temporaire = nom_temporaire(chemin)?;
    let resultat =
        ecrire_temporaire(&temporaire, octets).and_then(|()| poser(&temporaire, chemin, ecraser));
    // Le temporaire ne doit jamais rester : ni après un échec, ni après `hard_link` (qui laisse deux noms
    // au même fichier). Après un `rename` réussi il n'existe plus : l'erreur `NotFound` est ignorée.
    let _ = fs::remove_file(&temporaire);
    resultat?;
    synchroniser_dossier(chemin)
}

/// Le chemin du temporaire : `.coffre.chiffre.tmp-<pid>` à côté de `coffre.chiffre`.
/// Caché (le point), et unique par processus (le numéro du processus, `pid`) : deux commandes lancées en
/// même temps ne se marchent pas dessus. Dans le même dossier que la cible, car `rename` et `hard_link`
/// ne sont atomiques qu'à l'intérieur d'un même système de fichiers.
fn nom_temporaire(chemin: &Path) -> Result<PathBuf, Erreur> {
    let nom = chemin
        .file_name()
        .ok_or(Erreur::Fichier("chemin sans nom de fichier"))?;
    let mut temporaire = OsString::from(".");
    temporaire.push(nom);
    temporaire.push(format!(".tmp-{}", std::process::id()));
    Ok(chemin.with_file_name(temporaire))
}

/// Écrit `octets` dans un nouveau fichier `temporaire`, en `600`, et attend qu'ils soient sur le disque.
fn ecrire_temporaire(temporaire: &Path, octets: &[u8]) -> Result<(), Erreur> {
    // `create_new` : échoue si le nom existe déjà, même s'il s'agit d'un lien symbolique (le noyau ne le
    // suit pas, `O_EXCL`). Un lien posé là par quelqu'un d'autre ne nous fera donc pas écrire ailleurs.
    // `mode(0o600)` : les droits sont fixés À LA CRÉATION, il n'existe aucun instant où le fichier serait
    // lisible par d'autres (le `umask` peut seulement retirer des droits, jamais en ajouter).
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(DROITS)
        .open(temporaire)
        .map_err(echec_ecriture)?;
    f.write_all(octets).map_err(echec_ecriture)?;
    // `sync_all` (l'appel système `fsync`) : attend que le contenu soit réellement sur le disque, pas
    // seulement dans le cache du noyau. Sans lui, après une coupure, le `rename` pourrait être sur le
    // disque alors que le contenu ne l'est pas : un coffre vide ou tronqué.
    f.sync_all().map_err(echec_ecriture)
}

/// Pose le temporaire, déjà complet sur le disque, au nom de la cible, en une seule opération.
fn poser(temporaire: &Path, chemin: &Path, ecraser: bool) -> Result<(), Erreur> {
    // Point d'arrêt de TEST, pour prouver l'atomicité (test `un_arret_avant_le_remplacement…` de
    // `tests/commandes.rs`) : le temporaire est complet sur le disque, la cible pas encore remplacée ; on
    // meurt ici, comme lors d'une coupure de courant. `abort` tue le processus sur-le-champ, sans rien
    // nettoyer (le temporaire reste, c'est voulu).
    // `#[cfg(debug_assertions)]` : ces lignes n'existent que dans un build de développement (`cargo
    // build`, `cargo test`). Le compilateur les retire du build `--release`, celui que Piotr installe.
    #[cfg(debug_assertions)]
    if std::env::var_os("COFFRE_ESSAI_ARRET_AVANT_REMPLACEMENT").is_some() {
        std::process::abort();
    }
    if ecraser {
        // `rename` remplace la cible de façon atomique (garanti par POSIX) : tout lecteur voit l'ancien
        // fichier ou le nouveau, jamais un entre-deux. Il refuse de remplacer un dossier.
        return fs::rename(temporaire, chemin).map_err(echec_ecriture);
    }
    // `hard_link` donne un second nom au temporaire. Contrairement à `rename`, il échoue (`AlreadyExists`)
    // si la cible existe : la vérification « existe déjà ? » et la création se font en une seule opération,
    // sans fenêtre où un autre programme pourrait créer le coffre entre les deux.
    match fs::hard_link(temporaire, chemin) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            Err(Erreur::Fichier("le coffre existe déjà"))
        }
        r => r.map_err(echec_ecriture),
    }
}

/// Synchronise le dossier qui contient `chemin`. Un nom de fichier est rangé dans son dossier : après
/// `rename` ou `hard_link`, c'est le dossier qui a changé. Sans ce `fsync`, une coupure pourrait faire
/// revenir l'ancien nom (ou aucun, pour `creer`) alors que la commande a dit « c'est fait ».
fn synchroniser_dossier(chemin: &Path) -> Result<(), Erreur> {
    let dossier = chemin
        .parent()
        .ok_or(Erreur::Fichier("chemin sans dossier"))?;
    // Sous Linux, un dossier s'ouvre en lecture comme un fichier ; `sync_all` sur lui = `fsync` du dossier.
    File::open(dossier)
        .and_then(|d| d.sync_all())
        .map_err(echec_ecriture)
}

/// Traduit une erreur du système pendant la lecture. Ne garde que le genre (`NotFound`…) : jamais de
/// contenu, jamais de chemin.
fn echec_lecture(e: io::Error) -> Erreur {
    Erreur::Systeme {
        action: "lecture du coffre",
        genre: e.kind(),
    }
}

/// Comme `echec_lecture`, pendant l'écriture.
fn echec_ecriture(e: io::Error) -> Erreur {
    Erreur::Systeme {
        action: "écriture du coffre",
        genre: e.kind(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::ErrorKind;
    // `PermissionsExt` : propre à Unix, donne accès aux bits de droits (`mode()`, `from_mode()`).
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Un contenu fictif, reconnaissable : on vérifie qu'il ne sort jamais dans un message d'erreur.
    const CONTENU: &[u8] = b"contenu-fictif-du-coffre";

    /// Un dossier temporaire propre à UN test, supprimé à la fin du test (même s'il échoue).
    /// Les tests tournent en parallèle : le numéro du processus, un compteur partagé et le nom du test
    /// rendent chaque dossier unique.
    struct Dossier(PathBuf);

    impl Dossier {
        fn nouveau(nom_du_test: &str) -> Dossier {
            // `static` + atomique : un compteur partagé par tous les tests, sûr entre plusieurs fils d'exécution.
            static COMPTEUR: AtomicUsize = AtomicUsize::new(0);
            let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
            let chemin = std::env::temp_dir().join(format!(
                "coffre-test-{}-{n}-{nom_du_test}",
                std::process::id()
            ));
            fs::create_dir(&chemin).unwrap();
            Dossier(chemin)
        }

        fn coffre(&self) -> PathBuf {
            self.0.join("coffre.chiffre")
        }

        /// Les noms présents dans le dossier, triés : pour vérifier qu'aucun temporaire ne traîne.
        fn noms(&self) -> Vec<String> {
            let mut noms: Vec<String> = fs::read_dir(&self.0)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            noms.sort();
            noms
        }
    }

    // `Drop` : appelé automatiquement quand la variable sort de portée, y compris pendant une panique.
    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Les 9 bits de droits d'un fichier (`rwxrwxrwx`), sans suivre un lien symbolique.
    fn droits(chemin: &Path) -> u32 {
        fs::symlink_metadata(chemin).unwrap().permissions().mode() & 0o777
    }

    /// Écrit un fichier à la main (sans `creer`) avec les droits voulus.
    fn fichier_avec_droits(chemin: &Path, contenu: &[u8], mode: u32) {
        fs::write(chemin, contenu).unwrap();
        fs::set_permissions(chemin, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn chemin_depuis_refuse_absent_vide_ou_relatif() {
        let absente = Err(Erreur::Fichier("variable COFFRE_FICHIER absente"));
        assert_eq!(chemin_depuis(None), absente);
        assert_eq!(chemin_depuis(Some(OsString::new())), absente);
        for relatif in ["coffre.chiffre", "./coffre.chiffre", "../coffre.chiffre"] {
            assert!(
                matches!(chemin_depuis(Some(relatif.into())), Err(Erreur::Fichier(_))),
                "{relatif}"
            );
        }
    }

    #[test]
    fn chemin_depuis_accepte_un_chemin_absolu() {
        assert_eq!(
            chemin_depuis(Some("/srv/coffre/coffre.chiffre".into())),
            Ok(PathBuf::from("/srv/coffre/coffre.chiffre"))
        );
    }

    #[test]
    fn creer_produit_un_fichier_600_avec_le_contenu() {
        let d = Dossier::nouveau("creer");
        creer(&d.coffre(), CONTENU).unwrap();
        assert_eq!(fs::read(d.coffre()).unwrap(), CONTENU);
        assert_eq!(droits(&d.coffre()), 0o600);
        assert_eq!(d.noms(), ["coffre.chiffre"]); // aucun temporaire
    }

    #[test]
    fn creer_refuse_un_coffre_existant_et_le_laisse_intact() {
        let d = Dossier::nouveau("creer_deux_fois");
        creer(&d.coffre(), CONTENU).unwrap();
        assert_eq!(
            creer(&d.coffre(), b"autre contenu"),
            Err(Erreur::Fichier("le coffre existe déjà"))
        );
        assert_eq!(fs::read(d.coffre()).unwrap(), CONTENU);
        assert_eq!(d.noms(), ["coffre.chiffre"]);
    }

    #[test]
    fn ecrire_remplace_le_contenu_en_gardant_600() {
        let d = Dossier::nouveau("ecrire");
        creer(&d.coffre(), CONTENU).unwrap();
        ecrire(&d.coffre(), b"nouveau contenu").unwrap();
        assert_eq!(fs::read(d.coffre()).unwrap(), b"nouveau contenu");
        assert_eq!(droits(&d.coffre()), 0o600);
        assert_eq!(d.noms(), ["coffre.chiffre"]);
    }

    #[test]
    fn ecrire_sans_dossier_parent_echoue_sans_rien_creer() {
        let d = Dossier::nouveau("ecrire_sans_parent");
        let chemin = d.0.join("absent").join("coffre.chiffre");
        assert_eq!(
            ecrire(&chemin, CONTENU),
            Err(Erreur::Systeme {
                action: "écriture du coffre",
                genre: ErrorKind::NotFound
            })
        );
        assert!(d.noms().is_empty());
    }

    #[test]
    fn ecrire_sur_un_dossier_echoue_sans_rien_casser() {
        // La cible est un dossier (non vide) : `rename` refuse de remplacer un dossier par un fichier.
        let d = Dossier::nouveau("ecrire_sur_dossier");
        fs::create_dir(d.coffre()).unwrap();
        fs::write(d.coffre().join("garde"), b"x").unwrap();
        assert!(matches!(
            ecrire(&d.coffre(), CONTENU),
            Err(Erreur::Systeme { .. })
        ));
        assert_eq!(d.noms(), ["coffre.chiffre"]); // aucun temporaire laissé
        assert!(d.coffre().is_dir());
        assert_eq!(fs::read(d.coffre().join("garde")).unwrap(), b"x");
    }

    #[test]
    fn ecrire_ne_suit_pas_un_lien_pose_au_nom_du_temporaire() {
        // Attaque classique : un lien symbolique au nom du temporaire, vers un autre fichier. Ouvrir avec
        // `create_new` refuse un nom qui existe (même un lien) : la victime ne doit pas être écrasée.
        let d = Dossier::nouveau("ecrire_lien_temporaire");
        creer(&d.coffre(), CONTENU).unwrap();
        let victime = d.0.join("victime");
        fs::write(&victime, b"intact").unwrap();
        std::os::unix::fs::symlink(&victime, nom_temporaire(&d.coffre()).unwrap()).unwrap();
        assert!(ecrire(&d.coffre(), b"nouveau contenu").is_err());
        assert_eq!(fs::read(&victime).unwrap(), b"intact");
        assert_eq!(fs::read(d.coffre()).unwrap(), CONTENU);
    }

    #[test]
    fn ecrire_et_creer_refusent_un_coffre_trop_grand() {
        // On refuse d'écrire ce que `lire` refuserait : un coffre écrit doit toujours être relisible.
        let d = Dossier::nouveau("ecrire_trop_grand");
        let trop = vec![0u8; TAILLE_MAX as usize + 1];
        let refus = Err(Erreur::Fichier("coffre de plus de 64 MiB"));
        assert_eq!(creer(&d.coffre(), &trop), refus);
        assert!(d.noms().is_empty());
        creer(&d.coffre(), CONTENU).unwrap();
        assert_eq!(ecrire(&d.coffre(), &trop), refus);
        assert_eq!(fs::read(d.coffre()).unwrap(), CONTENU);
    }

    #[test]
    fn lire_rend_le_contenu_exact() {
        let d = Dossier::nouveau("lire");
        creer(&d.coffre(), CONTENU).unwrap();
        assert_eq!(lire(&d.coffre()).unwrap(), CONTENU);
        // Un coffre fabriqué à la main en 600 se lit aussi (le contrôle porte sur les droits, pas l'origine).
        let autre = d.0.join("autre");
        fichier_avec_droits(&autre, b"\0\xff", 0o600);
        assert_eq!(lire(&autre).unwrap(), b"\0\xff");
    }

    #[test]
    fn lire_refuse_des_droits_autres_que_600() {
        let d = Dossier::nouveau("lire_droits");
        // Root lit tout, quels que soient les droits : c'est bien la VÉRIFICATION des bits qui refuse ici.
        for mode in [0o644, 0o640, 0o700, 0o400, 0o660, 0o604] {
            fichier_avec_droits(&d.coffre(), CONTENU, mode);
            assert_eq!(
                lire(&d.coffre()),
                Err(Erreur::Fichier("droits du coffre différents de 600")),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn lire_refuse_un_lien_symbolique() {
        // Même vers un vrai coffre en 600 : on ne suit pas, quelqu'un a pu le poser là.
        let d = Dossier::nouveau("lire_lien");
        let vrai = d.0.join("vrai");
        creer(&vrai, CONTENU).unwrap();
        std::os::unix::fs::symlink(&vrai, d.coffre()).unwrap();
        assert_eq!(
            lire(&d.coffre()),
            Err(Erreur::Fichier("lien symbolique refusé"))
        );
    }

    #[test]
    fn lire_refuse_un_dossier() {
        let d = Dossier::nouveau("lire_dossier");
        fs::create_dir(d.coffre()).unwrap();
        fs::set_permissions(d.coffre(), fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            lire(&d.coffre()),
            Err(Erreur::Fichier("ce n'est pas un fichier ordinaire"))
        );
    }

    #[test]
    fn lire_un_fichier_absent_rend_not_found() {
        let d = Dossier::nouveau("lire_absent");
        assert_eq!(
            lire(&d.coffre()),
            Err(Erreur::Systeme {
                action: "lecture du coffre",
                genre: ErrorKind::NotFound
            })
        );
    }

    #[test]
    fn lire_refuse_un_coffre_plus_grand_que_la_borne() {
        // `set_len` agrandit le fichier sans écrire les octets (fichier « creux ») : rapide et sans place
        // disque. Le refus se fait sur la taille annoncée, avant toute lecture.
        let d = Dossier::nouveau("lire_trop_grand");
        fichier_avec_droits(&d.coffre(), b"", 0o600);
        let f = fs::OpenOptions::new().write(true).open(d.coffre()).unwrap();
        f.set_len(TAILLE_MAX + 1).unwrap();
        assert_eq!(
            lire(&d.coffre()),
            Err(Erreur::Fichier("coffre de plus de 64 MiB"))
        );
        // Pile à la borne : accepté.
        f.set_len(TAILLE_MAX).unwrap();
        assert_eq!(lire(&d.coffre()).unwrap().len() as u64, TAILLE_MAX);
    }

    #[test]
    fn les_messages_ne_montrent_jamais_le_contenu() {
        let d = Dossier::nouveau("messages");
        let ouvert = d.0.join("ouvert");
        fichier_avec_droits(&ouvert, CONTENU, 0o644);
        let lien = d.0.join("lien");
        std::os::unix::fs::symlink(&ouvert, &lien).unwrap();
        creer(&d.coffre(), CONTENU).unwrap();
        let erreurs = [
            lire(&ouvert).unwrap_err(),
            lire(&lien).unwrap_err(),
            lire(&d.0).unwrap_err(),
            lire(&d.0.join("absent")).unwrap_err(),
            creer(&d.coffre(), CONTENU).unwrap_err(),
            ecrire(&d.0.join("absent").join("x"), CONTENU).unwrap_err(),
        ];
        let temoin = String::from_utf8_lossy(CONTENU);
        for e in erreurs {
            assert!(!e.to_string().contains(&*temoin), "{e}");
            assert!(!format!("{e:?}").contains(&*temoin), "{e:?}");
        }
    }
}
