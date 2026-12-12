//! Les secrets déverrouillés, déposés dans un tmpfs pour Docker Compose, puis effacés (décisions D15, D16).
//! Utilisé par : les commandes `deverrouiller` (`deposer`, et `effacer` après un dépôt raté) et
//! `verrouiller` (`effacer`).
//! Ne déchiffre rien et ne lit pas le coffre : il reçoit une liste de secrets déjà en clair et l'écrit.
//!
//! Disposition : `$XDG_RUNTIME_DIR/coffre/` (sur l'hôte `/run/user/1000/coffre/`), dossier en `700`, un
//! fichier en `644` par secret, nommé comme le secret. Docker Compose le monte dans les conteneurs en
//! `/run/secrets/<nom>`.
//! Pourquoi `644` et pas `600` : Compose ignore `mode` pour un secret de source `file:`, et les apps lisent
//! leurs secrets en `nobody` dans leurs conteneurs. C'est le `700` du dossier qui tient les autres comptes
//! du PC à l'écart : sans le droit de traverser le dossier, on ne peut ouvrir aucun fichier dedans.

use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
// Extensions propres à Unix de la bibliothèque standard : `mode` (droits à la création d'un dossier),
// `custom_flags` (drapeaux d'`open(2)`), `from_mode` (droits en octal), `as_bytes` (chemin en octets bruts).
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

use crate::contenu::Entrees;
use crate::erreur::Erreur;
use crate::nom;

/// Le nom du dossier des secrets, sous `$XDG_RUNTIME_DIR`.
const NOM_DOSSIER: &str = "coffre";
/// `rwx------` : seul le propriétaire (Piotr) peut lister et traverser le dossier (D15).
const DROITS_DOSSIER: u32 = 0o700;
/// `rw-r--r--` : lisible par `nobody` dans les conteneurs ; protégé par le `700` du dossier (D15).
const DROITS_FICHIER: u32 = 0o644;

/// Le dossier des secrets, calculé depuis la valeur de `XDG_RUNTIME_DIR` : `<valeur>/coffre`.
///
/// Pure (ne lit ni l'environnement ni le disque) : les tests lui passent la valeur qu'ils veulent.
/// Erreurs : `Tmpfs` si la valeur est absente, vide ou relative. Un chemin relatif dépendrait du dossier
/// courant, et pourrait tomber n'importe où sur le disque.
pub fn dossier_depuis(xdg_runtime_dir: Option<OsString>) -> Result<PathBuf, Erreur> {
    let base = PathBuf::from(xdg_runtime_dir.ok_or(Erreur::Tmpfs("XDG_RUNTIME_DIR absente"))?);
    // Un chemin vide n'est pas absolu : ce test refuse aussi la valeur vide.
    if !base.is_absolute() {
        return Err(Erreur::Tmpfs("XDG_RUNTIME_DIR vide ou relative"));
    }
    Ok(base.join(NOM_DOSSIER))
}

/// Le dossier des secrets, depuis la variable d'environnement `XDG_RUNTIME_DIR` (posée par systemd à la
/// connexion). Mêmes erreurs que `dossier_depuis`.
pub fn dossier_depuis_env() -> Result<PathBuf, Erreur> {
    // `var_os` et pas `var` : rend la valeur brute, sans exiger de l'UTF-8.
    dossier_depuis(std::env::var_os("XDG_RUNTIME_DIR"))
}

/// Dépose chaque secret de `entrees` dans `dossier`, un fichier par secret, et retire les autres fichiers.
///
/// Étapes, dans cet ordre : noms revalidés ; parent du dossier sur un tmpfs ; dossier créé ou vérifié, en
/// `700`, et lui-même sur un tmpfs ; fichiers qui ne sont plus dans la liste effacés (D16) ; chaque secret
/// écrit de façon atomique (l'ancienne valeur écrasée de zéros).
/// Erreurs : `NomInvalide`, `Tmpfs` (pas un tmpfs, pas un vrai dossier, contenu inattendu), `Systeme`.
/// Un refus aux deux premières étapes ne crée rien ; les refus (`Tmpfs`) arrivent tous avant l'écriture
/// du premier secret. Un échec `Systeme` en route peut laisser une partie des secrets : l'appelant
/// (`deverrouiller`) efface alors le dossier.
pub fn deposer(dossier: &Path, entrees: &Entrees) -> Result<(), Erreur> {
    // Défense en profondeur : `contenu.rs` valide déjà les noms, mais ici un nom devient un nom de fichier.
    // Avec `[a-z0-9_]`, aucun nom ne sort du dossier (`../`) ni ne commence par `.` (nos temporaires).
    for nom in entrees.keys() {
        nom::valider(nom)?;
    }

    // Sécurité (D15) : jamais un secret en clair sur un vrai disque. On regarde le PARENT, car le dossier
    // n'existe peut-être pas encore ; s'il n'est pas sur un tmpfs, on s'arrête avant de rien créer.
    let parent = dossier
        .parent()
        .ok_or(Erreur::Tmpfs("dossier sans parent"))?;
    if !est_un_tmpfs(parent)? {
        return Err(Erreur::Tmpfs("pas un tmpfs"));
    }

    preparer_dossier(dossier)?;
    // Le dossier lui-même, maintenant qu'il existe : un dossier `coffre/` déjà présent peut être un point
    // de montage d'un autre système de fichiers (un disque) posé dans le tmpfs du parent.
    if !est_un_tmpfs(dossier)? {
        return Err(Erreur::Tmpfs("pas un tmpfs"));
    }

    // D16 : un secret retiré du coffre ne doit pas survivre ici. Tout fichier dont le nom n'est pas dans la
    // liste est effacé : secret retiré, temporaire laissé par une écriture interrompue, nom invalide (les
    // noms de la liste viennent d'être validés : un nom invalide n'y est jamais).
    for entree in lire_le_dossier(dossier)? {
        let garder = entree
            .file_name()
            .to_str()
            .is_some_and(|nom| entrees.contains_key(nom));
        if !garder {
            ecraser_puis_supprimer(&entree.path())?;
        }
    }

    for (nom, secret) in entrees {
        ecrire_atomique(dossier, nom, secret.exposer())?;
    }
    Ok(())
}

/// Efface le dossier des secrets : chaque entrée est retirée selon son genre, puis le dossier lui-même.
///
/// Ne s'arrête JAMAIS au premier problème (retirer des secrets de la mémoire passe avant tout) : chaque
/// entrée est traitée, la première erreur est gardée et rendue à la fin. Par genre d'entrée :
/// - fichier ordinaire (un secret) : écrasé avec des zéros, puis supprimé ;
/// - dossier (Docker en crée un, vide, à la place d'un secret absent qu'il doit monter) : supprimé avec
///   son contenu (`remove_dir_all`, sans zéros : le coffre n'y a rien écrit) ;
/// - lien symbolique ou autre (tube nommé…) : le nom est supprimé, la cible d'un lien n'est pas suivie.
///
/// Dossier absent : rien à faire, `Ok`. Erreurs : `Tmpfs` si `dossier` lui-même n'est pas un vrai dossier
/// (un lien symbolique est refusé sans rien toucher) ; sinon la première erreur rencontrée (`Systeme`).
pub fn effacer(dossier: &Path) -> Result<(), Erreur> {
    // `symlink_metadata` décrit le chemin lui-même, sans suivre un lien symbolique (contrairement à
    // `metadata`) : un lien vers un autre dossier est vu comme un lien, donc refusé.
    let infos = match fs::symlink_metadata(dossier) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(systeme("lire le dossier des secrets", e)),
        Ok(infos) => infos,
    };
    if !infos.is_dir() {
        return Err(Erreur::Tmpfs("pas un vrai dossier"));
    }
    let lister = |e| systeme("lister le dossier des secrets", e);
    // `Option` : `None` tant que tout va bien ; `get_or_insert` ne garde que la PREMIÈRE erreur.
    let mut premiere = None;
    for entree in fs::read_dir(dossier).map_err(lister)? {
        // `and_then` : n'efface l'entrée que si elle a pu être lue ; une erreur de l'un ou l'autre est notée.
        if let Err(e) = entree.map_err(lister).and_then(|e| effacer_une_entree(&e)) {
            premiere.get_or_insert(e);
        }
    }
    let fin = fs::remove_dir(dossier).map_err(|e| systeme("supprimer le dossier des secrets", e));
    match premiere {
        Some(e) => Err(e),
        None => fin,
    }
}

/// Retire une entrée du dossier des secrets selon son genre (voir `effacer`). Erreurs : `Systeme`.
fn effacer_une_entree(entree: &fs::DirEntry) -> Result<(), Erreur> {
    let echec = |e| systeme("effacer une entrée du dossier des secrets", e);
    // `DirEntry::file_type` ne suit pas les liens : un lien est vu comme un lien, jamais comme sa cible.
    let genre = entree.file_type().map_err(echec)?;
    let chemin = entree.path();
    if genre.is_file() {
        ecraser_puis_supprimer(&chemin)
    } else if genre.is_dir() {
        // `remove_dir_all` ne suit pas les liens symboliques qu'il trouve à l'intérieur.
        fs::remove_dir_all(&chemin).map_err(echec)
    } else {
        fs::remove_file(&chemin).map_err(echec)
    }
}

/// Vrai si `chemin` est sur un tmpfs (un système de fichiers en mémoire, jamais écrit sur un disque).
///
/// Appelle `statfs(2)` (pas d'équivalent dans la bibliothèque standard) et compare le champ `f_type` à
/// `TMPFS_MAGIC` (0x01021994, `man 2 statfs`, `include/uapi/linux/magic.h`), constante exportée par `libc`.
/// `statfs` suit les liens symboliques : c'est le système de fichiers de la cible qui compte.
/// Erreurs : `Tmpfs` si le chemin contient un octet nul, `Systeme` si l'appel échoue (chemin absent…).
fn est_un_tmpfs(chemin: &Path) -> Result<bool, Erreur> {
    // Le noyau attend une chaîne C, terminée par `\0`. `CString::new` ajoute ce `\0` et refuse un chemin
    // qui contiendrait déjà un `\0` (le noyau couperait le chemin là).
    let chemin_c = CString::new(chemin.as_os_str().as_bytes())
        .map_err(|_| Erreur::Tmpfs("chemin avec un octet nul"))?;
    // SÛR : `libc::statfs` est une structure C faite seulement d'entiers ; tout à zéro est une valeur valide.
    let mut infos: libc::statfs = unsafe { std::mem::zeroed() };
    // SÛR : `chemin_c` est une chaîne C valide terminée par `\0`, vivante pendant tout l'appel ; `infos`
    // est une structure initialisée, du type exact attendu, que le noyau remplit. Le code de retour est
    // vérifié juste après : on ne lit `infos` que si l'appel a réussi.
    let retour = unsafe { libc::statfs(chemin_c.as_ptr(), &mut infos) };
    if retour == -1 {
        // `last_os_error` lit `errno`, la raison laissée par l'appel qui vient d'échouer.
        return Err(systeme(
            "lire le système de fichiers du dossier parent",
            io::Error::last_os_error(),
        ));
    }
    Ok(infos.f_type == libc::TMPFS_MAGIC)
}

/// Crée `dossier` en `700` s'il est absent ; sinon vérifie que c'est un vrai dossier et remet ses droits à
/// `700` (quelqu'un a pu les élargir). Erreurs : `Tmpfs` (lien symbolique, fichier…), `Systeme`.
fn preparer_dossier(dossier: &Path) -> Result<(), Erreur> {
    match fs::symlink_metadata(dossier) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // `mode` : les droits donnés à la création (`mkdir(2)`), sans instant où le dossier serait ouvert.
            DirBuilder::new()
                .mode(DROITS_DOSSIER)
                .create(dossier)
                .map_err(|e| systeme("créer le dossier des secrets", e))?;
        }
        Err(e) => return Err(systeme("lire le dossier des secrets", e)),
        // Sécurité : un lien symbolique pourrait mener vers un dossier sur le disque, ou lisible par tous.
        Ok(existant) => {
            if !existant.is_dir() {
                return Err(Erreur::Tmpfs("pas un vrai dossier (lien symbolique ?)"));
            }
        }
    }
    // Toujours remis à `700` : à la création, le `umask` du processus peut retirer des droits, et un
    // dossier existant a pu être élargi. `from_mode` donne les droits Unix en octal.
    fs::set_permissions(dossier, fs::Permissions::from_mode(DROITS_DOSSIER))
        .map_err(|e| systeme("mettre les droits du dossier des secrets", e))
}

/// Les entrées du dossier, à condition que ce soient toutes des fichiers ordinaires (pour `deposer`).
/// Erreurs : `Tmpfs` pour un sous-dossier, un lien symbolique ou autre chose ; `Systeme`.
/// Pourquoi refuser : le coffre n'y met que des fichiers ; autre chose veut dire qu'on s'est trompé de
/// dossier ou que quelqu'un y a touché, et on ne doit pas écrire des zéros à travers un lien.
/// `effacer`, lui, ne refuse rien : il retire chaque entrée selon son genre.
fn lire_le_dossier(dossier: &Path) -> Result<Vec<fs::DirEntry>, Erreur> {
    let mut entrees = Vec::new();
    for entree in fs::read_dir(dossier).map_err(|e| systeme("lister le dossier des secrets", e))? {
        let entree = entree.map_err(|e| systeme("lister le dossier des secrets", e))?;
        // `DirEntry::file_type` ne suit pas les liens : un lien vers un fichier n'est pas un fichier ici.
        let genre = entree
            .file_type()
            .map_err(|e| systeme("lister le dossier des secrets", e))?;
        if !genre.is_file() {
            return Err(Erreur::Tmpfs(
                "sous-dossier ou lien inattendu dans le dossier",
            ));
        }
        entrees.push(entree);
    }
    Ok(entrees)
}

/// Écrit des zéros sur toute la longueur du fichier, force l'écriture, puis supprime le fichier.
///
/// Pourquoi écraser avant de supprimer : supprimer retire seulement le nom ; les pages du tmpfs qui
/// contenaient le secret seraient rendues au noyau sans être vidées.
/// La suppression est tentée même si l'écrasement échoue : un fichier supprimé vaut mieux qu'un fichier
/// laissé. Erreurs : `Systeme` (celle de l'écrasement en premier).
fn ecraser_puis_supprimer(chemin: &Path) -> Result<(), Erreur> {
    let echec = |e| systeme("effacer un fichier de secret", e);
    let ecrasement = ecraser(chemin).map_err(echec);
    let suppression = fs::remove_file(chemin).map_err(echec);
    // `and` : la première erreur des deux, ou `Ok` si les deux ont réussi.
    ecrasement.and(suppression)
}

/// Écrit des zéros sur toute la longueur du fichier et attend qu'ils soient écrits.
fn ecraser(chemin: &Path) -> io::Result<()> {
    // `O_NOFOLLOW` : si le fichier a été remplacé par un lien entre-temps, `open` échoue au lieu d'écrire
    // des zéros dans la cible du lien. Pas de `truncate` : on écrit par-dessus les octets existants.
    let mut fichier = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(chemin)?;
    let longueur = fichier.metadata()?.len();
    // `io::repeat(0)` est une source infinie de zéros ; `take` la coupe à la longueur du fichier.
    io::copy(&mut io::repeat(0).take(longueur), &mut fichier)?;
    fichier.sync_all()
}

/// Écrit `valeur` dans `dossier/nom`, de façon atomique : un lecteur (un conteneur qui démarre) voit
/// l'ancienne valeur entière ou la nouvelle entière, jamais un fichier à moitié écrit, ni un mélange.
///
/// Comment : écrire un temporaire caché (`.nom.tmp`) dans le même dossier, le forcer sur le support
/// (`sync_all`), puis le poser à la place de l'ancien (`remplacer`).
/// Erreurs : `Systeme`. En cas d'erreur, le temporaire (le secret en clair) est écrasé et supprimé, au
/// mieux ; ce qui resterait malgré tout est retiré au `deposer` suivant.
fn ecrire_atomique(dossier: &Path, nom: &str, valeur: &[u8]) -> Result<(), Erreur> {
    let temporaire = dossier.join(format!(".{nom}.tmp"));
    #[allow(unused_mut)] // `mut` ne sert qu'au crochet de test, absent du build `--release`
    let mut resultat = ecrire_temporaire(&temporaire, valeur);
    // Crochet de TEST (`tests/commandes.rs`, `un_depot_rate_en_route_ne_laisse_aucun_secret`) : échec
    // simulé, temporaire déjà écrit, pour le secret nommé dans la variable. Absent du build `--release`.
    #[cfg(debug_assertions)]
    if std::env::var_os("COFFRE_ESSAI_ECHEC_DEPOT").is_some_and(|v| v == nom) {
        resultat = Err(systeme(
            "écrire un fichier de secret",
            io::Error::other("essai"),
        ));
    }
    let resultat = resultat.and_then(|()| remplacer(&temporaire, dossier, nom));
    if resultat.is_err() {
        // Au mieux (« best-effort ») : l'erreur rendue reste celle de l'écriture. Après un remplacement
        // réussi, le temporaire n'existe plus : rien à faire.
        let _ = ecraser_puis_supprimer(&temporaire);
    }
    resultat
}

/// Crée `temporaire` en `644` avec exactement les octets de `valeur`, et attend qu'ils soient écrits.
fn ecrire_temporaire(temporaire: &Path, valeur: &[u8]) -> Result<(), Erreur> {
    let echec = |e| systeme("écrire un fichier de secret", e);
    // `create_new` : échoue si le chemin existe déjà, même en lien symbolique (`O_EXCL`) ; on ne
    // réutilise jamais un fichier qu'on n'a pas créé.
    let mut fichier = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(temporaire)
        .map_err(echec)?;
    // Droits posés explicitement : à la création, le `umask` du processus les aurait modifiés.
    fichier
        .set_permissions(fs::Permissions::from_mode(DROITS_FICHIER))
        .map_err(echec)?;
    // Exactement les octets du secret : pas de retour à la ligne ajouté.
    fichier.write_all(valeur).map_err(echec)?;
    fichier.sync_all().map_err(echec)
}

/// Pose `temporaire` au nom `dossier/nom`. Si une ancienne valeur existe, elle est ensuite écrasée avec
/// des zéros (un conteneur qui l'a encore ouverte y lira des zéros, plus le secret).
///
/// Comment : un second nom caché (`.nom.ancien`, `hard_link`) garde l'ancien fichier joignable ;
/// `rename(2)` remplace le nom d'un seul coup (les lecteurs voient l'ancien OU le nouveau) ; puis l'ancien
/// est écrasé et supprimé par son nom caché. Erreurs : `Systeme`.
fn remplacer(temporaire: &Path, dossier: &Path, nom: &str) -> Result<(), Erreur> {
    let echec = |e| systeme("écrire un fichier de secret", e);
    let cible = dossier.join(nom);
    let ancien = dossier.join(format!(".{nom}.ancien"));
    // `hard_link` ne suit pas un lien symbolique (`deposer` les refuse de toute façon avant).
    let ancien_existe = match fs::hard_link(&cible, &ancien) {
        Ok(()) => true,
        Err(e) if e.kind() == io::ErrorKind::NotFound => false, // premier dépôt de ce secret
        Err(e) => return Err(echec(e)),
    };
    if let Err(e) = fs::rename(temporaire, &cible) {
        if ancien_existe {
            // Surtout PAS de zéros ici : `.nom.ancien` est le MÊME fichier que la cible, toujours en
            // service. On retire seulement ce second nom.
            let _ = fs::remove_file(&ancien);
        }
        return Err(echec(e));
    }
    if ancien_existe {
        ecraser_puis_supprimer(&ancien)?;
    }
    Ok(())
}

/// Transforme une erreur du système en `Erreur::Systeme`, en ne gardant que son genre (`NotFound`…).
/// Le texte complet d'une `io::Error` peut contenir un chemin : on ne garde que l'action, écrite ici.
fn systeme(action: &'static str, e: io::Error) -> Erreur {
    Erreur::Systeme {
        action,
        genre: e.kind(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::Secret;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Un dossier de test unique, effacé à la fin du test (même s'il échoue) grâce à `Drop`.
    /// Les tests tournent en parallèle : chacun a le sien (pid + compteur + nom du test).
    struct Bac(PathBuf);

    static COMPTEUR: AtomicUsize = AtomicUsize::new(0);

    impl Bac {
        /// `base` : `/dev/shm` (un tmpfs dans le conteneur) ou `temp_dir()` (`/tmp`, PAS un tmpfs).
        fn sous(base: &Path, test: &str) -> Bac {
            let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
            let chemin = base.join(format!("coffre-test-{}-{n}-{test}", std::process::id()));
            fs::create_dir(&chemin).unwrap();
            Bac(chemin)
        }
        fn tmpfs(test: &str) -> Bac {
            Bac::sous(Path::new("/dev/shm"), test)
        }
        /// Le dossier des secrets, à l'intérieur du bac : le bac joue le rôle de `$XDG_RUNTIME_DIR`.
        fn coffre(&self) -> PathBuf {
            self.0.join("coffre")
        }
    }

    impl Drop for Bac {
        fn drop(&mut self) {
            // `remove_dir_all` ne suit pas les liens symboliques : la cible d'un lien n'est pas touchée.
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Construit une liste à partir de couples (nom, valeur) fictifs.
    fn liste(couples: &[(&str, &[u8])]) -> Entrees {
        couples
            .iter()
            .map(|(n, v)| (n.to_string(), Secret::copier(v)))
            .collect()
    }

    /// Les noms des entrées d'un dossier, triés.
    fn noms(dossier: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dossier)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    /// Les bits de droits (`rwx` × 3) : root ignore les droits, on les lit donc explicitement.
    fn droits(chemin: &Path) -> u32 {
        fs::symlink_metadata(chemin).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn dossier_depuis_refuse_absente_vide_ou_relative() {
        for valeur in [None, Some(""), Some("run/user/1000"), Some("./x")] {
            let resultat = dossier_depuis(valeur.map(OsString::from));
            assert!(matches!(resultat, Err(Erreur::Tmpfs(_))), "{valeur:?}");
        }
    }

    #[test]
    fn dossier_depuis_ajoute_coffre() {
        let d = dossier_depuis(Some(OsString::from("/run/user/1000"))).unwrap();
        assert_eq!(d, PathBuf::from("/run/user/1000/coffre"));
    }

    #[test]
    fn deposer_ecrit_un_fichier_par_secret() {
        let bac = Bac::tmpfs("ecrit");
        let d = bac.coffre();
        deposer(&d, &liste(&[("a_1", b"valeur-fictive"), ("b", b"\0\xffx")])).unwrap();
        // Ni temporaire, ni retour à la ligne ajouté : exactement les octets de chaque secret.
        assert_eq!(noms(&d), ["a_1", "b"]);
        assert_eq!(fs::read(d.join("a_1")).unwrap(), b"valeur-fictive");
        assert_eq!(fs::read(d.join("b")).unwrap(), b"\0\xffx");
        assert_eq!(droits(&d), 0o700);
        assert_eq!(droits(&d.join("a_1")), 0o644);
        assert_eq!(droits(&d.join("b")), 0o644);
    }

    #[test]
    fn deposer_refuse_hors_tmpfs_sans_rien_creer() {
        let bac = Bac::sous(&std::env::temp_dir(), "hors_tmpfs");
        // Précondition : si `/tmp` était un tmpfs (hors du conteneur, sur certains PC), ce test ne prouverait rien.
        assert!(
            !est_un_tmpfs(&bac.0).unwrap(),
            "précondition : /tmp ne doit pas être un tmpfs"
        );
        let resultat = deposer(&bac.coffre(), &liste(&[("a", b"valeur-fictive")]));
        assert_eq!(resultat, Err(Erreur::Tmpfs("pas un tmpfs")));
        assert!(noms(&bac.0).is_empty(), "rien ne doit être créé");
    }

    #[test]
    fn deposer_retire_les_secrets_disparus_et_met_a_jour() {
        let bac = Bac::tmpfs("retire");
        let d = bac.coffre();
        deposer(&d, &liste(&[("garde", b"ancienne"), ("retire", b"x")])).unwrap();
        // Un reste d'écriture interrompue et un fichier au nom invalide : retirés eux aussi.
        fs::write(d.join(".garde.tmp"), b"reste").unwrap();
        fs::write(d.join("Invalide"), b"y").unwrap();
        deposer(&d, &liste(&[("garde", b"nouvelle-valeur")])).unwrap();
        assert_eq!(noms(&d), ["garde"]);
        assert_eq!(fs::read(d.join("garde")).unwrap(), b"nouvelle-valeur");
    }

    #[test]
    fn deposer_remet_le_dossier_en_700() {
        let bac = Bac::tmpfs("remet_700");
        let d = bac.coffre();
        fs::create_dir(&d).unwrap();
        fs::set_permissions(&d, fs::Permissions::from_mode(0o755)).unwrap();
        deposer(&d, &liste(&[("a", b"v")])).unwrap();
        assert_eq!(droits(&d), 0o700);
    }

    #[test]
    fn deposer_refuse_un_lien_symbolique() {
        let bac = Bac::tmpfs("depose_lien");
        let cible = bac.0.join("cible");
        fs::create_dir(&cible).unwrap();
        fs::set_permissions(&cible, fs::Permissions::from_mode(0o755)).unwrap();
        symlink(&cible, bac.coffre()).unwrap();
        let resultat = deposer(&bac.coffre(), &liste(&[("a", b"valeur-fictive")]));
        assert!(matches!(resultat, Err(Erreur::Tmpfs(_))), "{resultat:?}");
        // La cible n'a pas bougé : ni fichier écrit, ni droits changés.
        assert!(noms(&cible).is_empty());
        assert_eq!(droits(&cible), 0o755);
    }

    #[test]
    fn deposer_refuse_un_sous_dossier_inattendu() {
        let bac = Bac::tmpfs("sous_dossier");
        let d = bac.coffre();
        fs::create_dir_all(d.join("intrus")).unwrap();
        let resultat = deposer(&d, &liste(&[("a", b"valeur-fictive")]));
        assert!(matches!(resultat, Err(Erreur::Tmpfs(_))), "{resultat:?}");
        assert!(d.join("intrus").is_dir());
    }

    #[test]
    fn deposer_revalide_les_noms() {
        let bac = Bac::tmpfs("revalide");
        let resultat = deposer(&bac.coffre(), &liste(&[("Majuscule", b"v")]));
        assert_eq!(resultat, Err(Erreur::NomInvalide));
        assert!(noms(&bac.0).is_empty(), "rien ne doit être créé");
    }

    #[test]
    fn effacer_ne_laisse_rien() {
        let bac = Bac::tmpfs("efface");
        let d = bac.coffre();
        deposer(&d, &liste(&[("a", b"valeur-fictive"), ("b", b"autre")])).unwrap();
        effacer(&d).unwrap();
        assert!(noms(&bac.0).is_empty());
    }

    #[test]
    fn effacer_un_dossier_absent_est_ok() {
        let bac = Bac::tmpfs("absent");
        assert_eq!(effacer(&bac.coffre()), Ok(()));
    }

    #[test]
    fn effacer_refuse_un_lien_symbolique_sans_toucher_la_cible() {
        let bac = Bac::tmpfs("efface_lien");
        let cible = bac.0.join("cible");
        fs::create_dir(&cible).unwrap();
        fs::write(cible.join("a"), b"intact").unwrap();
        symlink(&cible, bac.coffre()).unwrap();
        let resultat = effacer(&bac.coffre());
        assert!(matches!(resultat, Err(Erreur::Tmpfs(_))), "{resultat:?}");
        assert_eq!(fs::read(cible.join("a")).unwrap(), b"intact");
        assert!(fs::symlink_metadata(bac.coffre()).unwrap().is_symlink());
    }

    // Docker crée un DOSSIER vide à la place d'un secret absent qu'il doit monter : `verrouiller` doit
    // quand même tout retirer, chaque entrée selon son genre, sans s'arrêter au premier imprévu.
    #[test]
    fn effacer_traite_chaque_entree_meme_inattendue() {
        let bac = Bac::tmpfs("efface_tout");
        let d = bac.coffre();
        deposer(&d, &liste(&[("a", b"valeur-fictive"), ("z", b"autre")])).unwrap();
        fs::create_dir(d.join("vide_par_docker")).unwrap();
        fs::create_dir(d.join("plein")).unwrap();
        fs::write(d.join("plein").join("x"), b"y").unwrap();
        // Un lien vers un fichier HORS du dossier : le lien est retiré, sa cible n'est pas touchée.
        let cible = bac.0.join("cible");
        fs::write(&cible, b"intact").unwrap();
        symlink(&cible, d.join("lien")).unwrap();
        assert_eq!(effacer(&d), Ok(()));
        assert_eq!(noms(&bac.0), ["cible"]);
        assert_eq!(fs::read(&cible).unwrap(), b"intact");
    }

    // Un conteneur déjà lancé garde l'ancien fichier ouvert (monté) : après un remplacement, il doit y lire
    // des zéros, pas l'ancienne valeur. Seul effet observable de l'écrasement : un fichier supprimé ne se
    // relit plus par son nom, mais encore par un descripteur ouvert avant.
    #[test]
    fn deposer_ecrase_l_ancienne_valeur_remplacee() {
        let bac = Bac::tmpfs("remplace");
        let d = bac.coffre();
        deposer(&d, &liste(&[("a", b"ancienne-valeur")])).unwrap();
        let mut deja_ouvert = fs::File::open(d.join("a")).unwrap();
        deposer(&d, &liste(&[("a", b"nouvelle")])).unwrap();
        let mut vu = Vec::new();
        deja_ouvert.read_to_end(&mut vu).unwrap();
        assert_eq!(vu, [0u8; 15], "l'ancienne valeur n'a pas été écrasée");
        assert_eq!(fs::read(d.join("a")).unwrap(), b"nouvelle");
        assert_eq!(noms(&d), ["a"], "ni .a.ancien ni .a.tmp ne doivent rester");
    }

    // Une écriture qui échoue en route ne laisse pas son temporaire (le secret en clair) derrière elle.
    #[test]
    fn une_ecriture_ratee_ne_laisse_pas_de_temporaire() {
        let bac = Bac::tmpfs("ratee");
        // Un dossier non vide au nom du secret : il ne peut pas être remplacé par un fichier.
        fs::create_dir_all(bac.0.join("a").join("plein")).unwrap();
        assert!(ecrire_atomique(&bac.0, "a", b"valeur-fictive").is_err());
        assert_eq!(noms(&bac.0), ["a"]);
    }

    // Le parent est un tmpfs, mais le dossier lui-même est un point de montage d'un autre système de
    // fichiers : refusé. Dans le conteneur, `/dev` est un tmpfs et `/dev/mqueue` un point de montage
    // `mqueue` (les tests tournent dans le conteneur seulement, en root). Ses droits sont remis après.
    #[test]
    fn deposer_refuse_un_dossier_monte_qui_n_est_pas_un_tmpfs() {
        let d = Path::new("/dev/mqueue");
        assert!(
            est_un_tmpfs(Path::new("/dev")).unwrap() && !est_un_tmpfs(d).unwrap(),
            "précondition : /dev en tmpfs, /dev/mqueue non"
        );
        // Tous les bits de droits, bit « sticky » compris (`/dev/mqueue` est en `1777`).
        let avant = fs::metadata(d).unwrap().permissions();
        let resultat = deposer(d, &liste(&[("a", b"valeur-fictive")]));
        // Ce qui aurait été écrit (si le refus manquait) est noté, puis retiré AVANT les vérifications :
        // un échec ne doit pas laisser de reste qui fausserait les lancements suivants dans ce conteneur.
        let restes: Vec<&str> = [".a.tmp", ".a.ancien", "a"]
            .into_iter()
            .filter(|n| fs::remove_file(d.join(n)).is_ok())
            .collect();
        fs::set_permissions(d, avant).unwrap();
        assert_eq!(resultat, Err(Erreur::Tmpfs("pas un tmpfs")));
        assert!(restes.is_empty(), "{restes:?}");
    }

    #[test]
    fn les_erreurs_ne_montrent_jamais_un_secret() {
        let marqueur: &[u8] = b"marqueur-fictif-42";
        let hors = Bac::sous(&std::env::temp_dir(), "erreurs_hors");
        let lien = Bac::tmpfs("erreurs_lien");
        fs::create_dir(lien.0.join("cible")).unwrap();
        symlink(lien.0.join("cible"), lien.coffre()).unwrap();
        let intrus = Bac::tmpfs("erreurs_intrus");
        fs::create_dir_all(intrus.coffre().join("intrus")).unwrap();
        let erreurs = [
            deposer(&hors.coffre(), &liste(&[("a", marqueur)])),
            deposer(&lien.coffre(), &liste(&[("a", marqueur)])),
            deposer(&intrus.coffre(), &liste(&[("a", marqueur)])),
            deposer(&intrus.coffre(), &liste(&[("A", marqueur)])),
            effacer(&lien.coffre()),
        ];
        for resultat in erreurs {
            let e = resultat.unwrap_err();
            let texte = format!("{e} {e:?}");
            assert!(!texte.contains("marqueur"), "{texte}");
        }
    }
}
