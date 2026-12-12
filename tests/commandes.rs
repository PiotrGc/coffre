//! Tests d'intégration des commandes (V0.2) : chaque test lance le VRAI binaire `coffre`, comme Piotr le
//! fera dans son terminal, et regarde ce qu'il produit (code de sortie, stdout, stderr, fichier du coffre).
//! Utilisé par : `cargo test` (Cargo compile chaque fichier de `tests/` comme un programme à part, qui ne
//! voit que l'API publique de la bibliothèque `coffre`).
//!
//! Règles communes à tous les tests :
//! - chaque test a son propre dossier temporaire (`Bac`), effacé à la fin même si le test échoue ;
//! - les variables d'environnement sont passées au processus lancé (`Command::env`), jamais posées dans le
//!   processus des tests (`std::env::set_var` changerait l'environnement des autres tests en parallèle) ;
//! - `COFFRE_PARAMETRES_ESSAI` : Argon2 au minimum (64 MiB, 1 passe), sinon 2 GiB et 2 s par commande ;
//! - toutes les valeurs et tous les mots de passe sont FICTIFS, et `executer` vérifie à CHAQUE lancement
//!   qu'aucun d'eux n'apparaît sur stdout ou stderr ;
//! - les tests tournent en root dans le conteneur : root lit tout, donc on vérifie les droits par leurs bits.
//!
//! Désactivé avec la feature `point-de-controle` (test de mémoire seulement) : `deverrouiller` s'y arrête
//! lui-même (SIGSTOP) et la mémoire n'y est pas fermée ; ces tests resteraient bloqués ou échoueraient.
#![cfg(not(feature = "point-de-controle"))]

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
// `AsRawFd`, `FromRawFd` : passer d'un `File` à son numéro de descripteur et inversement (appels `libc`).
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{PermissionsExt, symlink};
// `CommandExt` (Unix) : donne `pre_exec`, du code lancé dans le processus enfant juste avant le programme.
use std::os::unix::process::CommandExt;
// `ExitStatusExt` (Unix) : donne `signal()`, le numéro du signal qui a tué un processus.
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use coffre::contenu::{Entrees, VALEUR_MAX};
use coffre::crypto;
use coffre::entete::{Entete, M_MIN, P_MIN, Parametres, T_MIN};
use coffre::erreur::Erreur;

// Mots de passe maîtres et valeurs FICTIFS.
const MDP: &str = "mdp-fictif-maitre-1";
const MDP_NOUVEAU: &str = "mdp-fictif-maitre-2";
const MDP_FAUX: &str = "mdp-fictif-faux";
const VALEUR_A: &str = "valeur-fictive-a";
const VALEUR_B: &str = "valeur-fictive-b";
const VALEUR_C: &str = "valeur-fictive-c";
// Les fichiers d'`importer` : le retour à la ligne final, le `\r` et les octets non-texte restent tels quels.
const IMPORT_1: &[u8] = b"valeur-fictive-import-1\n";
const IMPORT_2: &[u8] = b"valeur-fictive-import-2";
const IMPORT_3: &[u8] = b"\0\xffvaleur-fictive-import-3\r\n";

/// Tout ce qui ne doit JAMAIS sortir sur stdout ou stderr (le cœur de chaque valeur ci-dessus).
const FICTIFS: &[&str] = &[
    MDP,
    MDP_NOUVEAU,
    MDP_FAUX,
    VALEUR_A,
    VALEUR_B,
    VALEUR_C,
    "valeur-fictive-import",
];

/// Le texte d'erreur d'un mauvais mot de passe (`Display` de `Erreur::Dechiffrement`).
const MESSAGE_MAUVAIS_MDP: &str = "mot de passe incorrect, ou fichier du coffre abîmé";

/// Un dossier de test unique (pid + compteur + nom du test), effacé à la fin grâce à `Drop`.
struct Bac(PathBuf);

impl Bac {
    /// Un bac sous `/tmp` (dans le conteneur : un overlay sur le disque, PAS un tmpfs).
    fn nouveau(test: &str) -> Bac {
        Bac::sous(&std::env::temp_dir(), test)
    }

    /// Un bac sous `/dev/shm` (un tmpfs dans le conteneur) : il joue le rôle de `$XDG_RUNTIME_DIR`.
    fn tmpfs(test: &str) -> Bac {
        Bac::sous(Path::new("/dev/shm"), test)
    }

    fn sous(base: &Path, test: &str) -> Bac {
        // `static` + atomique : un compteur partagé par les tests qui tournent en parallèle.
        static COMPTEUR: AtomicUsize = AtomicUsize::new(0);
        let n = COMPTEUR.fetch_add(1, Ordering::Relaxed);
        let chemin = base.join(format!(
            "coffre-commandes-{}-{n}-{test}",
            std::process::id()
        ));
        fs::create_dir(&chemin).unwrap();
        Bac(chemin)
    }

    /// Le chemin du coffre du test (passé au binaire par `COFFRE_FICHIER`).
    fn coffre(&self) -> PathBuf {
        self.0.join("coffre.chiffre")
    }

    /// La commande `coffre <arguments>`, prête à lancer : saisies lues sur l'entrée standard, coffre du
    /// bac, Argon2 au minimum. Les variables qui pourraient venir de l'environnement du conteneur sont
    /// retirées : un test ne doit jamais toucher un vrai dossier de secrets.
    fn commande(&self, arguments: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_coffre"));
        c.arg("--mot-de-passe-stdin")
            .args(arguments)
            .env("COFFRE_FICHIER", self.coffre())
            .env("COFFRE_PARAMETRES_ESSAI", "1")
            .env_remove("XDG_RUNTIME_DIR")
            .env_remove("COFFRE_ESSAI_ARRET_AVANT_REMPLACEMENT");
        c
    }

    /// Lance `coffre <arguments>` en lui donnant `entree` sur l'entrée standard (une ligne par question).
    fn lancer(&self, arguments: &[&str], entree: &str) -> Output {
        executer(self.commande(arguments), entree)
    }

    /// Comme `lancer`, et exige le succès (code 0).
    fn reussir(&self, arguments: &[&str], entree: &str) -> Output {
        let sortie = self.lancer(arguments, entree);
        assert_eq!(
            code(&sortie),
            Some(0),
            "{arguments:?} : {}",
            erreur(&sortie)
        );
        sortie
    }

    /// Crée le coffre du bac avec `MDP`.
    fn init(&self) {
        self.reussir(&["init"], &format!("{MDP}\n{MDP}\n"));
    }

    /// Déchiffre le coffre dans le test, avec la bibliothèque (sans passer par le binaire).
    fn ouvrir(&self, mdp: &str) -> Result<Entrees, Erreur> {
        let octets = fs::read(self.coffre()).unwrap();
        crypto::ouvrir(mdp.as_bytes(), &octets).map(|(entrees, _cle, _entete)| entrees)
    }

    /// Les couples (nom, valeur) du coffre, ouvert avec `MDP`.
    fn valeurs(&self) -> Vec<(String, Vec<u8>)> {
        valeurs(&self.ouvrir(MDP).unwrap())
    }
}

impl Drop for Bac {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Lance la commande, écrit `entree` sur son entrée standard, attend la fin, et vérifie qu'AUCUNE valeur
/// fictive ni aucun mot de passe fictif n'apparaît sur stdout ou stderr (règle n° 9 : dans tous les tests).
fn executer(mut commande: Command, entree: &str) -> Output {
    let mut enfant = commande
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Le processus peut s'arrêter sans tout lire (erreur d'usage) : l'écriture peut alors échouer, c'est
    // normal. `take` reprend le tube pour le fermer à la fin du bloc : le processus voit la fin des données.
    {
        let mut tube = enfant.stdin.take().unwrap();
        let _ = tube.write_all(entree.as_bytes());
    }
    let sortie = enfant.wait_with_output().unwrap();
    aucune_fuite(&sortie, FICTIFS);
    sortie
}

/// Vérifie qu'aucun des `interdits` n'apparaît sur stdout ni sur stderr.
fn aucune_fuite(sortie: &Output, interdits: &[&str]) {
    let tout = format!("{}{}", texte(&sortie.stdout), texte(&sortie.stderr));
    for interdit in interdits {
        assert!(
            !tout.contains(interdit),
            "fuite de {interdit:?} dans : {tout}"
        );
    }
}

fn texte(octets: &[u8]) -> String {
    String::from_utf8_lossy(octets).into_owned()
}

fn erreur(sortie: &Output) -> String {
    texte(&sortie.stderr)
}

/// Le code de sortie (`None` si le processus a été tué par un signal).
fn code(sortie: &Output) -> Option<i32> {
    sortie.status.code()
}

/// Une liste de secrets en couples (nom, octets), comparables avec `assert_eq!` (`Secret` ne l'est pas).
fn valeurs(entrees: &Entrees) -> Vec<(String, Vec<u8>)> {
    entrees
        .iter()
        .map(|(nom, secret)| (nom.clone(), secret.exposer().to_vec()))
        .collect()
}

fn couple(nom: &str, valeur: &[u8]) -> (String, Vec<u8>) {
    (nom.to_string(), valeur.to_vec())
}

/// Les 9 bits de droits (`rwxrwxrwx`), sans suivre un lien symbolique.
fn droits(chemin: &Path) -> u32 {
    fs::symlink_metadata(chemin).unwrap().permissions().mode() & 0o777
}

/// Les noms d'un dossier, triés.
fn noms(dossier: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dossier)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

// --- 1. init ---

#[test]
fn init_cree_un_coffre_600_vide_et_refuse_d_ecraser() {
    let bac = Bac::nouveau("init");
    let sortie = bac.reussir(&["init"], &format!("{MDP}\n{MDP}\n"));
    // Les réglages d'essai ne protègent rien : leur emploi se voit.
    assert!(
        erreur(&sortie).contains("COFFRE_PARAMETRES_ESSAI"),
        "{}",
        erreur(&sortie)
    );
    assert_eq!(droits(&bac.coffre()), 0o600);
    assert!(bac.ouvrir(MDP).unwrap().is_empty());
    let avant = fs::read(bac.coffre()).unwrap();

    let second = bac.lancer(&["init"], &format!("{MDP_NOUVEAU}\n{MDP_NOUVEAU}\n"));
    assert_eq!(code(&second), Some(2), "{}", erreur(&second));
    assert!(
        erreur(&second).starts_with("coffre : "),
        "{}",
        erreur(&second)
    );
    assert_eq!(
        fs::read(bac.coffre()).unwrap(),
        avant,
        "premier coffre intact"
    );
}

#[test]
fn init_refuse_deux_saisies_differentes_ou_vides() {
    let bac = Bac::nouveau("init_saisies");
    for entree in [format!("{MDP}\n{MDP_FAUX}\n"), "\n\n".to_string()] {
        let sortie = bac.lancer(&["init"], &entree);
        assert_eq!(code(&sortie), Some(2), "{entree:?} : {}", erreur(&sortie));
        assert!(!bac.coffre().exists(), "aucun coffre créé");
    }
}

/// Décision de Piotr (12/12/2026) : un mot de passe maître neuf fait au moins 12 caractères. On compte des
/// CARACTÈRES, pas des octets : « é » compte pour 1 (2 octets en UTF-8). Bornes testées : 11 refusé,
/// 12 accepté, en ASCII et en lettres accentuées.
#[test]
fn init_exige_un_mot_de_passe_d_au_moins_12_caracteres() {
    let bac = Bac::nouveau("init_longueur");
    for court in ["onze-caract", &"é".repeat(11)] {
        let sortie = bac.lancer(&["init"], &format!("{court}\n{court}\n"));
        assert_eq!(code(&sortie), Some(2), "{court:?} : {}", erreur(&sortie));
        assert!(
            erreur(&sortie).contains("12 caractères"),
            "{}",
            erreur(&sortie)
        );
        assert!(!bac.coffre().exists(), "aucun coffre créé pour {court:?}");
    }
    for juste in ["douze-caract", &"é".repeat(12)] {
        let bac = Bac::nouveau("init_longueur_ok");
        bac.reussir(&["init"], &format!("{juste}\n{juste}\n"));
        assert!(bac.coffre().exists(), "coffre créé pour {juste:?}");
    }
}

#[test]
fn changer_mot_de_passe_exige_12_caracteres_pour_le_nouveau() {
    let bac = Bac::nouveau("changer_longueur");
    bac.init();
    let avant = fs::read(bac.coffre()).unwrap();
    let refus = bac.lancer(
        &["changer-mot-de-passe"],
        &format!("{MDP}\nonze-caract\nonze-caract\n"),
    );
    assert_eq!(code(&refus), Some(2), "{}", erreur(&refus));
    assert_eq!(fs::read(bac.coffre()).unwrap(), avant, "coffre inchangé");
}

// --- 2. ajouter, generer, lister, supprimer ---

#[test]
fn ajouter_generer_lister_supprimer() {
    let bac = Bac::nouveau("cycle");
    bac.init();
    bac.reussir(&["ajouter", "beta"], &format!("{MDP}\n{VALEUR_B}\n"));
    bac.reussir(&["ajouter", "alpha"], &format!("{MDP}\n{VALEUR_A}\n"));
    bac.reussir(&["generer", "gamma"], &format!("{MDP}\n"));
    let liste = bac.reussir(&["lister"], &format!("{MDP}\n"));
    assert_eq!(texte(&liste.stdout), "alpha\nbeta\ngamma\n");

    bac.reussir(&["supprimer", "beta"], &format!("{MDP}\n"));
    let liste = bac.reussir(&["lister"], &format!("{MDP}\n"));
    assert_eq!(texte(&liste.stdout), "alpha\ngamma\n");
    assert_eq!(bac.valeurs()[0], couple("alpha", VALEUR_A.as_bytes()));
    assert_eq!(
        droits(&bac.coffre()),
        0o600,
        "toujours 600 après réécriture"
    );
}

#[test]
fn ajouter_un_nom_existant_exige_remplacer() {
    let bac = Bac::nouveau("remplacer");
    bac.init();
    bac.reussir(&["ajouter", "alpha"], &format!("{MDP}\n{VALEUR_A}\n"));

    let refus = bac.lancer(&["ajouter", "alpha"], &format!("{MDP}\n{VALEUR_C}\n"));
    assert_eq!(code(&refus), Some(2), "{}", erreur(&refus));
    assert_eq!(bac.valeurs(), [couple("alpha", VALEUR_A.as_bytes())]);

    bac.reussir(
        &["ajouter", "alpha", "--remplacer"],
        &format!("{MDP}\n{VALEUR_C}\n"),
    );
    assert_eq!(bac.valeurs(), [couple("alpha", VALEUR_C.as_bytes())]);
}

#[test]
fn ajouter_refuse_un_nom_invalide_ou_une_valeur_vide() {
    let bac = Bac::nouveau("ajouter_refus");
    bac.init();
    for (nom, entree) in [
        ("Nom.txt", format!("{MDP}\n{VALEUR_A}\n")),
        ("../x", format!("{MDP}\n{VALEUR_A}\n")),
        ("vide", format!("{MDP}\n\n")),
    ] {
        let sortie = bac.lancer(&["ajouter", nom], &entree);
        assert_eq!(code(&sortie), Some(2), "{nom} : {}", erreur(&sortie));
    }
    assert!(bac.valeurs().is_empty());
}

// La plus grande valeur permise (64 KiB) passe ; un octet de plus est refusé TOUT DE SUITE, avec un
// message clair (pas « contenu du coffre abîmé », qui ferait croire à un coffre cassé).
#[test]
fn ajouter_refuse_clairement_une_valeur_de_plus_de_64_kib() {
    let bac = Bac::nouveau("ajouter_borne");
    bac.init();
    let pile = "v".repeat(VALEUR_MAX);
    bac.reussir(&["ajouter", "pile"], &format!("{MDP}\n{pile}\n"));
    let trop = bac.lancer(&["ajouter", "trop"], &format!("{MDP}\n{pile}v\n"));
    assert_eq!(code(&trop), Some(2));
    let message = erreur(&trop);
    assert!(
        message.contains("64 KiB") && !message.contains("abîmé"),
        "{message}"
    );
    assert_eq!(bac.valeurs(), [couple("pile", pile.as_bytes())]);
}

#[test]
fn supprimer_un_nom_absent_echoue() {
    let bac = Bac::nouveau("supprimer_absent");
    bac.init();
    let sortie = bac.lancer(&["supprimer", "absent"], &format!("{MDP}\n"));
    assert_eq!(code(&sortie), Some(2), "{}", erreur(&sortie));
}

// --- 3. generer ---

#[test]
fn generer_64_hexadecimaux_differents_jamais_affiches() {
    let bac = Bac::nouveau("generer");
    bac.init();
    let sorties = [
        bac.reussir(&["generer", "un"], &format!("{MDP}\n")),
        bac.reussir(&["generer", "deux"], &format!("{MDP}\n")),
    ];
    let v = bac.valeurs();
    assert_eq!(v.len(), 2);
    for (nom, valeur) in &v {
        assert_eq!(valeur.len(), 64, "{nom}");
        assert!(
            valeur
                .iter()
                .all(|o| matches!(o, b'0'..=b'9' | b'a'..=b'f')),
            "{nom} : pas de l'hexadécimal minuscule"
        );
    }
    assert_ne!(v[0].1, v[1].1, "deux tirages différents");
    // Les valeurs tirées ne sont connues qu'ici : on vérifie à part qu'elles ne sont jamais sorties.
    let tirees: Vec<String> = v.iter().map(|(_, o)| texte(o)).collect();
    let tirees: Vec<&str> = tirees.iter().map(String::as_str).collect();
    for sortie in &sorties {
        aucune_fuite(sortie, &tirees);
    }

    // Comme `ajouter` : un nom existant exige `--remplacer`.
    let refus = bac.lancer(&["generer", "un"], &format!("{MDP}\n"));
    assert_eq!(code(&refus), Some(2), "{}", erreur(&refus));
    assert_eq!(bac.valeurs(), v);
    bac.reussir(&["generer", "un", "--remplacer"], &format!("{MDP}\n"));
    let apres = bac.valeurs();
    assert_ne!(apres[1].1, v[1].1, "« un » a une nouvelle valeur");
    assert_eq!(apres[0], v[0], "« deux » n'a pas bougé");
}

// --- 4. changer-mot-de-passe ---

#[test]
fn changer_mot_de_passe_change_le_sel_et_garde_le_contenu() {
    let bac = Bac::nouveau("changer");
    bac.init();
    bac.reussir(&["ajouter", "alpha"], &format!("{MDP}\n{VALEUR_A}\n"));
    bac.reussir(&["ajouter", "beta"], &format!("{MDP}\n{VALEUR_B}\n"));
    let avant = bac.valeurs();
    let sel_avant = fs::read(bac.coffre()).unwrap()[19..35].to_vec();

    // Confirmation différente : refus, rien ne change.
    let refus = bac.lancer(
        &["changer-mot-de-passe"],
        &format!("{MDP}\n{MDP_NOUVEAU}\n{MDP_FAUX}\n"),
    );
    assert_eq!(code(&refus), Some(2), "{}", erreur(&refus));
    assert_eq!(bac.valeurs(), avant);

    bac.reussir(
        &["changer-mot-de-passe"],
        &format!("{MDP}\n{MDP_NOUVEAU}\n{MDP_NOUVEAU}\n"),
    );
    let octets = fs::read(bac.coffre()).unwrap();
    assert_ne!(octets[19..35], sel_avant[..], "nouveau sel");
    assert_eq!(bac.ouvrir(MDP).err(), Some(Erreur::Dechiffrement));
    assert_eq!(valeurs(&bac.ouvrir(MDP_NOUVEAU).unwrap()), avant);
    // Avec COFFRE_PARAMETRES_ESSAI, les paramètres neufs sont ceux d'essai (le minimum des bornes).
    let essai = Parametres {
        m: M_MIN,
        t: T_MIN,
        p: P_MIN,
    };
    assert_eq!(Entete::lire(&octets).unwrap().parametres, essai);
    // Par le binaire aussi : l'ancien est refusé, le nouveau ouvre.
    let ancien = bac.lancer(&["lister"], &format!("{MDP}\n"));
    assert_eq!(code(&ancien), Some(2));
    bac.reussir(&["lister"], &format!("{MDP_NOUVEAU}\n"));
}

// --- 5. importer ---

/// Un dossier d'import avec les trois fichiers fictifs.
fn dossier_d_import(bac: &Bac) -> PathBuf {
    let d = bac.0.join("anciens");
    fs::create_dir(&d).unwrap();
    fs::write(d.join("alpha"), IMPORT_1).unwrap();
    fs::write(d.join("beta_2"), IMPORT_2).unwrap();
    fs::write(d.join("gamma"), IMPORT_3).unwrap();
    d
}

/// Lance `importer <dossier>` avec `MDP`.
fn importer(bac: &Bac, dossier: &Path) -> Output {
    bac.lancer(
        &["importer", dossier.to_str().unwrap()],
        &format!("{MDP}\n"),
    )
}

#[test]
fn importer_reprend_chaque_fichier_octet_pour_octet() {
    let bac = Bac::nouveau("importer");
    bac.init();
    let d = dossier_d_import(&bac);
    let sortie = importer(&bac, &d);
    assert_eq!(code(&sortie), Some(0), "{}", erreur(&sortie));
    assert_eq!(
        bac.valeurs(),
        [
            couple("alpha", IMPORT_1),
            couple("beta_2", IMPORT_2),
            couple("gamma", IMPORT_3),
        ]
    );
    // Les fichiers d'origine ne sont pas touchés, et un rappel dit de les supprimer après vérification.
    assert_eq!(noms(&d), ["alpha", "beta_2", "gamma"]);
    assert_eq!(fs::read(d.join("alpha")).unwrap(), IMPORT_1);
    assert!(
        erreur(&sortie).contains("toujours en clair"),
        "{}",
        erreur(&sortie)
    );
}

#[test]
fn importer_est_tout_ou_rien_sur_un_nom_invalide() {
    let bac = Bac::nouveau("importer_nom");
    bac.init();
    let d = dossier_d_import(&bac);
    fs::write(d.join("Nom.txt"), b"valeur-fictive-import-4").unwrap();
    let sortie = importer(&bac, &d);
    assert_eq!(code(&sortie), Some(2), "{}", erreur(&sortie));
    assert!(bac.valeurs().is_empty(), "rien d'importé");
}

#[test]
fn importer_est_tout_ou_rien_sur_un_nom_deja_present() {
    let bac = Bac::nouveau("importer_present");
    bac.init();
    bac.reussir(&["ajouter", "gamma"], &format!("{MDP}\n{VALEUR_A}\n"));
    let d = dossier_d_import(&bac);
    let sortie = importer(&bac, &d);
    assert_eq!(code(&sortie), Some(2), "{}", erreur(&sortie));
    assert_eq!(bac.valeurs(), [couple("gamma", VALEUR_A.as_bytes())]);
}

#[test]
fn importer_refuse_un_lien_symbolique_ou_un_sous_dossier() {
    let bac = Bac::nouveau("importer_lien");
    bac.init();
    let d = dossier_d_import(&bac);
    symlink(d.join("alpha"), d.join("lien")).unwrap();
    let sortie = importer(&bac, &d);
    assert_eq!(code(&sortie), Some(2), "{}", erreur(&sortie));
    assert!(bac.valeurs().is_empty());

    fs::remove_file(d.join("lien")).unwrap();
    fs::create_dir(d.join("sous_dossier")).unwrap();
    let sortie = importer(&bac, &d);
    assert_eq!(code(&sortie), Some(2), "{}", erreur(&sortie));
    assert!(bac.valeurs().is_empty());
}

// --- 6. atomicité ---

#[test]
fn un_arret_avant_le_remplacement_laisse_l_ancien_coffre_intact() {
    let bac = Bac::nouveau("atomicite");
    bac.init();
    bac.reussir(&["ajouter", "alpha"], &format!("{MDP}\n{VALEUR_A}\n"));
    let avant = fs::read(bac.coffre()).unwrap();

    let mut c = bac.commande(&["ajouter", "beta"]);
    c.env("COFFRE_ESSAI_ARRET_AVANT_REMPLACEMENT", "1");
    let sortie = executer(c, &format!("{MDP}\n{VALEUR_B}\n"));
    // `abort` : le processus meurt par le signal SIGABRT (6 sous Linux), sans code de sortie.
    assert_eq!(sortie.status.signal(), Some(6), "{sortie:?}");

    assert_eq!(
        fs::read(bac.coffre()).unwrap(),
        avant,
        "ancien coffre intact"
    );
    assert_eq!(bac.valeurs(), [couple("alpha", VALEUR_A.as_bytes())]);
    // Preuve que l'arrêt a eu lieu APRÈS l'écriture complète du temporaire : il est resté (caché, à côté
    // du coffre) et il se déchiffre en entier, avec le nouveau secret.
    let temporaire = noms(&bac.0)
        .into_iter()
        .find(|n| n.starts_with(".coffre.chiffre.tmp-"))
        .expect("le temporaire de l'écriture interrompue");
    let octets = fs::read(bac.0.join(temporaire)).unwrap();
    let (nouveau, _, _) = crypto::ouvrir(MDP.as_bytes(), &octets).unwrap();
    assert_eq!(valeurs(&nouveau).len(), 2);
}

// Deux commandes en même temps : la première lit le coffre puis attend son mot de passe (Piotr tape,
// Argon2 tourne) ; la seconde change le coffre pendant ce temps. La première ne doit pas écraser ce
// changement en silence.
#[test]
fn une_commande_concurrente_n_est_pas_ecrasee() {
    let bac = Bac::nouveau("concurrente");
    bac.init();
    let mut lente = bac
        .commande(&["ajouter", "alpha"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // La question arrive : le coffre est déjà lu (`ouvrir` lit le fichier AVANT de demander).
    let mut stderr = BufReader::new(lente.stderr.take().unwrap());
    let mut question = String::new();
    stderr.read_line(&mut question).unwrap();
    assert!(question.contains("Mot de passe"), "{question}");

    bac.reussir(&["ajouter", "beta"], &format!("{MDP}\n{VALEUR_B}\n"));

    lente
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{MDP}\n{VALEUR_A}\n").as_bytes())
        .unwrap();
    let mut reste = String::new();
    stderr.read_to_string(&mut reste).unwrap();
    let statut = lente.wait().unwrap();
    assert!(!reste.contains(MDP) && !reste.contains(VALEUR_A), "{reste}");
    assert_eq!(statut.code(), Some(2), "{reste}");
    assert!(reste.contains("le coffre a changé"), "{reste}");
    assert_eq!(bac.valeurs(), [couple("beta", VALEUR_B.as_bytes())]);
}

// --- 7. environnement, droits, usage ---

#[test]
fn sans_coffre_fichier_le_message_est_clair() {
    let bac = Bac::nouveau("sans_variable");
    let mut c = bac.commande(&["lister"]);
    c.env_remove("COFFRE_FICHIER");
    let sortie = executer(c, &format!("{MDP}\n"));
    assert_eq!(code(&sortie), Some(2));
    assert!(
        erreur(&sortie).contains("COFFRE_FICHIER"),
        "{}",
        erreur(&sortie)
    );
}

#[test]
fn un_coffre_en_644_est_refuse() {
    let bac = Bac::nouveau("coffre_644");
    bac.init();
    fs::set_permissions(bac.coffre(), fs::Permissions::from_mode(0o644)).unwrap();
    let sortie = bac.lancer(&["lister"], &format!("{MDP}\n"));
    assert_eq!(code(&sortie), Some(2));
    assert!(erreur(&sortie).contains("600"), "{}", erreur(&sortie));
}

#[test]
fn une_erreur_d_usage_rend_1_et_affiche_l_aide() {
    let bac = Bac::nouveau("usage");
    for arguments in [
        &["inconnue"][..],
        &[],
        &["ajouter"],
        &["supprimer"],
        &["importer"],
        &["ajouter", "a", "--autre"],
        &["lister", "en-trop"],
    ] {
        let sortie = bac.lancer(arguments, "");
        assert_eq!(code(&sortie), Some(1), "{arguments:?}");
        assert!(erreur(&sortie).contains("usage"), "{arguments:?}");
    }
    let aide = bac.lancer(&["aide"], "");
    assert_eq!(code(&aide), Some(0));
    assert!(texte(&aide.stdout).contains("usage"));
}

// `coffre aide | head -0` : la sortie est un tube déjà fermé. Pas de panique (code 101), seulement le
// code 0 : l'aide n'avait personne à qui s'afficher.
#[test]
fn l_aide_sur_une_sortie_fermee_ne_panique_pas() {
    let bac = Bac::nouveau("aide_fermee");
    let (lecture, ecriture) = io::pipe().unwrap();
    drop(lecture); // plus personne ne lit : écrire dans le tube échoue (EPIPE)
    let mut c = bac.commande(&["aide"]);
    let sortie = c.stdout(ecriture).stderr(Stdio::piped()).output().unwrap();
    assert_eq!(code(&sortie), Some(0), "{}", erreur(&sortie));
    assert!(!erreur(&sortie).contains("panicked"), "{}", erreur(&sortie));
}

// --- 8. mauvais mot de passe ---

#[test]
fn un_mauvais_mot_de_passe_est_refuse() {
    let bac = Bac::nouveau("mauvais");
    bac.init();
    bac.reussir(&["ajouter", "alpha"], &format!("{MDP}\n{VALEUR_A}\n"));
    let avant = fs::read(bac.coffre()).unwrap();
    for arguments in [&["lister"][..], &["supprimer", "alpha"]] {
        let sortie = bac.lancer(arguments, &format!("{MDP_FAUX}\n"));
        assert_eq!(code(&sortie), Some(2));
        // La dernière ligne de stderr (avant elle : la question, écrite en mode `--mot-de-passe-stdin`).
        assert_eq!(
            erreur(&sortie).lines().last(),
            Some(format!("coffre : {MESSAGE_MAUVAIS_MDP}").as_str())
        );
    }
    assert_eq!(fs::read(bac.coffre()).unwrap(), avant);
}

// Garde-fou de l'aide commune : elle voit bien une fuite quand il y en a une.
#[test]
#[should_panic(expected = "fuite")]
fn aucune_fuite_voit_une_fuite() {
    let sortie = Command::new("echo").arg(VALEUR_A).output().unwrap();
    aucune_fuite(&sortie, FICTIFS);
}

// --- V0.3 : deverrouiller, verrouiller ---

/// Lance `coffre <arguments>` avec `XDG_RUNTIME_DIR` = `xdg` (un bac de test, jamais `/run/user/…`).
fn lancer_avec_xdg(bac: &Bac, xdg: &Path, arguments: &[&str], entree: &str) -> Output {
    let mut c = bac.commande(arguments);
    c.env("XDG_RUNTIME_DIR", xdg);
    executer(c, entree)
}

/// Un coffre avec deux secrets fictifs, `alpha` et `beta`.
fn coffre_a_deux_secrets(test: &str) -> Bac {
    let bac = Bac::nouveau(test);
    bac.init();
    bac.reussir(&["ajouter", "alpha"], &format!("{MDP}\n{VALEUR_A}\n"));
    bac.reussir(&["ajouter", "beta"], &format!("{MDP}\n{VALEUR_B}\n"));
    bac
}

#[test]
fn deverrouiller_depose_un_fichier_644_par_secret_dans_un_dossier_700() {
    let bac = coffre_a_deux_secrets("deverrouiller");
    let xdg = Bac::tmpfs("deverrouiller");
    let sortie = lancer_avec_xdg(&bac, &xdg.0, &["deverrouiller"], &format!("{MDP}\n"));
    assert_eq!(code(&sortie), Some(0), "{}", erreur(&sortie));
    let d = xdg.0.join("coffre");
    assert_eq!(droits(&d), 0o700);
    assert_eq!(noms(&d), ["alpha", "beta"]);
    assert_eq!(fs::read(d.join("alpha")).unwrap(), VALEUR_A.as_bytes());
    assert_eq!(fs::read(d.join("beta")).unwrap(), VALEUR_B.as_bytes());
    assert_eq!(droits(&d.join("alpha")), 0o644);
    assert_eq!(droits(&d.join("beta")), 0o644);
}

#[test]
fn deverrouiller_hors_tmpfs_refuse_sans_rien_creer() {
    let bac = coffre_a_deux_secrets("deverrouiller_disque");
    // Le bac lui-même est sous /tmp : un overlay sur le disque dans le conteneur, pas un tmpfs.
    let xdg = Bac::nouveau("deverrouiller_disque_xdg");
    let sortie = lancer_avec_xdg(&bac, &xdg.0, &["deverrouiller"], &format!("{MDP}\n"));
    assert_eq!(code(&sortie), Some(2), "{}", erreur(&sortie));
    assert!(
        erreur(&sortie).contains("pas un tmpfs"),
        "{}",
        erreur(&sortie)
    );
    assert!(noms(&xdg.0).is_empty(), "rien de créé");
    // Sans XDG_RUNTIME_DIR (retirée par `commande`) : refus clair, code 2.
    let sans = bac.lancer(&["deverrouiller"], &format!("{MDP}\n"));
    assert_eq!(code(&sans), Some(2));
    assert!(
        erreur(&sans).contains("XDG_RUNTIME_DIR"),
        "{}",
        erreur(&sans)
    );
}

#[test]
fn un_secret_supprime_disparait_au_deverrouiller_suivant() {
    let bac = coffre_a_deux_secrets("disparait");
    let xdg = Bac::tmpfs("disparait");
    lancer_avec_xdg(&bac, &xdg.0, &["deverrouiller"], &format!("{MDP}\n"));
    bac.reussir(&["supprimer", "beta"], &format!("{MDP}\n"));
    let sortie = lancer_avec_xdg(&bac, &xdg.0, &["deverrouiller"], &format!("{MDP}\n"));
    assert_eq!(code(&sortie), Some(0), "{}", erreur(&sortie));
    assert_eq!(noms(&xdg.0.join("coffre")), ["alpha"]);
}

#[test]
fn verrouiller_retire_tout_sans_demander_le_mot_de_passe() {
    let bac = coffre_a_deux_secrets("verrouiller");
    let xdg = Bac::tmpfs("verrouiller");
    lancer_avec_xdg(&bac, &xdg.0, &["deverrouiller"], &format!("{MDP}\n"));
    assert_eq!(noms(&xdg.0), ["coffre"]);
    // Entrée vide : si `verrouiller` demandait un mot de passe, il échouerait.
    let sortie = lancer_avec_xdg(&bac, &xdg.0, &["verrouiller"], "");
    assert_eq!(code(&sortie), Some(0), "{}", erreur(&sortie));
    assert!(noms(&xdg.0).is_empty(), "plus rien");
    // Déjà verrouillé : rien à faire, pas une erreur.
    let encore = lancer_avec_xdg(&bac, &xdg.0, &["verrouiller"], "");
    assert_eq!(code(&encore), Some(0), "{}", erreur(&encore));
}

// Un échec PENDANT l'écriture des secrets (simulé par le crochet de test `COFFRE_ESSAI_ECHEC_DEPOT` sur le
// second secret, `beta`, après l'écriture complète de `alpha`) ne laisse pas un dossier à moitié rempli.
#[test]
fn un_depot_rate_en_route_ne_laisse_aucun_secret() {
    let bac = coffre_a_deux_secrets("depot_rate");
    let xdg = Bac::tmpfs("depot_rate");
    let mut c = bac.commande(&["deverrouiller"]);
    c.env("XDG_RUNTIME_DIR", &xdg.0)
        .env("COFFRE_ESSAI_ECHEC_DEPOT", "beta");
    let sortie = executer(c, &format!("{MDP}\n"));
    assert_eq!(code(&sortie), Some(2), "{}", erreur(&sortie));
    assert!(
        noms(&xdg.0).is_empty(),
        "reste : {:?}",
        noms(&xdg.0.join("coffre"))
    );
}

// --- Saisie au terminal (le chemin de Piotr, sans `--mot-de-passe-stdin`) ---

/// Ouvre un pseudo-terminal neuf : (maître, esclave). Le programme lancé reçoit l'esclave comme terminal ;
/// le test lit sur le maître ce que le programme affiche, et y écrit ce qu'on « tape au clavier ».
fn pseudo_terminal() -> (fs::File, fs::File) {
    let (mut maitre, mut esclave) = (-1, -1);
    // SÛR : `openpty` écrit deux descripteurs dans les deux entiers, qui vivent pendant l'appel ; les trois
    // pointeurs nuls sont permis (pas de nom rendu, réglages et taille par défaut). Retour vérifié.
    let retour = unsafe {
        libc::openpty(
            &mut maitre,
            &mut esclave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(retour, 0, "openpty : {}", io::Error::last_os_error());
    // SÛR : deux descripteurs neufs, ouverts par `openpty`, possédés par personne d'autre.
    unsafe {
        (
            fs::File::from_raw_fd(maitre),
            fs::File::from_raw_fd(esclave),
        )
    }
}

/// Les drapeaux « locaux » du terminal (`c_lflag` : `ECHO`, `ICANON`…).
fn drapeaux_locaux(terminal: &fs::File) -> libc::tcflag_t {
    // SÛR : `termios` n'est fait que d'entiers, tout à zéro est valide ; `tcgetattr` la remplit à partir
    // d'un descripteur ouvert (emprunté à `terminal`). Retour vérifié.
    let mut reglage: libc::termios = unsafe { std::mem::zeroed() };
    let retour = unsafe { libc::tcgetattr(terminal.as_raw_fd(), &mut reglage) };
    assert_eq!(retour, 0, "tcgetattr : {}", io::Error::last_os_error());
    reglage.c_lflag
}

/// Lance `coffre <arguments>` SANS `--mot-de-passe-stdin`, dans un pseudo-terminal dont il est le
/// terminal de contrôle (ce que `/dev/tty` désigne). Attend la première question, tape `frappe`, attend la
/// fin. Rend (tout ce que le terminal a affiché, code de sortie, `c_lflag` du terminal APRÈS la fin).
fn lancer_au_terminal(
    bac: &Bac,
    arguments: &[&str],
    frappe: &[u8],
) -> (String, Option<i32>, libc::tcflag_t) {
    let (mut maitre, esclave) = pseudo_terminal();
    assert_ne!(
        drapeaux_locaux(&esclave) & libc::ECHO,
        0,
        "précondition : écho actif"
    );
    let mut c = Command::new(env!("CARGO_BIN_EXE_coffre"));
    c.args(arguments)
        .env("COFFRE_FICHIER", bac.coffre())
        .env("COFFRE_PARAMETRES_ESSAI", "1")
        .env_remove("XDG_RUNTIME_DIR")
        .stdin(esclave.try_clone().unwrap())
        .stdout(esclave.try_clone().unwrap())
        .stderr(esclave.try_clone().unwrap());
    // SÛR : la fermeture tourne dans le processus enfant, entre `fork` et `exec`, et n'appelle que deux
    // fonctions permises à cet endroit (`setsid`, `ioctl`). Chaque retour est vérifié.
    // `setsid` : une nouvelle session, sans terminal ; `TIOCSCTTY` : l'esclave (descripteur 0) en devient
    // le terminal de contrôle.
    unsafe {
        c.pre_exec(|| {
            if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut enfant = c.spawn().unwrap();
    // La question arrive (elle finit par « : ») : le programme attend la saisie.
    let mut vu = Vec::new();
    let mut tampon = [0u8; 1024];
    while !texte(&vu).trim_end().ends_with(':') {
        let n = maitre.read(&mut tampon).unwrap();
        assert_ne!(n, 0, "terminal fermé avant la question : {}", texte(&vu));
        vu.extend_from_slice(&tampon[..n]);
    }
    maitre.write_all(frappe).unwrap();
    let statut = enfant.wait().unwrap();
    let drapeaux = drapeaux_locaux(&esclave);
    // Le reste de l'affichage, sans bloquer : `O_NONBLOCK` fait rendre `WouldBlock` quand tout est lu
    // (l'esclave est encore ouvert ici, le maître ne voit donc jamais la fin du terminal).
    // SÛR : `fcntl` change un drapeau d'un descripteur ouvert (emprunté à `maitre`). Retour vérifié.
    let retour = unsafe { libc::fcntl(maitre.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) };
    assert_ne!(retour, -1, "fcntl : {}", io::Error::last_os_error());
    loop {
        match maitre.read(&mut tampon) {
            Ok(0) => break,
            Ok(n) => vu.extend_from_slice(&tampon[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("lecture du terminal : {e}"),
        }
    }
    (texte(&vu), statut.code(), drapeaux)
}

#[test]
fn au_terminal_la_saisie_n_a_pas_d_echo_et_le_terminal_est_remis() {
    let bac = coffre_a_deux_secrets("terminal");
    // Entrée au clavier = `\r` (le terminal le traduit en `\n`).
    let (vu, code, drapeaux) = lancer_au_terminal(&bac, &["lister"], format!("{MDP}\r").as_bytes());
    assert_eq!(code, Some(0), "{vu}");
    assert!(vu.contains("alpha") && vu.contains("beta"), "{vu}");
    assert!(!vu.contains(MDP), "le mot de passe s'est affiché : {vu}");
    assert_ne!(
        drapeaux & libc::ECHO,
        0,
        "écho non remis après une saisie réussie"
    );
    assert_ne!(drapeaux & libc::ICANON, 0, "mode ligne non remis");

    // Ctrl-D sur une ligne vide = fin de la saisie : une erreur, et le terminal est remis quand même.
    let (vu, code, drapeaux) = lancer_au_terminal(&bac, &["lister"], b"\x04");
    assert_eq!(code, Some(2), "{vu}");
    assert_ne!(
        drapeaux & libc::ECHO,
        0,
        "écho non remis après une erreur : {vu}"
    );
}

// `PR_SET_DUMPABLE` : un autre processus du même compte (ici, root du conteneur, sans la capacité
// CAP_SYS_PTRACE) ne peut pas ouvrir la mémoire de `coffre` pendant qu'il attend un mot de passe.
#[test]
fn la_memoire_du_processus_est_fermee_aux_autres_processus() {
    let bac = Bac::nouveau("memoire_fermee");
    let mut enfant = bac
        .commande(&["init"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // La première question arrive : le processus a passé `prctl` et attend sa saisie (le tube reste ouvert).
    let mut question = String::new();
    BufReader::new(enfant.stderr.take().unwrap())
        .read_line(&mut question)
        .unwrap();
    let ouverture = fs::File::open(format!("/proc/{}/mem", enfant.id()));
    // Tué AVANT de vérifier : un échec du test ne laisse pas de processus derrière lui.
    enfant.kill().unwrap();
    enfant.wait().unwrap();
    assert!(question.contains("mot de passe"), "{question}");
    assert_eq!(
        ouverture.err().map(|e| e.kind()),
        Some(io::ErrorKind::PermissionDenied)
    );
}
